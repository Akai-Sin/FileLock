//! Separate per-user password store. DPAPI binds each record to its path key.
//! No mutation of unrelated files in the parent directory. All file operations
//! occur inside a checked private directory, serialized by an exclusive handle.
use crate::{dpapi,win_fs};
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write},os::windows::fs::OpenOptionsExt,path::{Path,PathBuf}};
use zeroize::Zeroizing;
const MAX_RECORD:u64=128*1024;
const MAGIC:&[u8]=b"FileLock-Rust-password\0";
fn invalid(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
fn key(path:&Path)->io::Result<String>{
    use std::path::{Component,Prefix};
    if !path.is_absolute()||!matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)))||path.components().any(|c|matches!(c,Component::ParentDir)){return Err(invalid("Đường dẫn lưu mật khẩu không hợp lệ"));}
    let mut p=path.to_path_buf();
    if p.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){
        if p.is_dir(){return Err(invalid("Tên thư mục kết thúc .lock không được hỗ trợ"));}
        p.set_extension("");
        if p.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(invalid("Tên archive có hậu tố .lock lặp; không dùng chung mật khẩu"));}
    }
    if p.file_name().is_none(){return Err(invalid("Không lưu mật khẩu cho ổ đĩa gốc"));}
    // Normalize only the drive letter. Preserve component case so a
    // case-sensitive directory cannot accidentally share a saved password.
    let s=p.to_str().ok_or_else(||invalid("Đường dẫn không phải Unicode"))?.replace('/',"\\");
    let s=s.strip_prefix(r"\\?\").unwrap_or(&s);let mut s=s.to_owned();
    if s.as_bytes().get(1)==Some(&b':'){s[..1].make_ascii_uppercase();}
    if s.len()>65536{return Err(invalid("Đường dẫn quá dài"));}Ok(s)
}
fn record_name(k:&str)->String{let h=openssl::sha::sha256(k.as_bytes());format!("{}.dpapi",h.iter().map(|b|format!("{b:02x}")).collect::<String>())}
fn pack(k:&str,password:&[u8])->io::Result<Zeroizing<Vec<u8>>>{
    if password.is_empty()||password.len()>4096||std::str::from_utf8(password).is_err(){return Err(invalid("Mật khẩu không hợp lệ"));}
    let mut b=Zeroizing::new(Vec::new());b.extend_from_slice(MAGIC);b.extend_from_slice(&(k.len() as u32).to_le_bytes());b.extend_from_slice(k.as_bytes());b.extend_from_slice(password);Ok(b)
}
fn unpack(k:&str,b:&[u8])->io::Result<Zeroizing<Vec<u8>>>{
    let b=b.strip_prefix(MAGIC).ok_or_else(||invalid("Sai định dạng mật khẩu đã lưu"))?;
    let len=b.get(..4).ok_or_else(||invalid("Mục mật khẩu bị cắt"))?;let n=u32::from_le_bytes(len.try_into().unwrap())as usize;
    if n!=k.len()||b.get(4..4+n)!=Some(k.as_bytes()){return Err(invalid("Mật khẩu đã lưu không thuộc đường dẫn này"));}
    let p=b.get(4+n..).ok_or_else(||invalid("Thiếu mật khẩu"))?;if p.is_empty()||p.len()>4096||std::str::from_utf8(p).is_err(){return Err(invalid("Mật khẩu đã lưu không hợp lệ"));}Ok(Zeroizing::new(p.to_vec()))
}
fn present(p:&Path)->io::Result<bool>{
    match fs::symlink_metadata(p){
        Ok(_)=>Ok(true),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),
        Err(e)=>Err(e),
    }
}
fn open_at(base:&Path)->io::Result<Store>{
    let _base=win_fs::pin_parents(base)?;
    let vault=base.join("FileLock");
    let old=base.join("FileLock-Rust-passwords");

    if present(&old)?{
        if present(&vault)?{
            return Err(invalid("Có cả kho cũ và FileLock. Giữ nguyên cả hai để kiểm tra, không tự ghi đè."));
        }
        // An active Store holds a directory handle denying DELETE, which
        // blocks this move. Validate owner, protected DACL and guard first.
        let dir=win_fs::movable_store_dir(&old)?;
        let marker=win_fs::pin(&old.join("store.guard"),false)?;
        drop(marker);
        win_fs::rename_held(&dir,&vault)?;
        drop(dir);
    }
    Store::open(vault)
}
// A 128-bit random key, encoded as eight groups of four hexadecimal digits.
// Only the authenticated ciphertext is persisted. The code is never logged.
use aes_gcm::{aead::{AeadInPlace,KeyInit},Aes128Gcm,Nonce,Tag};
const ENVELOPE:&[u8]=b"FL-RECOVERY\x01";
pub struct BackupCode(Zeroizing<[u8;16]>);
impl BackupCode{
    pub fn generate()->io::Result<Self>{
        let mut bytes=Zeroizing::new([0u8;16]);
        openssl::rand::rand_bytes(&mut bytes[..]).map_err(io::Error::other)?;
        Ok(Self(bytes))
    }
    pub fn display_once(&self)->Zeroizing<String>{
        use std::fmt::Write as _;
        let mut s=Zeroizing::new(String::with_capacity(39));
        for (i,b) in self.0.iter().enumerate(){
            if i>0 && i%2==0{s.push('-');}
            write!(&mut *s,"{b:02X}").unwrap();
        }
        s
    }
    pub fn parse(text:&[u8])->Option<Self>{
        let mut out=Zeroizing::new([0u8;16]);
        let mut n=0;
        for &b in text{
            if b==b'-'||b.is_ascii_whitespace(){continue;}
            if n>=32{return None;}
            let v=(b as char).to_digit(16)? as u8;
            out[n/2]=(out[n/2]<<4)|v;n+=1;
        }
        (n==32).then_some(Self(out))
    }
    pub fn matches(&self,text:&[u8])->bool{
        Self::parse(text).is_some_and(|c|openssl::memcmp::eq(&self.0[..],&c.0[..]))
    }
    fn cipher(&self)->Aes128Gcm{Aes128Gcm::new_from_slice(&self.0[..]).expect("fixed 16-byte key")}
}
// Old records are plain DPAPI blobs. New records store the DPAPI blob and
// a separate AES-GCM copy under the backup key in one atomic file.
fn split_record(raw:&[u8])->io::Result<(&[u8],Option<&[u8]>)>{
    let Some(b)=raw.strip_prefix(ENVELOPE) else{return Ok((raw,None));};
    if b.len()<4{return Err(invalid("Bản lưu bị cắt"));}
    let n=u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
    if n==0||n>b.len()-4||!(29..=4124).contains(&(b.len()-4-n)){return Err(invalid("Bản lưu không hợp lệ"));}
    Ok((&b[4..4+n],Some(&b[4+n..])))
}
fn seal_record(k:&str,password:&[u8],code:&BackupCode)->io::Result<Vec<u8>>{
    let blob=dpapi::protect(&pack(k,password)?)?;
    let mut nonce=[0u8;12];openssl::rand::rand_bytes(&mut nonce).map_err(io::Error::other)?;
    let mut secret=Zeroizing::new(password.to_vec());
    let tag=code.cipher().encrypt_in_place_detached(Nonce::from_slice(&nonce),k.as_bytes(),&mut secret[..])
        .map_err(|_|invalid("Không tạo được bản khôi phục"))?;
    let mut out=ENVELOPE.to_vec();
    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());out.extend_from_slice(&blob);
    out.extend_from_slice(&nonce);out.extend_from_slice(&tag);out.extend_from_slice(&secret);
    Ok(out)
}
fn open_recovery(k:&str,raw:&[u8],code:&BackupCode)->io::Result<Zeroizing<Vec<u8>>>{
    let (_,sealed)=split_record(raw)?;
    let sealed=sealed.ok_or_else(||invalid("Chưa tạo mã dự phòng cho mật khẩu này."))?;
    let mut secret=Zeroizing::new(sealed[28..].to_vec());
    code.cipher().decrypt_in_place_detached(Nonce::from_slice(&sealed[..12]),k.as_bytes(),&mut secret[..],Tag::from_slice(&sealed[12..28]))
        .map_err(|_|invalid("Mã dự phòng không đúng hoặc bản lưu bị hỏng."))?;
    if secret.contains(&0)||std::str::from_utf8(&secret).is_err(){return Err(invalid("Mật khẩu lưu không hợp lệ"));}
    Ok(secret)
}
pub fn recover(path:&Path,text:&[u8])->io::Result<Zeroizing<Vec<u8>>>{
    let code=BackupCode::parse(text).ok_or_else(||invalid("Mã dự phòng gồm 32 ký tự 0–9 và A–F."))?;
    let k=key(path)?;let store=open()?;
    let raw=store.raw(&store.path(&k),MAX_RECORD)?.ok_or_else(||invalid("Không tìm thấy bản lưu."))?;
    open_recovery(&k,&raw,&code)
}
pub fn has_backup(path:&Path)->io::Result<bool>{
    let k=key(path)?;let store=open()?;
    match store.raw(&store.path(&k),MAX_RECORD)?{
        Some(raw)=>Ok(split_record(&raw)?.1.is_some()),
        None=>Ok(false)
    }
}

struct Store{root:PathBuf,_parents:Vec<File>,_dir:File,_lock:File}
impl Store{
    fn open(root:PathBuf)->io::Result<Self>{
        let parent=root.parent().ok_or_else(||invalid("Thiếu thư mục cha settings"))?;
        let parents=win_fs::pin_parents(parent)?;
        let dir=match fs::symlink_metadata(&root){Ok(_)=>win_fs::private_store_dir(&root,false)?,Err(e) if e.kind()==io::ErrorKind::NotFound=>win_fs::private_store_dir(&root,true)?,Err(e)=>return Err(e)};
        // Guard all cooperating processes. OPEN_REPARSE_POINT and inspect the
        // actual opened file. No lock file is ever deleted or truncated.
        let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).share_mode(0).custom_flags(0x00200000).open(root.join("store.guard"))?;
        win_fs::inspect_file(&lock)?;
        Ok(Self{root,_parents:parents,_dir:dir,_lock:lock})
    }
    fn path(&self,k:&str)->PathBuf{self.root.join(record_name(k))}
    fn raw(&self,path:&Path,max:u64)->io::Result<Option<Zeroizing<Vec<u8>>>>{
        let f=match win_fs::pin(path,false){Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)};
        if f.metadata()?.len()>max{return Err(invalid("Record quá lớn"));}
        let mut b=Zeroizing::new(Vec::new());f.take(max+1).read_to_end(&mut b)?;
        if b.len()as u64>max{return Err(invalid("Record quá lớn"));}
        Ok(Some(b))
    }
    fn read_blob(&self,path:&Path,max:u64)->io::Result<Option<Zeroizing<Vec<u8>>>>{
        self.raw(path,max)?.map(|b|dpapi::unprotect(&b)).transpose()
    }
    fn read(&self,k:&str)->io::Result<Option<Zeroizing<Vec<u8>>>>{
        self.raw(&self.path(k),MAX_RECORD)?.map(|b|{
            let (blob,_)=split_record(&b)?;
            unpack(k,&dpapi::unprotect(blob)?)
        }).transpose()
    }
    fn write_blob(&self,p:&Path,plain:&[u8])->io::Result<()>{self.write_raw(p,&dpapi::protect(plain)?)}
    fn write_raw(&self,p:&Path,blob:&[u8])->io::Result<()>{
        match fs::symlink_metadata(&p){Ok(_)=>{let _=win_fs::pin(&p,false)?;},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
        let mut r=[0u8;16];openssl::rand::rand_bytes(&mut r).map_err(io::Error::other)?;
        let tmp=self.root.join(format!("pending-{}",r.iter().map(|b|format!("{b:02x}")).collect::<String>()));
        let mut f=OpenOptions::new().write(true).create_new(true).share_mode(0).custom_flags(0x00200000).open(&tmp)?;
        // Keep any interrupted temporary record encrypted with DPAPI; never
        // truncate the active record before the new record is flushed.
        f.write_all(blob)?;f.sync_all()?;drop(f);fs::rename(&tmp,&p).map_err(|e|io::Error::new(e.kind(),format!("Không publish được record DPAPI: {e}")))?;
        Ok(())
    }
    fn enroll(&self,k:&str,password:&[u8],code:&BackupCode)->io::Result<()>{
        let bytes=seal_record(k,password,code)?;
        if open_recovery(k,&bytes,code)?.as_slice()!=password{return Err(invalid("Lỗi kiểm tra mã dự phòng"));}
        self.write_raw(&self.path(k),&bytes)?;
        let actual=self.raw(&self.path(k),MAX_RECORD)?.ok_or_else(||invalid("Thiếu bản lưu"))?;
        if *actual!=bytes||self.read(k)?.as_deref().map(Vec::as_slice)!=Some(password){return Err(invalid("Không xác minh được bản lưu"));}
        Ok(())
    }
    fn write(&self,k:&str,password:&[u8])->io::Result<SaveStatus>{
        // Preserve the existing backup across lock / unlock with the same password.
        if let Ok(Some(old))=self.read(k){
            if old.len()==password.len()&&openssl::memcmp::eq(&old,password){return Ok(SaveStatus::Unchanged);}
        }
        self.write_blob(&self.path(k),&pack(k,password)?)?;
        if self.read(k)?.as_ref().map(|x|x.as_slice())!=Some(password){return Err(invalid("Không xác minh được mật khẩu đã lưu"));}Ok(SaveStatus::Saved)
    }
    fn forget(&self,k:&str)->io::Result<()> {
        let p=self.path(k);let f=match win_fs::pin_for_verified_removal(&p,false){Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e)};win_fs::remove_verified_entry(&f,false)?;drop(f);Ok(())
    }
}
fn open()->io::Result<Store>{
    let base=std::env::var_os("LOCALAPPDATA").ok_or_else(||invalid("Không tìm thấy LOCALAPPDATA"))?;
    open_at(Path::new(&base))
}
// Only explicitly selected paths are persisted. No password, log, command
// line, or auto-execution state is included in this separate DPAPI record.
const UI_MAGIC:&[u8]=b"FileLock-Rust-ui\0";
const UI_MAX:u64=512*1024;
fn pack_ui(paths:&[String;3])->io::Result<Zeroizing<Vec<u8>>>{
    let mut b=Zeroizing::new(UI_MAGIC.to_vec());
    for p in paths{
        if p.len()>131068||p.contains('\0')||p.encode_utf16().count()>32767{return Err(invalid("Đường dẫn cấu hình quá dài hoặc không hợp lệ"));}
        b.extend_from_slice(&(p.len()as u32).to_le_bytes());b.extend_from_slice(p.as_bytes());
    }Ok(b)
}
fn unpack_ui(b:&[u8])->io::Result<[String;3]>{
    let mut b=b.strip_prefix(UI_MAGIC).ok_or_else(||invalid("Sai định dạng cấu hình"))?;
    let mut paths=[String::new(),String::new(),String::new()];
    for p in &mut paths{
        let n=u32::from_le_bytes(b.get(..4).ok_or_else(||invalid("Thiếu độ dài cấu hình"))?.try_into().unwrap())as usize;
        b=&b[4..];if n>131068||n>b.len(){return Err(invalid("Độ dài cấu hình không hợp lệ"));}
        *p=std::str::from_utf8(&b[..n]).map_err(|_|invalid("Cấu hình không phải Unicode"))?.to_owned();b=&b[n..];
    }
    if !b.is_empty(){return Err(invalid("Cấu hình chứa dữ liệu thừa"));}
    pack_ui(&paths)?;Ok(paths)
}
impl Store{
    fn read_ui(&self)->io::Result<Option<[String;3]>>{
        self.read_blob(&self.root.join("ui-settings.dpapi"),UI_MAX)?.map(|b|unpack_ui(&b)).transpose()
    }
    fn write_ui(&self,paths:&[String;3])->io::Result<()>{
        self.write_blob(&self.root.join("ui-settings.dpapi"),&pack_ui(paths)?)?;
        if self.read_ui()?.as_ref()!=Some(paths){return Err(invalid("Không xác minh được cấu hình lưu"));}Ok(())
    }
}
pub fn load_ui_paths()->io::Result<Option<[String;3]>>{open()?.read_ui()}
pub fn save_ui_paths(paths:&[String;3])->io::Result<()>{open()?.write_ui(paths)}

/// UI-only indication of an existing record. Never decrypts a password.
pub fn has_record(path:&Path)->io::Result<bool>{
    let k=key(path)?;
    let store=open()?;
    match win_fs::pin(&store.path(&k),false){
        Ok(f)=>Ok(f.metadata()?.len()>0&&f.metadata()?.len()<=MAX_RECORD),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),
        Err(e)=>Err(e)
    }
}
pub fn load(path:&Path)->io::Result<Option<Zeroizing<Vec<u8>>>>{open()?.read(&key(path)?)}
pub fn remember_with_backup(path:&Path,password:&[u8],code:&BackupCode)->io::Result<()>{
    open()?.enroll(&key(path)?,password,code)
}
#[derive(Debug,PartialEq,Eq)]
pub enum SaveStatus{Saved,Unchanged}
pub fn remember_status(path:&Path,password:&[u8])->io::Result<SaveStatus>{open()?.write(&key(path)?,password)}
pub fn remember(path:&Path,password:&[u8])->io::Result<()>{remember_status(path,password).map(drop)}
pub fn forget(path:&Path)->io::Result<()>{open()?.forget(&key(path)?)}
fn require_open(path:&Path)->io::Result<()> {
    let p=PathBuf::from(key(path)?);let _parents=win_fs::pin_parents(p.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?)?;let _dir=win_fs::pin(&p,true)?;
    for suffix in [".lock",".lock-recovery",".lock-journal"]{let mut name=p.as_os_str().to_os_string();name.push(suffix);match fs::symlink_metadata(PathBuf::from(name)){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e),Ok(_)=>return Err(invalid("Phải mở khóa và xử lý bản phục hồi trước khi đổi mật khẩu"))}}
    Ok(())
}
pub fn change(path:&Path,old:&[u8],new:&[u8],code:&BackupCode)->io::Result<()> {
    require_open(path)?;let k=key(path)?;let store=open()?;let saved=store.read(&k)?.ok_or_else(||invalid("Chưa có mật khẩu đã lưu"))?;
    if saved.len()!=old.len()||!openssl::memcmp::eq(&saved,old){return Err(invalid("Mật khẩu hiện tại không đúng"));}
    if new==old||std::str::from_utf8(new).map(|s|s.chars().count()).unwrap_or(0)<8{return Err(invalid("Mật khẩu mới phải khác mật khẩu cũ và dài ít nhất 8 ký tự"));}
    require_open(path)?;store.enroll(&k,new,code)
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn ui_record_is_separate_and_bounded(){
        let paths=[r"C:\Tệp 日本語".to_owned(),r"C:\Chrome\Default".to_owned(),String::new()];
        let b=pack_ui(&paths).unwrap();assert_eq!(unpack_ui(&b).unwrap(),paths);
        assert!(unpack_ui(&b[..b.len()-1]).is_err());assert!(unpack_ui(&pack("path",b"password").unwrap()).is_err());
        assert!(pack_ui(&["a\0b".to_owned(),String::new(),String::new()]).is_err());
    }
    #[test]fn key_suffix_and_case(){assert_eq!(key(Path::new(r"c:\Test\Folder.lock")).unwrap(),key(Path::new(r"C:\Test\Folder")).unwrap());assert_ne!(key(Path::new(r"C:\Test\Folder")).unwrap(),key(Path::new(r"C:\Test\folder")).unwrap());assert!(key(Path::new("relative")).is_err());}
    #[test]fn bound_record(){let b=pack("path",b"some-password").unwrap();assert_eq!(unpack("path",&b).unwrap().as_slice(),b"some-password");assert!(unpack("other",&b).is_err());assert!(unpack("path",&b[..MAGIC.len()+2]).is_err());}
    #[test]fn migrate_private_vault_without_overwriting_siblings_or_another_store(){
        let mut rnd=[0;16];openssl::rand::rand_bytes(&mut rnd).unwrap();
        let base=std::env::temp_dir().join(format!("fl-vault-{:032x}",u128::from_le_bytes(rnd)));
        let app=base.join("FileLock");fs::create_dir_all(&base).unwrap();
        fs::write(base.join("unrelated.txt"),b"untouched").unwrap();
        let old=base.join("FileLock-Rust-passwords");
        let store=Store::open(old.clone()).unwrap();
        let code=BackupCode::generate().unwrap();
        store.enroll("test",b"synthetic-password",&code).unwrap();
        store.write("test",b"synthetic-password").unwrap();
        store.write_ui(&["folder".into(),"profile".into(),"chrome".into()]).unwrap();
        assert!(open_at(&base).is_err());
        drop(store);
        for _ in 0..2{
            let migrated=open_at(&base).unwrap();
            let raw=migrated.raw(&migrated.path("test"),MAX_RECORD).unwrap().unwrap();
            assert_eq!(open_recovery("test",&raw,&code).unwrap().as_slice(),b"synthetic-password");
            assert_eq!(migrated.read("test").unwrap().unwrap().as_slice(),b"synthetic-password");
            assert_eq!(migrated.read_ui().unwrap().unwrap()[0],"folder");
        }
        assert!(!old.exists());
        assert_eq!(fs::read(base.join("unrelated.txt")).unwrap(),b"untouched");
        Store::open(old.clone()).unwrap().write("test",b"other").unwrap();
        assert!(open_at(&base).is_err());
        assert!(old.exists()&&app.exists());
        fs::remove_dir_all(base).unwrap();
    }
    #[test]fn backup_code_rotation_binding_and_tampering(){
        let code=BackupCode::generate().unwrap();let formatted=code.display_once();
        assert_eq!(formatted.len(),39);assert!(code.matches(formatted.to_ascii_lowercase().as_bytes()));
        assert!(!code.matches(b"short"));assert!(!code.matches(b"ZZZZ"));
        let other=BackupCode::generate().unwrap();
        let mut b=seal_record("A",b"example-password",&code).unwrap();
        assert_eq!(open_recovery("A",&b,&code).unwrap().as_slice(),b"example-password");
        assert!(open_recovery("B",&b,&code).is_err());
        assert!(open_recovery("A",&b,&other).is_err());
        for n in 0..b.len(){assert!(open_recovery("A",&b[..n],&code).is_err());}
        *b.last_mut().unwrap()^=1;assert!(open_recovery("A",&b,&code).is_err());
        let b=seal_record("A",b"changed-password",&other).unwrap();
        assert!(open_recovery("A",&b,&code).is_err());
    }
    #[test]fn store_roundtrip(){let mut rnd=[0;16];openssl::rand::rand_bytes(&mut rnd).unwrap();let p=std::env::temp_dir().join(format!("filelock-pw-test-{}",rnd.iter().map(|x|format!("{x:02x}")).collect::<String>()));{let s=Store::open(p.clone()).unwrap();assert!(s.read("a").unwrap().is_none());assert_eq!(s.write("a",b"test-password").unwrap(),SaveStatus::Saved);assert_eq!(s.write("a",b"test-password").unwrap(),SaveStatus::Unchanged);assert_eq!(s.read("a").unwrap().unwrap().as_slice(),b"test-password");assert!(Store::open(p.clone()).is_err());s.write("a",b"new-password").unwrap();assert_eq!(s.read("a").unwrap().unwrap().as_slice(),b"new-password");fs::copy(s.path("a"),s.path("b")).unwrap();assert!(s.read("b").is_err());s.forget("a").unwrap();assert!(s.read("a").unwrap().is_none());let paths=["folder".to_owned(),"profile".to_owned(),"chrome".to_owned()];s.write_ui(&paths).unwrap();assert_eq!(s.read_ui().unwrap(),Some(paths));} {let s=Store::open(p.clone()).unwrap();assert!(s.read("a").unwrap().is_none());assert_eq!(s.read_ui().unwrap().unwrap()[1],"profile");}fs::remove_dir_all(p).unwrap();}
}


// ACL records are separate from passwords and bound to a file identity.
// Only a fixed hexadecimal identity can form a record filename.
fn acl_path(store:&Store,id:&str)->io::Result<PathBuf>{
    if id.len()!=40||!id.bytes().all(|x|x.is_ascii_hexdigit()){return Err(invalid("Nhận dạng ACL không hợp lệ"));}
    Ok(store.root.join(format!("acl-{id}.dpapi")))
}
pub(crate) fn load_acl(id:&str)->io::Result<Option<Zeroizing<Vec<u8>>>>{
    let store=open()?;store.read_blob(&acl_path(&store,id)?,512*1024)
}
pub(crate) fn save_acl(id:&str,data:&[u8])->io::Result<()>{
    let store=open()?;let path=acl_path(&store,id)?;
    store.write_blob(&path,data)?;
    if store.read_blob(&path,512*1024)?.as_deref().map(|x|x.as_slice())!=Some(data){return Err(invalid("Không xác minh được hồ sơ ACL"));}
    Ok(())
}


const AUTO_MAGIC:&[u8]=b"FileLock-Rust-auto\0";
pub fn load_auto_launch()->io::Result<bool>{
    let s=open()?;let Some(b)=s.read_blob(&s.root.join("auto-launch.dpapi"),4096)? else{return Ok(false);};
    match b.strip_prefix(AUTO_MAGIC){Some([0])=>Ok(false),Some([1])=>Ok(true),_=>Err(invalid("Tùy chọn Chrome không hợp lệ"))}
}
pub fn save_auto_launch(value:bool)->io::Result<()>{
    let s=open()?;let mut b=AUTO_MAGIC.to_vec();b.push(u8::from(value));s.write_blob(&s.root.join("auto-launch.dpapi"),&b)
}

pub(crate) fn forget_acl(id:&str)->io::Result<()>{
    let s=open()?;let p=acl_path(&s,id)?;
    let f=match win_fs::pin_for_verified_removal(&p,false){Ok(f)=>f,Err(e)if e.kind()==io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e)};
    win_fs::remove_verified_entry(&f,false)?;drop(f);Ok(())
}
