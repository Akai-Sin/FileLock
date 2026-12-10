//! Python-compatible revision 01 streaming AES-GCM plus Rust revision 03 decoding.
//! Revision 01 authenticates the entire stream before any private restoration.
//! Revision 03 retains independent authenticated frames and mandatory final frame.
use aes_gcm::{aead::{AeadInPlace,KeyInit},Aes256Gcm,Nonce,Tag};
use argon2::{Argon2,Algorithm,Version,Params,Block};
use hkdf::Hkdf;
use sha2::Sha256;
use openssl::{hash::{Hasher,MessageDigest},rand::rand_bytes};
use std::{io::{self,Read,Seek,SeekFrom,Write},path::Path,fs::OpenOptions};
use zeroize::{Zeroize,Zeroizing};

pub const MAGIC:&[u8;10]=b"FILELOCK\0\x03";
pub const PYTHON_MAGIC:&[u8;10]=b"FILELOCK\0\x01";
const PYTHON_HEADER:usize=38;
pub const PYTHON_MAX_STREAM:u64=60*1024*1024*1024;
const OLD_RUST_MAGIC:&[u8;10]=b"FILELOCK\0\x02";
const PREFIX:usize=62; // magic, salt32, frame nonce prefix8, wrapping nonce12
pub const HEADER:usize=110; // prefix + wrapped DEK32 + GCM tag16
const EPOCH_FRAMES:u32=256; // at most 1 GiB of plaintext per epoch key
const KDF_KIB:u32=2*1024*1024;
const KDF_LANES:u32=4;
pub const BLOCK:usize=4*1024*1024;
pub const MAX_STREAM:u64=1024*1024*1024*1024;
const MAX_FRAMES:u32=1_048_576;
const TAG:usize=16;
const FRAME_OVERHEAD:usize=4+TAG;
pub const MIN_ARCHIVE:usize=HEADER+FRAME_OVERHEAD;
fn invalid(msg:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,msg)}
fn crypto(e:openssl::error::ErrorStack)->io::Error{io::Error::other(e)}
fn auth_error()->io::Error{invalid("Mật khẩu sai hoặc khối dữ liệu bị thay đổi")}
// Dedicated heap allocation, never move the key bytes after locking.
// Failure to lock is an error on Windows; no silent security downgrade.
#[cfg(windows)]
struct Secret{bytes:std::ptr::NonNull<[u8;32]>}
// SAFETY: unique, owned VirtualAlloc region; moving ownership between threads
// does not move bytes or invalidate the process-wide VirtualLock. No Sync.
#[cfg(windows)]unsafe impl Send for Secret{}
#[cfg(not(windows))]
struct Secret{bytes:Box<[u8;32]>}
impl Secret{
    fn new()->io::Result<Self>{
        #[cfg(windows)]{
            use windows_sys::Win32::System::Memory::{VirtualAlloc,VirtualLock,VirtualFree,MEM_COMMIT,MEM_RESERVE,MEM_RELEASE,PAGE_READWRITE};
            let p=unsafe{VirtualAlloc(std::ptr::null(),32,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE)};
            let bytes=std::ptr::NonNull::new(p.cast::<[u8;32]>()).ok_or_else(io::Error::last_os_error)?;
            if unsafe{VirtualLock(p,32)}==0{let e=io::Error::last_os_error();unsafe{VirtualFree(p,0,MEM_RELEASE);}return Err(e);}
            Ok(Self{bytes})
        }
        #[cfg(not(windows))]
        {Ok(Self{bytes:Box::new([0;32])})}
    }
    fn get(&self)->&[u8;32]{
        #[cfg(windows)]{unsafe{self.bytes.as_ref()}}
        #[cfg(not(windows))]{&self.bytes}
    }
    fn get_mut(&mut self)->&mut [u8;32]{
        #[cfg(windows)]{unsafe{self.bytes.as_mut()}}
        #[cfg(not(windows))]{&mut self.bytes}
    }
}
impl Drop for Secret{
    fn drop(&mut self){
        self.get_mut().zeroize();
        #[cfg(windows)]unsafe{
            use windows_sys::Win32::System::Memory::{VirtualUnlock,VirtualFree,MEM_RELEASE};
            let p=self.bytes.as_ptr().cast();VirtualUnlock(p,32);VirtualFree(p,0,MEM_RELEASE);
        }
    }
}
fn derive(password:&[u8],salt:&[u8])->io::Result<Secret>{
    if password.is_empty()||password.len()>4096{return Err(invalid("Mật khẩu không hợp lệ"));}
    // Serialize expensive KDFs inside this process. Never downgrade silently.
    static KDF:std::sync::Mutex<()>=std::sync::Mutex::new(());
    let _guard=KDF.lock().map_err(|_|invalid("Argon2id worker bị gián đoạn"))?;
    let params=Params::new(KDF_KIB,1,KDF_LANES,Some(32)).map_err(|_|invalid("Cấu hình Argon2id lỗi"))?;
    let mut key=Secret::new()?;
    let mut memory=Vec::<Block>::new();
    memory.try_reserve_exact(KDF_KIB as usize).map_err(|_|io::Error::other("Không đủ RAM cho Argon2id 2 GiB"))?;
    memory.resize(KDF_KIB as usize,Block::default());
    let mut memory=Zeroizing::new(memory);
    Argon2::new(Algorithm::Argon2id,Version::V0x13,params).hash_password_into_with_memory(password,salt,&mut key.get_mut()[..],&mut memory[..]).map_err(|_|invalid("Không dẫn xuất được khóa Argon2id"))?;
    Ok(key)
}
fn wrap_cipher(kek:&Secret)->io::Result<Aes256Gcm>{
    Aes256Gcm::new_from_slice(&kek.get()[..]).map_err(|_|invalid("Không tạo được khóa bọc"))
}
fn make_header(password:&[u8])->io::Result<([u8;HEADER],Secret)>{
    let mut header=[0;HEADER];header[..10].copy_from_slice(MAGIC);rand_bytes(&mut header[10..PREFIX]).map_err(crypto)?;
    let mut dek=Secret::new()?;rand_bytes(&mut dek.get_mut()[..]).map_err(crypto)?;
    let kek=derive(password,&header[10..42])?;
    let cipher=wrap_cipher(&kek)?;
    let mut wrapped=Zeroizing::new([0u8;32]);wrapped.copy_from_slice(&dek.get()[..]);
    let tag=cipher.encrypt_in_place_detached(Nonce::from_slice(&header[50..62]),&header[..PREFIX],&mut wrapped[..]).map_err(|_|invalid("Không bọc được khóa dữ liệu"))?;
    header[PREFIX..PREFIX+32].copy_from_slice(&wrapped[..]);header[PREFIX+32..].copy_from_slice(&tag);
    Ok((header,dek))
}
fn unwrap_header(password:&[u8],header:&[u8;HEADER])->io::Result<Secret>{
    let kek=derive(password,&header[10..42])?;
    let cipher=wrap_cipher(&kek)?;
    let mut dek=Secret::new()?;dek.get_mut().copy_from_slice(&header[PREFIX..PREFIX+32]);
    cipher.decrypt_in_place_detached(Nonce::from_slice(&header[50..62]),&header[..PREFIX],&mut dek.get_mut()[..],Tag::from_slice(&header[PREFIX+32..])).map_err(|_|auth_error())?;
    Ok(dek)
}
struct EpochCipher{dek:Secret,current:Option<(u32,Aes256Gcm)>}
impl EpochCipher{
    fn new(dek:Secret)->Self{Self{dek,current:None}}
    fn get(&mut self,index:u32)->io::Result<&Aes256Gcm>{
        let epoch=index/EPOCH_FRAMES;
        if self.current.as_ref().map(|x|x.0)!=Some(epoch){
            let mut info=b"FileLock-v3-data-epoch!".to_vec();info.extend_from_slice(&epoch.to_be_bytes());
            let hk=Hkdf::<Sha256>::new(Some(b"FileLock-v3-data"),&self.dek.get()[..]);
            let mut key=Secret::new()?;hk.expand(&info,&mut key.get_mut()[..]).map_err(|_|invalid("Không dẫn xuất được khóa phân đoạn"))?;
            self.current=Some((epoch,Aes256Gcm::new_from_slice(&key.get()[..]).map_err(|_|invalid("Không tạo được khóa phân đoạn"))?));
        }
        Ok(&self.current.as_ref().unwrap().1)
    }
}
fn nonce(header:&[u8;HEADER],index:u32)->[u8;12]{
    let mut b=[0;12];b[..8].copy_from_slice(&header[42..50]);b[8..].copy_from_slice(&index.to_be_bytes());b
}
fn aad(header:&[u8;HEADER],index:u32,len:u32)->[u8;HEADER+8]{
    let mut b=[0;HEADER+8];b[..HEADER].copy_from_slice(header);
    b[HEADER..HEADER+4].copy_from_slice(&index.to_be_bytes());
    b[HEADER+4..].copy_from_slice(&len.to_le_bytes());b
}
fn digest(mut hash:Hasher,size:u64)->io::Result<Verified>{
    let hash=hash.finish().map_err(crypto)?;let mut result=[0;32];result.copy_from_slice(hash.as_ref());
    Ok(Verified{plaintext_bytes:size,tar_sha256:result})
}
#[derive(Debug,PartialEq,Eq)]
pub struct Verified{pub plaintext_bytes:u64,pub tar_sha256:[u8;32]}

pub fn authenticate<R:Read+Seek>(input:&mut R,password:&[u8])->io::Result<Verified>{
    ArchiveSession::open(input,password)?.verify(input)
}
// Each frame is authenticated before output. The final frame and EOF are
// still required before the caller may publish any private staging data.
pub(crate) fn decrypt_into<R:Read+Seek,W:Write>(input:&mut R,password:&[u8],output:&mut W)->io::Result<Verified>{
    ArchiveSession::open(input,password)?.decrypt(input,output)
}
// Private transaction-scoped DEK. No global cache, no password persistence,
// no public API accepting a pre-derived key in place of a password.
struct V3Session{header:[u8;HEADER],cipher:EpochCipher}
fn read_header<R:Read+Seek>(input:&mut R)->io::Result<([u8;HEADER],u64)>{
    let total=input.seek(SeekFrom::End(0))?;
    input.seek(SeekFrom::Start(0))?;
    let mut magic=[0;10];input.read_exact(&mut magic)?;
    if &magic==OLD_RUST_MAGIC{return Err(invalid("Định dạng .lock cũ; dùng FileLock cũ để mở khóa rồi khóa lại bằng bản Rust."));}
    if &magic!=MAGIC{return Err(invalid("Định dạng FileLock không hợp lệ hoặc chưa hỗ trợ"));}
    if total<MIN_ARCHIVE as u64||total>HEADER as u64+MAX_STREAM+(MAX_FRAMES as u64+1)*FRAME_OVERHEAD as u64{return Err(invalid("Kích thước archive không hợp lệ"));}
    let mut header=[0;HEADER];header[..10].copy_from_slice(&magic);input.read_exact(&mut header[10..])?;
    Ok((header,total))
}
impl V3Session{
    fn open<R:Read+Seek>(input:&mut R,password:&[u8])->io::Result<Self>{
        let (header,_)=read_header(input)?;
        let cipher=EpochCipher::new(unwrap_header(password,&header)?);
        Ok(Self{header,cipher})
    }
    pub(crate) fn verify<R:Read+Seek>(&mut self,input:&mut R)->io::Result<Verified>{
        self.decrypt(input,&mut io::sink())
    }
    pub(crate) fn decrypt<R:Read+Seek,W:Write>(&mut self,input:&mut R,output:&mut W)->io::Result<Verified>{
    let (header,total)=read_header(input)?;
    if header!=self.header{return Err(invalid("Header archive đã thay đổi trong giao dịch"));}
    let cipher=&mut self.cipher;
    let mut buffer=Zeroizing::new(vec![0u8;BLOCK]);
    let mut hash=Hasher::new(MessageDigest::sha256()).map_err(crypto)?;
    let(mut size,mut index,mut pos)=(0u64,0u32,HEADER as u64);
    loop{
        if pos.checked_add(FRAME_OVERHEAD as u64).filter(|n|*n<=total).is_none(){return Err(invalid("Thiếu khối kết thúc hoặc archive bị cắt"));}
        let mut raw=[0;4];input.read_exact(&mut raw)?;let len=u32::from_le_bytes(raw);let n=len as usize;
        if n>BLOCK||index>MAX_FRAMES||(n!=0&&index==MAX_FRAMES){return Err(invalid("Khối dữ liệu vượt giới hạn"));}
        pos=pos.checked_add(FRAME_OVERHEAD as u64+n as u64).filter(|p|*p<=total).ok_or_else(||invalid("Khối dữ liệu bị cắt"))?;
        size=size.checked_add(n as u64).filter(|n|*n<=MAX_STREAM).ok_or_else(||invalid("Archive vượt 1 TiB"))?;
        input.read_exact(&mut buffer[..n])?;let mut tag=[0;TAG];input.read_exact(&mut tag)?;
        let nonce=nonce(&header,index);let aad=aad(&header,index,len);
        cipher.get(index)?.decrypt_in_place_detached(Nonce::from_slice(&nonce),&aad,&mut buffer[..n],Tag::from_slice(&tag)).map_err(|_|auth_error())?;
        if n==0{
            if pos!=total{return Err(invalid("Có dữ liệu thừa sau khối kết thúc"));}
            return digest(hash,size);
        }
        hash.update(&buffer[..n]).map_err(crypto)?;output.write_all(&buffer[..n])?;
        buffer[..n].zeroize();index+=1;
    }
    }
}

// Revision 01 is the original Python wire format. Full-stream GCM, no
// compression, header authenticated as AAD, random 16-byte salt and 12-byte IV.
// Keep the password-derived key only in the operation's locked Secret.
fn python_key(password:&[u8],salt:&[u8])->io::Result<Secret>{
    if password.is_empty()||password.len()>4096{return Err(invalid("Mật khẩu không hợp lệ"));}
    static KDF:std::sync::Mutex<()>=std::sync::Mutex::new(());
    let _guard=KDF.lock().map_err(|_|invalid("scrypt worker bị gián đoạn"))?;
    let mut key=Secret::new()?;
    openssl::pkcs5::scrypt(password,salt,1<<17,8,1,256*1024*1024,key.get_mut()).map_err(crypto)?;
    Ok(key)
}
fn python_header<R:Read+Seek>(input:&mut R)->io::Result<([u8;PYTHON_HEADER],u64)>{
    let total=input.seek(SeekFrom::End(0))?;input.seek(SeekFrom::Start(0))?;
    if total<(PYTHON_HEADER+TAG)as u64||total>(PYTHON_HEADER+TAG)as u64+PYTHON_MAX_STREAM{return Err(invalid("Kích thước archive Python không hợp lệ"));}
    let mut header=[0;PYTHON_HEADER];input.read_exact(&mut header)?;
    if &header[..10]!=PYTHON_MAGIC{return Err(invalid("Định dạng Python không hợp lệ"));}
    Ok((header,total-(PYTHON_HEADER+TAG)as u64))
}
fn python_crypter(header:&[u8;PYTHON_HEADER],key:&Secret,mode:openssl::symm::Mode)->io::Result<openssl::symm::Crypter>{
    let mut c=openssl::symm::Crypter::new(openssl::symm::Cipher::aes_256_gcm(),mode,key.get(),Some(&header[26..])).map_err(crypto)?;
    c.pad(false);c.aad_update(header).map_err(crypto)?;Ok(c)
}
struct PythonSession{header:[u8;PYTHON_HEADER],key:Secret,verified:bool}
impl PythonSession{
    fn open<R:Read+Seek>(input:&mut R,password:&[u8])->io::Result<Self>{
        let (header,_)=python_header(input)?;let key=python_key(password,&header[10..26])?;
        Ok(Self{header,key,verified:false})
    }
    fn pass<R:Read+Seek,W:Write>(&self,input:&mut R,output:&mut W)->io::Result<Verified>{
        let (header,size)=python_header(input)?;
        if header!=self.header{return Err(invalid("Header archive đã thay đổi trong giao dịch"));}
        let mut c=python_crypter(&header,&self.key,openssl::symm::Mode::Decrypt)?;
        let mut tag=[0;TAG];input.seek(SeekFrom::End(-(TAG as i64)))?;input.read_exact(&mut tag)?;input.seek(SeekFrom::Start(PYTHON_HEADER as u64))?;
        c.set_tag(&tag).map_err(crypto)?;
        let mut raw=vec![0u8;BLOCK];let mut plain=Zeroizing::new(vec![0u8;BLOCK+16]);
        let mut h=Hasher::new(MessageDigest::sha256()).map_err(crypto)?;
        let mut left=size;let mut count=0u64;
        while left>0{
            let n=left.min(BLOCK as u64)as usize;input.read_exact(&mut raw[..n])?;
            let got=c.update(&raw[..n],&mut plain[..]).map_err(crypto)?;
            h.update(&plain[..got]).map_err(crypto)?;output.write_all(&plain[..got])?;plain[..got].zeroize();
            count+=got as u64;left-=n as u64;
        }
        let got=c.finalize(&mut plain[..]).map_err(|_|auth_error())?;
        h.update(&plain[..got]).map_err(crypto)?;output.write_all(&plain[..got])?;
        count+=got as u64;if count!=size{return Err(invalid("Kích thước luồng GCM không khớp"));}
        let mut last=[0;TAG];input.read_exact(&mut last)?;
        if last!=tag||input.seek(SeekFrom::End(0))?!=size+(PYTHON_HEADER+TAG)as u64{return Err(invalid("Archive đã thay đổi"));}
        digest(h,count)
    }
    fn verify<R:Read+Seek>(&mut self,input:&mut R)->io::Result<Verified>{
        self.verified=false;let value=self.pass(input,&mut io::sink())?;self.verified=true;Ok(value)
    }
    fn decrypt<R:Read+Seek,W:Write>(&mut self,input:&mut R,out:&mut W)->io::Result<Verified>{
        // On legacy GCM, authentication is only available at EOF. The first
        // pass emits nothing. Filesystem callers retain a pinned archive and
        // use a private staging directory, requiring the second tag before publish.
        if !self.verified{self.verify(input)?;}
        self.verified=false;let value=self.pass(input,out)?;self.verified=true;Ok(value)
    }
}
enum SessionKind{V3(V3Session),Python(PythonSession)}
pub(crate) struct ArchiveSession{kind:SessionKind}
impl ArchiveSession{
    pub(crate) fn open<R:Read+Seek>(input:&mut R,password:&[u8])->io::Result<Self>{
        input.seek(SeekFrom::Start(0))?;let mut magic=[0;10];input.read_exact(&mut magic)?;
        let kind=if &magic==PYTHON_MAGIC{SessionKind::Python(PythonSession::open(input,password)?)}else{SessionKind::V3(V3Session::open(input,password)?)};
        Ok(Self{kind})
    }
    pub(crate) fn verify<R:Read+Seek>(&mut self,input:&mut R)->io::Result<Verified>{match &mut self.kind{SessionKind::V3(s)=>s.verify(input),SessionKind::Python(s)=>s.verify(input)}}
    pub(crate) fn decrypt<R:Read+Seek,W:Write>(&mut self,input:&mut R,out:&mut W)->io::Result<Verified>{match &mut self.kind{SessionKind::V3(s)=>s.decrypt(input,out),SessionKind::Python(s)=>s.decrypt(input,out)}}
}
pub(crate) fn supported_archive_shape(magic:&[u8;10],len:u64)->bool{
    (magic==MAGIC&&len>=MIN_ARCHIVE as u64)||(magic==PYTHON_MAGIC&&len>=(PYTHON_HEADER+TAG)as u64&&len<=(PYTHON_HEADER+TAG)as u64+PYTHON_MAX_STREAM)
}
struct PythonSink<'a,W:Write>{out:&'a mut W,c:openssl::symm::Crypter,h:Hasher,buf:Zeroizing<Vec<u8>>,size:u64,failed:bool}
impl<W:Write> Write for PythonSink<'_,W>{
    fn write(&mut self,data:&[u8])->io::Result<usize>{
        if self.failed{return Err(invalid("Luồng mã hóa đã bị lỗi"));}
        let n=data.len().min(BLOCK);if n==0{return Ok(0);}
        let result=(||->io::Result<()>{
            self.size=self.size.checked_add(n as u64).filter(|s|*s<=PYTHON_MAX_STREAM).ok_or_else(||invalid("Archive Python vượt 60 GiB"))?;
            self.h.update(&data[..n]).map_err(crypto)?;
            let got=self.c.update(&data[..n],&mut self.buf[..]).map_err(crypto)?;
            self.out.write_all(&self.buf[..got])?;Ok(())
        })();if result.is_err(){self.failed=true;}result.map(|_|n)
    }
    fn flush(&mut self)->io::Result<()>{if self.failed{return Err(invalid("Luồng mã hóa đã bị lỗi"));}let r=self.out.flush();if r.is_err(){self.failed=true;}r}
}
pub(crate) fn encode_python_with_session<W:Write>(output:&mut W,password:&[u8],produce:impl FnOnce(&mut dyn Write)->io::Result<()>)->io::Result<(Verified,ArchiveSession)>{
    if std::str::from_utf8(password).map(|s|s.chars().count()).unwrap_or(0)<8||password.len()>4096{return Err(invalid("Mật khẩu mới tối thiểu 8 ký tự, tối đa 4096 byte"));}
    let mut header=[0;PYTHON_HEADER];header[..10].copy_from_slice(PYTHON_MAGIC);rand_bytes(&mut header[10..]).map_err(crypto)?;
    let key=python_key(password,&header[10..26])?;
    let c=python_crypter(&header,&key,openssl::symm::Mode::Encrypt)?;
    output.write_all(&header)?;
    let mut sink=PythonSink{out:output,c,h:Hasher::new(MessageDigest::sha256()).map_err(crypto)?,buf:Zeroizing::new(vec![0;BLOCK+16]),size:0,failed:false};
    // Aggregate small TAR writes to full blocks, as in the Python BufferedWriter.
    {let mut buffered=io::BufWriter::with_capacity(BLOCK,&mut sink);produce(&mut buffered)?;buffered.flush()?;}
    if sink.failed{return Err(invalid("Luồng mã hóa đã bị lỗi"));}
    let n=sink.c.finalize(&mut sink.buf[..]).map_err(crypto)?;sink.out.write_all(&sink.buf[..n])?;
    let mut tag=[0;TAG];sink.c.get_tag(&mut tag).map_err(crypto)?;sink.out.write_all(&tag)?;sink.out.flush()?;
    let value=digest(sink.h,sink.size)?;
    Ok((value,ArchiveSession{kind:SessionKind::Python(PythonSession{header,key,verified:false})}))
}

pub fn authenticate_file(path: &Path, password: &[u8]) -> io::Result<Verified> {
    // Reject junctions/symlinks. On Windows deny write/delete sharing during
    // authentication and reject reparse-point handles, including the final item.
    for p in path.ancestors() {
        if p.as_os_str().is_empty() { continue; }
        let m = std::fs::symlink_metadata(p)?;
        if m.file_type().is_symlink() { return Err(invalid("Không hỗ trợ liên kết")); }
        #[cfg(windows)] { use std::os::windows::fs::MetadataExt; if m.file_attributes() & 0x400 != 0 { return Err(invalid("Không hỗ trợ reparse point")); } }
    }
    let mut opts = OpenOptions::new(); opts.read(true);
    #[cfg(windows)] { use std::os::windows::fs::OpenOptionsExt; opts.share_mode(1).custom_flags(0x00200000); }
    let mut f = opts.open(path)?;
    let m = f.metadata()?;
    if !m.is_file() { return Err(invalid("Không phải tệp thường")); }
    #[cfg(windows)] { use std::os::windows::fs::MetadataExt; if m.file_attributes() & 0x400 != 0 { return Err(invalid("Không hỗ trợ reparse point")); } }
    authenticate(&mut f, password)
}


/// Stream a standard TAR into the independent Rust .lock container.
pub fn encode_tar<R:Read,W:Write>(input:&mut R,output:&mut W,password:&[u8])->io::Result<Verified>{
    encode_with(output,password,|w|{io::copy(input,w)?;Ok(())})
}
pub(crate) fn encode_with<W:Write>(output:&mut W,password:&[u8],produce:impl FnOnce(&mut EncryptSink<'_,W>)->io::Result<()>)->io::Result<Verified>{
    encode_with_session(output,password,produce).map(|(v,_)|v)
}
pub(crate) fn encode_with_session<W:Write>(output:&mut W,password:&[u8],produce:impl FnOnce(&mut EncryptSink<'_,W>)->io::Result<()>)->io::Result<(Verified,ArchiveSession)>{
    if std::str::from_utf8(password).map(|s|s.chars().count()).unwrap_or(0)<8||password.len()>4096{return Err(invalid("Mật khẩu mới tối thiểu 8 ký tự, tối đa 4096 byte"));}
    let (header,dek)=make_header(password)?;let cipher=EpochCipher::new(dek);output.write_all(&header)?;
    let mut sink=EncryptSink{output,cipher,header,buffer:Zeroizing::new(vec![0;BLOCK]),used:0,index:0,size:0,hash:Hasher::new(MessageDigest::sha256()).map_err(crypto)?,failed:false};
    produce(&mut sink)?;sink.finish()
}
pub(crate) struct EncryptSink<'a,W:Write>{
    output:&'a mut W,cipher:EpochCipher,header:[u8;HEADER],buffer:Zeroizing<Vec<u8>>,
    used:usize,index:u32,size:u64,hash:Hasher,failed:bool
}
impl<W:Write> Write for EncryptSink<'_,W>{
    fn write(&mut self,data:&[u8])->io::Result<usize>{
        if self.failed{return Err(invalid("Luồng mã hóa đã bị lỗi"));}
        let n=data.len().min(BLOCK);if n==0{return Ok(0);}
        let r=(||->io::Result<()>{
            self.size=self.size.checked_add(n as u64).filter(|n|*n<=MAX_STREAM).ok_or_else(||invalid("Archive vượt 1 TiB"))?;
            let mut data=&data[..n];
            while !data.is_empty(){
                let take=(BLOCK-self.used).min(data.len());self.buffer[self.used..self.used+take].copy_from_slice(&data[..take]);
                self.used+=take;data=&data[take..];
                if self.used==BLOCK{self.emit_pending()?;}
            }Ok(())
        })();if r.is_err(){self.failed=true;}r.map(|_|n)
    }
    fn flush(&mut self)->io::Result<()>{
        if self.failed{return Err(invalid("Luồng mã hóa đã bị lỗi"));}
        let r=self.emit_pending().and_then(|_|self.output.flush());if r.is_err(){self.failed=true;}r
    }
}
impl<W:Write> EncryptSink<'_,W>{
    fn frame(&mut self,n:usize)->io::Result<()>{
        if self.index>MAX_FRAMES||(n!=0&&self.index==MAX_FRAMES){return Err(invalid("Quá nhiều khối dữ liệu"));}
        let len=n as u32;let nonce=nonce(&self.header,self.index);let aad=aad(&self.header,self.index,len);
        let tag=self.cipher.get(self.index)?.encrypt_in_place_detached(Nonce::from_slice(&nonce),&aad,&mut self.buffer[..n]).map_err(|_|invalid("Không mã hóa được khối"))?;
        self.output.write_all(&len.to_le_bytes())?;self.output.write_all(&self.buffer[..n])?;self.output.write_all(&tag)?;
        self.buffer[..n].zeroize();self.index+=1;Ok(())
    }
    fn emit_pending(&mut self)->io::Result<()>{
        if self.used==0{return Ok(());}
        self.hash.update(&self.buffer[..self.used]).map_err(crypto)?;
        self.frame(self.used)?;self.used=0;Ok(())
    }
    fn finish(mut self)->io::Result<(Verified,ArchiveSession)>{
        self.flush()?;self.frame(0)?;self.output.flush()?;
        let verified=digest(self.hash,self.size)?;
        Ok((verified,ArchiveSession{kind:SessionKind::V3(V3Session{header:self.header,cipher:self.cipher})}))
    }
}
#[cfg(test)]
mod batch_tests{
    use super::*;
    #[test]fn mixed_write_sizes_and_flush_roundtrip(){
        let data=vec![0x5au8;2*BLOCK+12345];
        let mut encrypted=Vec::new();
        let pw=b"FileLock-test-password";
        let a=encode_with(&mut encrypted,pw,|w|{
            w.write_all(&data[..17])?;w.flush()?;
            w.write_all(&data[17..12345])?;
            w.write_all(&data[12345..BLOCK+17])?;
            for c in data[BLOCK+17..].chunks(512){w.write_all(c)?;}
            Ok(())
        }).unwrap();
        assert_eq!(a.plaintext_bytes,data.len()as u64);
        assert_eq!(a.tar_sha256,openssl::sha::sha256(&data));
        let mut out=Vec::new();
        let b=decrypt_into(&mut std::io::Cursor::new(encrypted),pw,&mut out).unwrap();
        assert_eq!(a,b);assert_eq!(out,data);
    }
    #[test]fn session_verifies_same_header_and_rejects_substitution(){
        let pw=b"FileLock-test-password";let mut bytes=Vec::new();
        let (expected,mut session)=encode_with_session(&mut bytes,pw,|w|w.write_all(b"sample")).unwrap();
        assert_eq!(session.verify(&mut std::io::Cursor::new(&bytes)).unwrap(),expected);
        let mut out=Vec::new();session.decrypt(&mut std::io::Cursor::new(&bytes),&mut out).unwrap();assert_eq!(out,b"sample");
        bytes[10]^=1;let mut out=Vec::new();assert!(session.decrypt(&mut std::io::Cursor::new(&bytes),&mut out).is_err());assert!(out.is_empty());
    }
    #[test]fn bad_first_frame_never_outputs_plaintext(){
        let pw=b"FileLock-test-password";let mut b=Vec::new();
        encode_tar(&mut std::io::Cursor::new(b"secret payload"),&mut b,pw).unwrap();
        b[HEADER+4]^=1;let mut out=Vec::new();
        assert!(decrypt_into(&mut std::io::Cursor::new(b),pw,&mut out).is_err());
        assert!(out.is_empty());
    }
    #[test]fn failed_output_cannot_finalize(){
        struct Fail{written:usize}
        impl Write for Fail{
            fn write(&mut self,b:&[u8])->io::Result<usize>{
                if self.written>=HEADER{return Err(io::Error::other("injected write failure"));}
                self.written+=b.len();Ok(b.len())
            }
            fn flush(&mut self)->io::Result<()>{Ok(())}
        }
        let r=encode_with(&mut Fail{written:0},b"FileLock-test-password",|w|{
            w.write_all(b"small buffered data")?;
            assert!(w.flush().is_err());
            Ok(())
        });
        assert!(r.is_err());
    }
}

#[cfg(test)]mod python_compat_tests{
    use super::*;use std::io::Cursor;
    const PASS:&[u8]="Fixture-mật-khẩu-2026".as_bytes();
    #[test]fn authenticates_original_python_fixture(){
        let input=include_bytes!("../tests/fixtures/python-v1.lock");
        let tar=include_bytes!("../tests/fixtures/python-v1.tar");
        let mut out=Vec::new();let v=decrypt_into(&mut Cursor::new(input),PASS,&mut out).unwrap();
        assert_eq!(out.as_slice(),tar);assert_eq!(v.tar_sha256,openssl::sha::sha256(tar));
        let mut damaged=input.to_vec();let last=damaged.len()-1;damaged[last]^=1;
        let mut out=Vec::new();assert!(decrypt_into(&mut Cursor::new(damaged),PASS,&mut out).is_err());assert!(out.is_empty());
    }
    #[test]fn writes_python_compatible_archive(){
        let tar=include_bytes!("../tests/fixtures/python-v1.tar");let mut bytes=Vec::new();
        let (expected,mut session)=encode_python_with_session(&mut bytes,PASS,|w|w.write_all(tar)).unwrap();
        assert_eq!(&bytes[..10],PYTHON_MAGIC);assert_eq!(bytes.len(),PYTHON_HEADER+tar.len()+TAG);
        let mut key=Zeroizing::new([0u8;32]);openssl::pkcs5::scrypt(PASS,&bytes[10..26],1<<17,8,1,256*1024*1024,&mut key[..]).unwrap();
        let decoded=openssl::symm::decrypt_aead(openssl::symm::Cipher::aes_256_gcm(),&key[..],Some(&bytes[26..38]),&bytes[..38],&bytes[38..bytes.len()-16],&bytes[bytes.len()-16..]).unwrap();
        assert_eq!(decoded.as_slice(),tar);assert_eq!(session.verify(&mut Cursor::new(&bytes)).unwrap(),expected);
        assert!(authenticate(&mut Cursor::new(&bytes),b"wrong password").is_err());
    }
}
