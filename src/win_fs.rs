//! Handle-based guards for non-destructive native backup/restore operations.
use std::{fs::{File, Metadata, OpenOptions}, io, path::Path};
fn invalid(s:&str)->io::Error {io::Error::new(io::ErrorKind::InvalidData,s)}
pub fn check(m:&Metadata,dir:bool)->io::Result<()> {
    if m.file_type().is_symlink() || (dir && !m.is_dir()) || (!dir && !m.is_file()) {return Err(invalid("Không hỗ trợ liên kết hoặc tệp đặc biệt"));}
    #[cfg(windows)] { use std::os::windows::fs::MetadataExt; if m.file_attributes() & (0x400|0x4000|0x1000)!=0 {return Err(invalid("Không hỗ trợ reparse/EFS/offline"));} }
    #[cfg(unix)] { use std::os::unix::fs::MetadataExt; if !dir && m.nlink()!=1 {return Err(invalid("Không hỗ trợ hardlink"));} }
    Ok(())
}
fn pin_inner(path:&Path,dir:bool,streams:bool)->io::Result<File>{
    check(&std::fs::symlink_metadata(path)?,dir)?;
    let mut opt=OpenOptions::new(); opt.read(true);
    #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt; opt.share_mode(if dir{3}else{1}).custom_flags(0x00200000 | if dir{0x02000000}else{0}); if dir{opt.access_mode(0x80);} }
    let f=opt.open(path)?; check(&f.metadata()?,dir)?;
    #[cfg(windows)] if streams {win::inspect(&f,dir)?;}
    Ok(f)
}
pub fn pin(path:&Path,dir:bool)->io::Result<File>{pin_inner(path,dir,true)}
pub fn pin_parents(path:&Path)->io::Result<Vec<File>>{
    if !path.is_absolute(){return Err(invalid("Yêu cầu đường dẫn tuyệt đối"));}
    let mut dirs:Vec<_>=path.ancestors().filter(|p|!p.as_os_str().is_empty()).collect();dirs.reverse();
    dirs.into_iter().map(|p|pin_inner(p,true,false)).collect()
}
// Conservative protected-location policy.
// This is an accidental-use safeguard, not a privilege/security boundary.
#[cfg(windows)]
pub(crate) fn guard_user_data(path:&Path)->io::Result<()>{
    use std::{env,fs,path::PathBuf};
    fn canonical(p:&Path)->io::Result<PathBuf>{
        match fs::canonicalize(p){
            Ok(p)=>Ok(p),
            Err(e)if e.kind()==io::ErrorKind::NotFound=>{
                let parent=p.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?;
                let name=p.file_name().ok_or_else(||invalid("Thiếu tên thư mục"))?;
                Ok(fs::canonicalize(parent)?.join(name))
            },
            Err(e)=>Err(e)
        }
    }
    fn normalized(p:&Path)->PathBuf{
        // canonicalize returns verbatim DOS paths, including actual names
        // for ordinary aliases. Case folding is deliberately conservative.
        PathBuf::from(p.as_os_str().to_string_lossy().to_lowercase())
    }
    if !path.is_absolute()||path.file_name().is_none(){return Err(invalid("Không thao tác trên toàn bộ ổ đĩa"));}
    let target=normalized(&canonical(path)?);
    let mut protected:Vec<(PathBuf,bool)>=Vec::new();
    for var in ["SystemRoot","ProgramFiles","ProgramFiles(x86)","ProgramW6432","ProgramData"]{
        if let Some(p)=env::var_os(var){protected.push((PathBuf::from(p),true));}
    }
    if let Some(p)=env::var_os("USERPROFILE"){protected.push((PathBuf::from(p),false));}
    if let Some(p)=env::var_os("LOCALAPPDATA"){
        let p=PathBuf::from(p);
        protected.push((p.join("FileLock-Rust-passwords"),true));
        protected.push((p.join("FileLock"),true));
    }
    // Protect the running binary and every directory containing it. A portable
    // executable beside a data folder must not reserve the entire subtree.
    let exe=normalized(&fs::canonicalize(env::current_exe()?)?);
    if exe.starts_with(&target){
        return Err(invalid("Thư mục này chứa FileLock đang chạy. Hãy chạy FileLock từ ngoài thư mục cần khóa."));
    }
    for (path,children) in protected{
        let actual=match canonical(&path){Ok(p)=>normalized(&p),Err(e)if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>return Err(e)};
        if actual.starts_with(&target)||(children&&target.starts_with(&actual)){
            return Err(invalid("Không thao tác trên thư mục hệ thống, ứng dụng, cấu hình FileLock hoặc toàn bộ hồ sơ Windows"));
        }
    }Ok(())
}
pub fn rename_held(f:&File,dest:&Path)->io::Result<()> {
    #[cfg(windows)] {win::rename_held(f,dest)}
    #[cfg(not(windows))] {let _=(f,dest);Err(io::Error::new(io::ErrorKind::Unsupported,"Chỉ hỗ trợ publish trên Windows"))}
}
#[cfg(windows)]
pub fn set_dir_time(path:&Path,time:std::time::SystemTime)->io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let f=OpenOptions::new().access_mode(0x180).share_mode(3).custom_flags(0x02200000).open(path)?;
    check(&f.metadata()?,true)?; f.set_modified(time)
}
pub fn private_dir(path:&Path)->io::Result<File>{
    #[cfg(windows)] {win::private_dir(path,true,true)}
    #[cfg(not(windows))] {let _=path;Err(io::Error::new(io::ErrorKind::Unsupported,"Cần NTFS DACL trên Windows"))}
}
#[cfg(windows)] pub(crate) fn movable_store_dir(path:&Path)->io::Result<File>{win::private_dir(path,false,true)}
#[cfg(windows)] pub(crate) fn private_store_dir(path:&Path,create:bool)->io::Result<File>{win::private_dir(path,create,false)}
#[cfg(windows)] pub(crate) fn delete_marker(f:&File)->io::Result<()> {win::delete_marker(f)}
// Cache deletion is restricted to a pre-opened exclusive regular-file handle.
#[cfg(windows)] pub(crate) fn delete_cache_file(f:&File)->io::Result<()>{
    inspect_file(f)?;
    win::delete_marker(f)
}
// Only an already authorized process can open a local volume for flushing.
// Resolve the GUID from the held staging directory itself, never a user
// supplied raw device path. No raw sector reads/writes, locking or dismount.
#[cfg(windows)]
pub(crate) fn try_volume_flush_handle(directory:&File)->Option<File>{
    use std::os::windows::io::{AsRawHandle,FromRawHandle};
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{GetFinalPathNameByHandleW,GetVolumeInformationByHandleW,GetDriveTypeW,CreateFileW}};
    unsafe{
        let handle=directory.as_raw_handle();
        let mut fs_name=[0u16;32];
        if GetVolumeInformationByHandleW(handle,std::ptr::null_mut(),0,std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut(),fs_name.as_mut_ptr(),fs_name.len()as u32)==0{return None;}
        let n=fs_name.iter().position(|x|*x==0)?;
        if !String::from_utf16_lossy(&fs_name[..n]).eq_ignore_ascii_case("NTFS"){return None;}
        let mut buf=vec![0u16;32768];
        let n=GetFinalPathNameByHandleW(handle,buf.as_mut_ptr(),buf.len()as u32,1)as usize; // VOLUME_NAME_GUID
        if n==0||n>=buf.len(){return None;}
        let path=String::from_utf16(&buf[..n]).ok()?;
        let tail=path.strip_prefix(r"\\?\Volume{")?;
        let (guid,_)=tail.split_once("}\\")?;
        if guid.len()!=36||!guid.bytes().enumerate().all(|(i,c)|if [8,13,18,23].contains(&i){c==b'-'}else{c.is_ascii_hexdigit()}){return None;}
        let name=format!(r"\\?\Volume{{{guid}}}");
        let root:Vec<u16>=format!("{name}\\").encode_utf16().chain(Some(0)).collect();
        if GetDriveTypeW(root.as_ptr())!=3{return None;} // DRIVE_FIXED
        let dev:Vec<u16>=name.encode_utf16().chain(Some(0)).collect();
        let h=CreateFileW(dev.as_ptr(),0x40000000,3,std::ptr::null(),3,0,std::ptr::null_mut());
        if h==INVALID_HANDLE_VALUE||h.is_null(){return None;}
        Some(File::from_raw_handle(h))
    }
}
#[cfg(windows)] pub(crate) fn inspect_file(f:&File)->io::Result<()>{check(&f.metadata()?,false)?;win::inspect(f,false)}
// Caller must hold and authenticate a separate archive and compare every
// source entry to its manifest before committing any removal.
#[cfg(windows)] pub(crate) fn pin_exclusive_read(path:&Path)->io::Result<File>{
    use std::os::windows::fs::OpenOptionsExt;
    check(&std::fs::symlink_metadata(path)?,false)?;
    let f=OpenOptions::new().read(true).share_mode(0).custom_flags(0x00200000).open(path)?;
    inspect_file(&f)?;Ok(f)
}
#[cfg(windows)] pub(crate) fn pin_for_verified_removal(path:&Path,dir:bool)->io::Result<File>{
    use std::os::windows::fs::OpenOptionsExt;
    check(&std::fs::symlink_metadata(path)?,dir)?;
    let mut opts=OpenOptions::new();
    opts.access_mode(if dir{0x10080}else{0x80010000})
        .share_mode(if dir{3}else{0})
        .custom_flags(0x00200000|if dir{0x02000000}else{0});
    let f=opts.open(path)?;
    check(&f.metadata()?,dir)?;
    win::inspect(&f,dir)?;
    // Never reset attributes or ACLs to force deletion.
    if f.metadata()?.permissions().readonly(){return Err(invalid("Không tự xóa tệp/thư mục chỉ đọc"));}
    Ok(f)
}
#[cfg(windows)] pub(crate) fn remove_verified_entry(f:&File,dir:bool)->io::Result<()>{
    check(&f.metadata()?,dir)?;
    win::inspect(f,dir)?;
    win::delete_marker(f)
}
#[cfg(windows)] mod win {
    use super::*;
    use std::{ffi::c_void,os::windows::{ffi::{OsStrExt,OsStringExt},io::AsRawHandle},ptr::null_mut};
    use windows_sys::Win32::{Foundation::{CloseHandle,LocalFree,HANDLE},Storage::FileSystem::{GetFileInformationByHandle,GetFileInformationByHandleEx,BY_HANDLE_FILE_INFORMATION,FileStreamInfo,CreateDirectoryW,SetFileInformationByHandle,FileRenameInfo,FileDispositionInfo,FILE_DISPOSITION_INFO,GetFinalPathNameByHandleW},Security::{GetTokenInformation,TokenUser,TOKEN_USER,TOKEN_QUERY,SECURITY_ATTRIBUTES,GetSecurityDescriptorDacl,GetSecurityDescriptorControl,EqualSid,ACL,Authorization::{ConvertSidToStringSidW,ConvertStringSecurityDescriptorToSecurityDescriptorW,GetSecurityInfo,SE_FILE_OBJECT}},System::Threading::{GetCurrentProcess,OpenProcessToken}};
    struct Handle(HANDLE);impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
    struct Local(*mut c_void);impl Drop for Local{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
    fn wide(p:&Path)->Vec<u16>{p.as_os_str().encode_wide().chain(Some(0)).collect()}
    fn err()->io::Error{io::Error::last_os_error()}
    pub fn inspect(f:&File,dir:bool)->io::Result<()>{unsafe{
        let h=f.as_raw_handle() as HANDLE;
        let mut info:BY_HANDLE_FILE_INFORMATION=std::mem::zeroed();if GetFileInformationByHandle(h,&mut info)==0{return Err(err());}
        if !dir&&info.nNumberOfLinks!=1{return Err(invalid("Không hỗ trợ hardlink"));}
        // FileStreamInfo is a chain of FILE_STREAM_INFO records. Only the unnamed
        // data stream is supported. Refuse truncated or unexpected stream data.
        let mut b=vec![0u64;8192];
        if GetFileInformationByHandleEx(h,FileStreamInfo,b.as_mut_ptr().cast(),(b.len()*8) as u32)==0{let e=err();if dir&&e.raw_os_error()==Some(38){return Ok(());}return Err(e);}
        let bytes=std::slice::from_raw_parts(b.as_ptr().cast::<u8>(),b.len()*8);
        let mut off=0usize;loop{
            let next=u32::from_le_bytes(bytes[off..off+4].try_into().unwrap()) as usize;
            let n=u32::from_le_bytes(bytes[off+4..off+8].try_into().unwrap()) as usize;
            if n%2!=0||off+24+n>bytes.len(){return Err(invalid("Danh sách stream không hợp lệ"));}
            let name=String::from_utf16(&bytes[off+24..off+24+n].chunks_exact(2).map(|c|u16::from_le_bytes([c[0],c[1]])).collect::<Vec<_>>()).map_err(|_|invalid("Stream không hợp lệ"))?;
            if !(name=="::$DATA" || (dir && name.is_empty() && next==0)){return Err(invalid("Không hỗ trợ alternate data stream"));}
            if next==0{break;} if next%8!=0||next<24+n||off+next+24>bytes.len(){return Err(invalid("Stream không hợp lệ"));}off+=next;
        }Ok(())
    }}
    // Used for exclusive diagnostic-marker handles and individually validated
    // cache-file handles and the explicitly verified experimental source-removal engine.
    pub fn delete_marker(f:&File)->io::Result<()>{unsafe{
        let info=FILE_DISPOSITION_INFO{DeleteFile:true};
        if SetFileInformationByHandle(f.as_raw_handle() as HANDLE,FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of::<FILE_DISPOSITION_INFO>()as u32)==0{return Err(err());}Ok(())
    }}
    pub fn rename_held(f:&File,dest:&Path)->io::Result<()>{unsafe{
        // FILE_RENAME_INFO layout: flags, pointer, DWORD byte length, WCHAR[].
        // Use an aligned allocation and explicit UTF-16 NUL terminator.
        #[repr(C)] struct Rename {flags:u32,root:HANDLE,length:u32,name:[u16;1]}
        let name=wide(dest);if name[..name.len()-1].contains(&0){return Err(invalid("Tên đích không hợp lệ"));}
        let off=std::mem::offset_of!(Rename,name);let bytes=(off+name.len()*2).max(std::mem::size_of::<Rename>());
        let mut buf=vec![0usize;bytes.div_ceil(std::mem::size_of::<usize>())];let p=buf.as_mut_ptr().cast::<Rename>();
        (*p).length=((name.len()-1)*2) as u32;std::ptr::copy_nonoverlapping(name.as_ptr(),buf.as_mut_ptr().cast::<u8>().add(off).cast(),name.len());
        if SetFileInformationByHandle(f.as_raw_handle() as HANDLE,FileRenameInfo,p.cast(),bytes as u32)==0{return Err(err());}
        let mut actual=vec![0u16;32768];let n=GetFinalPathNameByHandleW(f.as_raw_handle() as HANDLE,actual.as_mut_ptr(),actual.len() as u32,0) as usize;
        if n==0||n>=actual.len(){return Err(invalid("Không xác minh được tên sau publish"));}
        let actual=std::ffi::OsString::from_wide(&actual[..n]);
        if Path::new(&actual).file_name()!=dest.file_name(){return Err(invalid("Tên sau publish không khớp"));}Ok(())
    }}
    unsafe fn acl_bytes(a:*const ACL)->io::Result<Vec<Vec<u8>>>{
        if a.is_null(){return Err(invalid("DACL null"));}let size=(*a).AclSize as usize;if size<8{return Err(invalid("DACL không hợp lệ"));}
        let bytes=std::slice::from_raw_parts(a.cast::<u8>(),size);let mut at=8;let mut aces=Vec::new();
        for _ in 0..(*a).AceCount {if at+4>size{return Err(invalid("ACE không hợp lệ"));}let n=u16::from_le_bytes([bytes[at+2],bytes[at+3]])as usize;if n<4||at+n>size{return Err(invalid("ACE không hợp lệ"));}aces.push(bytes[at..at+n].to_vec());at+=n;}
        Ok(aces)
    }
    pub fn private_dir(path:&Path,create:bool,rename:bool)->io::Result<File>{unsafe{
        let mut token=null_mut();if OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)==0{return Err(err());}let token=Handle(token);
        let mut need=0;GetTokenInformation(token.0,TokenUser,null_mut(),0,&mut need);if need==0{return Err(err());}
        let mut buf=vec![0usize;(need as usize+std::mem::size_of::<usize>()-1)/std::mem::size_of::<usize>()];
        if GetTokenInformation(token.0,TokenUser,buf.as_mut_ptr().cast(),need,&mut need)==0{return Err(err());}
        let sid=(*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid;
        let mut sidstr=null_mut();if ConvertSidToStringSidW(sid,&mut sidstr)==0{return Err(err());}let _sidstr=Local(sidstr.cast());
        let mut n=0;while *sidstr.add(n)!=0{n+=1;}let text=String::from_utf16(std::slice::from_raw_parts(sidstr,n)).map_err(|_|invalid("SID không hợp lệ"))?;
        let sddl:Vec<u16>=format!("O:{text}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{text})").encode_utf16().chain(Some(0)).collect();
        let mut sd=null_mut();if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),1,&mut sd,null_mut())==0{return Err(err());}let sd=Local(sd);
        let sa=SECURITY_ATTRIBUTES{nLength:std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd.0,bInheritHandle:0};
        if create&&CreateDirectoryW(wide(path).as_ptr(),&sa)==0{return Err(err());}
        check(&std::fs::symlink_metadata(path)?,true)?;
        // Keep a handle that denies delete/rename while plaintext is written.
        use std::os::windows::fs::OpenOptionsExt;
        let f=OpenOptions::new().read(true).access_mode(if rename{0x30180}else{0x20080}).share_mode(3).custom_flags(0x02200000).open(path)?;check(&f.metadata()?,true)?;
        let mut expected=null_mut();let mut present=0;let mut defaulted=0;if GetSecurityDescriptorDacl(sd.0,&mut present,&mut expected,&mut defaulted)==0||present==0{return Err(err());}
        let mut actual=null_mut();let mut owner=null_mut();let mut desc=null_mut();let rc=GetSecurityInfo(f.as_raw_handle() as HANDLE,SE_FILE_OBJECT,5,&mut owner,null_mut(),&mut actual,null_mut(),&mut desc);let desc=Local(desc);if rc!=0{return Err(io::Error::from_raw_os_error(rc as i32));}
        let mut control=0;let mut revision=0;if owner.is_null()||EqualSid(owner,sid)==0||GetSecurityDescriptorControl(desc.0,&mut control,&mut revision)==0||control&0x1000==0||acl_bytes(expected)?!=acl_bytes(actual)?{return Err(invalid("Không xác nhận được DACL riêng"));}
        Ok(f)
    }}
}


#[cfg(all(test,windows))]
mod protected_tests{
    use super::*;
    #[test]fn rejects_protected_locations(){
        if let Some(p)=std::env::var_os("SystemRoot"){
            let p=std::path::PathBuf::from(p);
            assert!(guard_user_data(&p).is_err());
            assert!(guard_user_data(&p.join("System32")).is_err());
        }
        if let Some(p)=std::env::var_os("USERPROFILE"){
            assert!(guard_user_data(Path::new(&p)).is_err());
        }
        let exe=std::env::current_exe().unwrap();
        assert!(guard_user_data(&exe).is_err());
        let parent=exe.parent().unwrap();
        assert!(guard_user_data(parent).is_err());
        assert!(guard_user_data(parent.parent().unwrap()).is_err());
        if let Some(local)=std::env::var_os("LOCALAPPDATA"){
            assert!(guard_user_data(&Path::new(&local).join("FileLock")).is_err());
        }
    }
}
