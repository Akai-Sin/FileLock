//! Native Authenticode verification and explicit profile launch. No shell
//! interpolation, no terminating processes, no cache removal in this module.
use crate::win_fs;
use std::{ffi::OsString,fs::{self,File},io,os::windows::{ffi::OsStrExt,io::AsRawHandle},path::{Path,PathBuf},process::Command,ptr::{null_mut}};
use windows_sys::Win32::Security::{WinTrust::*,Cryptography::{CertGetNameStringW,CERT_NAME_SIMPLE_DISPLAY_TYPE}};
fn invalid(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidInput,s)}
fn check_path(p:&Path)->io::Result<()> {
    use std::path::{Component,Prefix};
    if !p.is_absolute()||!matches!(p.components().next(),Some(Component::Prefix(x))if matches!(x.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)))||p.components().any(|x|matches!(x,Component::ParentDir)){return Err(invalid("Chỉ hỗ trợ đường dẫn ổ đĩa cục bộ tuyệt đối"));}Ok(())
}
fn find_chrome(exe:&Path)->io::Result<PathBuf>{
    if !exe.as_os_str().is_empty(){check_path(exe)?;if !exe.file_name().is_some_and(|s|s.eq_ignore_ascii_case("chrome.exe")){return Err(invalid("Hãy chọn chrome.exe"));}return Ok(exe.to_path_buf());}
    for env in ["PROGRAMFILES","PROGRAMFILES(X86)","LOCALAPPDATA"]{if let Some(root)=std::env::var_os(env){let p=PathBuf::from(root).join(r"Google\Chrome\Application\chrome.exe");if p.is_file(){return Ok(p);}}}Err(invalid("Không tìm thấy Chrome; chọn chrome.exe thủ công"))
}
fn sibling_absent(path:&Path)->io::Result<()> {for s in [".lock",".lock-recovery",".lock-journal"]{let mut n=path.as_os_str().to_os_string();n.push(s);match fs::symlink_metadata(PathBuf::from(n)){Ok(_)=>return Err(invalid("Profile nằm trong thư mục có .lock hoặc bản phục hồi; hãy kiểm tra xung đột trước")),Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}}Ok(())}
fn profile_args(profile:&Path)->io::Result<(Vec<OsString>,Vec<File>)>{
    check_path(profile)?;if profile.file_name().is_none(){return Err(invalid("Không sử dụng toàn bộ ổ đĩa làm Chrome Profile"));}
    let pins=win_fs::pin_parents(profile)?;
    for p in profile.ancestors().filter(|p|p.file_name().is_some()){sibling_absent(p)?;}
    let preferences=profile.join("Preferences");let individual=match fs::symlink_metadata(&preferences){Ok(_)=>{let _f=win_fs::pin(&preferences,false)?;true},Err(e)if e.kind()==io::ErrorKind::NotFound=>false,Err(e)=>return Err(e)};
    let root=if individual{profile.parent().ok_or_else(||invalid("Thiếu thư mục gốc Chrome"))?}else{profile};
    // Existing user data only; don't silently turn arbitrary folders into
    // Chrome user-data directories. Reject symlinked markers.
    let _state=win_fs::pin(&root.join("Local State"),false)?;
    let mut arg=OsString::from("--user-data-dir=");arg.push(root.as_os_str());let mut args=vec![arg];
    if individual{let mut a=OsString::from("--profile-directory=");a.push(profile.file_name().ok_or_else(||invalid("Thiếu tên profile"))?);args.push(a);}
    Ok((args,pins))
}
fn verify_google(path:&Path,file:&File)->io::Result<()> {unsafe{
    let wide:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
    if wide[..wide.len()-1].contains(&0){return Err(invalid("Đường dẫn Chrome không hợp lệ"));}
    let mut info:WINTRUST_FILE_INFO=std::mem::zeroed();info.cbStruct=std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;info.pcwszFilePath=wide.as_ptr();info.hFile=file.as_raw_handle().cast();
    let mut data:WINTRUST_DATA=std::mem::zeroed();data.cbStruct=std::mem::size_of::<WINTRUST_DATA>()as u32;data.dwUIChoice=WTD_UI_NONE;data.fdwRevocationChecks=WTD_REVOKE_WHOLECHAIN;data.dwUnionChoice=WTD_CHOICE_FILE;data.Anonymous.pFile=&mut info;data.dwStateAction=WTD_STATEACTION_VERIFY;data.dwProvFlags=WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|WTD_DISABLE_MD2_MD4;
    let mut policy=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status=WinVerifyTrust(null_mut(),&mut policy,(&mut data as *mut WINTRUST_DATA).cast());
    let verified=(||->io::Result<()> {
        if status!=0{return Err(invalid("Chữ ký Authenticode không hợp lệ hoặc không xác minh được chứng chỉ"));}
        let prov=WTHelperProvDataFromStateData(data.hWVTStateData);if prov.is_null(){return Err(invalid("Không đọc được trạng thái chữ ký"));}
        let signer=WTHelperGetProvSignerFromChain(prov,0,0,0);if signer.is_null(){return Err(invalid("Không tìm được signer"));}
        let cert=WTHelperGetProvCertFromChain(signer,0);if cert.is_null()||(*cert).pCert.is_null(){return Err(invalid("Không tìm được chứng chỉ signer"));}
        let ctx=(*cert).pCert;
        let n=CertGetNameStringW(ctx,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,null_mut(),null_mut(),0);
        if n<2||n>1024{return Err(invalid("Tên signer không hợp lệ"));}
        let mut name=vec![0u16;n as usize];if CertGetNameStringW(ctx,CERT_NAME_SIMPLE_DISPLAY_TYPE,0,null_mut(),name.as_mut_ptr(),n)!=n{return Err(invalid("Không đọc được tên signer"));}
        if String::from_utf16(&name[..n as usize-1]).ok().as_deref()!=Some("Google LLC"){return Err(invalid("Signer không phải Google LLC"));}Ok(())
    })();
    data.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(null_mut(),&mut policy,(&mut data as *mut WINTRUST_DATA).cast());verified
}}
pub fn launch(profile:&Path,exe:&Path)->io::Result<()> {
    let exe=find_chrome(exe)?;let _exe_parents=win_fs::pin_parents(exe.parent().ok_or_else(||invalid("Thiếu thư mục Chrome"))?)?;let file=win_fs::pin(&exe,false)?;
    verify_google(&exe,&file)?;let (args,_profile_pins)=profile_args(profile)?;
    // The file and parent handles remain open until CreateProcess returns.
    // No shell, no user-supplied flags, no elevation, no termination.
    Command::new(&exe).args(args).spawn()?;Ok(())
}
#[cfg(test)]mod tests{use super::*;
    #[test]fn refuses_wrong_executable(){assert!(find_chrome(Path::new(r"C:\Windows\notepad.exe")).is_err());assert!(find_chrome(Path::new("chrome.exe")).is_err());}
    #[test]fn scopes_profile_and_blocks_archive(){let mut b=[0;16];openssl::rand::rand_bytes(&mut b).unwrap();let root=std::env::temp_dir().join(format!("filelock-chrome-{}",b.iter().map(|x|format!("{x:02x}")).collect::<String>()));fs::create_dir(&root).unwrap();fs::write(root.join("Local State"),b"{}").unwrap();let p=root.join("Profile 1");fs::create_dir(&p).unwrap();fs::write(p.join("Preferences"),b"{}").unwrap();{let (args,_pins)=profile_args(&p).unwrap();assert_eq!(args.len(),2);assert_eq!(args[1],OsString::from("--profile-directory=Profile 1"));}let lock=root.join("Profile 1.lock");fs::write(&lock,b"sample").unwrap();assert!(profile_args(&p).is_err());fs::remove_dir_all(root).unwrap();}
    #[test]fn refuses_unsigned_chrome(){let p=std::env::temp_dir().join(format!("filelock-unsigned-{}",std::process::id()));fs::create_dir(&p).unwrap();let e=p.join("chrome.exe");fs::write(&e,b"not an executable").unwrap();{let f=win_fs::pin(&e,false).unwrap();assert!(verify_google(&e,&f).is_err());}fs::remove_dir_all(p).unwrap();}
}
