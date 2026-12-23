//! Native Authenticode verification and explicit profile launch. No shell
//! interpolation or process termination. Cache cleanup is explicitly scoped.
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
fn restored_profile_scope(restored:&Path,profile:&Path)->io::Result<()>{
    check_path(restored)?;check_path(profile)?;
    // Strict component containment, never a string prefix. Reject aliases
    // rather than unexpectedly launching a profile outside the restored tree.
    if !profile.starts_with(restored){return Err(invalid("Chrome Profile không nằm trong thư mục vừa mở khóa"));}
    Ok(())
}
pub fn launch_restored(restored:&Path,profile:&Path,exe:&Path)->io::Result<()>{
    restored_profile_scope(restored,profile)?;
    launch(profile,exe)
}
pub fn launch(profile:&Path,exe:&Path)->io::Result<()> {
    let exe=find_chrome(exe)?;let _exe_parents=win_fs::pin_parents(exe.parent().ok_or_else(||invalid("Thiếu thư mục Chrome"))?)?;let file=win_fs::pin(&exe,false)?;
    verify_google(&exe,&file)?;let (args,_profile_pins)=profile_args(profile)?;
    // The file and parent handles remain open until CreateProcess returns.
    // No shell, no user-supplied flags, no elevation, no termination.
    Command::new(&exe).args(args).spawn()?;Ok(())
}

// Legacy overlap helper remains for diagnostics/tests. Lock operations use
// source-file conflict management; cache cleanup checks only the selected scope.
/// Determine whether a selected lock target overlaps the configured Chrome
/// profile. Use real canonical paths when available, with conservative
/// component-wise Windows case folding. No process termination.
pub fn lock_profile_overlap(folder:&Path,profile:&Path)->io::Result<bool>{
    if profile.as_os_str().is_empty(){return Ok(false);}
    check_path(folder)?;check_path(profile)?;
    fn norm(p:&Path)->io::Result<PathBuf>{
        let actual=match fs::canonicalize(p){
            Ok(p)=>p,
            Err(e)if e.kind()==io::ErrorKind::NotFound=>p.to_path_buf(),
            Err(e)=>return Err(e)
        };
        let text=actual.to_str().ok_or_else(||invalid("Đường dẫn không phải Unicode"))?;
        Ok(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text).to_lowercase()))
    }
    let folder=norm(folder)?;let profile=norm(profile)?;
    Ok(folder.starts_with(&profile)||profile.starts_with(&folder))
}
pub fn ensure_profile_closed_for_lock(folder:&Path,profile:&Path)->io::Result<()>{
    if lock_profile_overlap(folder,profile)?{chrome_closed()?;}
    Ok(())
}
fn chrome_closed()->io::Result<()> {
    use windows_sys::Win32::{Foundation::{CloseHandle,INVALID_HANDLE_VALUE,GetLastError},System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,Process32FirstW,Process32NextW,PROCESSENTRY32W,TH32CS_SNAPPROCESS}};
    unsafe{
        let h=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
        if h==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error());}
        struct Snapshot(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for Snapshot{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
        let _snapshot=Snapshot(h);
        let mut e:PROCESSENTRY32W=std::mem::zeroed();e.dwSize=std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(h,&mut e)==0{return Err(io::Error::last_os_error());}
        loop{
            let n=e.szExeFile.iter().position(|c|*c==0).unwrap_or(e.szExeFile.len());
            if String::from_utf16_lossy(&e.szExeFile[..n]).eq_ignore_ascii_case("chrome.exe"){return Err(invalid("Hãy đóng Chrome trước khi khóa"));}
            if Process32NextW(h,&mut e)==0{let code=GetLastError();if code==18{break;}return Err(io::Error::from_raw_os_error(code as i32));}
        }
    }Ok(())
}
const PROFILE_CACHES:&[&str]=&["Cache","Code Cache","GPUCache","Media Cache","DawnGraphiteCache","DawnWebGPUCache"];
const ROOT_CACHES:&[&str]=&["ShaderCache","GrShaderCache","GraphiteDawnCache","GPUPersistentCache/GPUCache","GPUPersistentCache/DawnGraphiteCache","GPUPersistentCache/DawnWebGPUCache"];
fn profile_name(n:&str)->bool{
    matches!(n,"Default"|"Guest Profile"|"System Profile")||n.strip_prefix("Profile ").is_some_and(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_digit()))
}
fn cache_error(e:io::Error)->io::Error {
    if matches!(e.raw_os_error(),Some(32 | 33)) {
        io::Error::new(io::ErrorKind::WouldBlock,
            "Chrome Profile đang được sử dụng. Hãy đóng các cửa sổ và ứng dụng nền dùng hồ sơ này rồi thử lại.")
    } else { e }
}

// Chrome can share a browser process across profiles. Probe only files in
// this profile. Never create missing markers or follow directory junctions.
fn check_profile_idle(profile:&Path)->io::Result<()> {
    for name in ["History","Web Data","Favicons","Network/Cookies",
        "Local Storage/leveldb/LOCK","Session Storage/LOCK","Sync Data/LevelDB/LOCK"] {
        let file=profile.join(name);
        let probe=||->io::Result<()> {
            let _parents=win_fs::pin_parents(file.parent().ok_or_else(||invalid("Thiếu thư mục hồ sơ"))?)?;
            let _guard=win_fs::pin_exclusive_read(&file)?;
            Ok(())
        };
        match probe() {
            Ok(())=>{},
            Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(cache_error(e)),
        }
    }
    Ok(())
}

pub fn check_cache_ready(profile:&Path)->io::Result<()> {
    cache_scope(profile).map(|_|()).map_err(cache_error)
}

fn cache_scope(profile:&Path)->io::Result<(Vec<PathBuf>,Vec<File>)>{
    let (args,mut pins)=profile_args(profile)?;win_fs::guard_user_data(profile)?;
    let mut targets=Vec::new();
    if args.len()==2{
        check_profile_idle(profile)?;
        for n in PROFILE_CACHES{targets.push(profile.join(n));}
    }else{
        let mut profiles=0;
        for child in fs::read_dir(profile)?{
            let child=child?;let name=child.file_name();
            if !name.to_str().is_some_and(profile_name){continue;}
            let p=child.path();pins.push(win_fs::pin(&p,true)?);sibling_absent(&p)?;
            match fs::symlink_metadata(p.join("Preferences")){
                Ok(_)=>{let _marker=win_fs::pin(&p.join("Preferences"),false)?;},
                Err(e)if e.kind()==io::ErrorKind::NotFound=>continue,
                Err(e)=>return Err(e)
            }
            check_profile_idle(&p)?;
            profiles+=1;
            for n in PROFILE_CACHES{targets.push(p.join(n));}
            if profiles>128{return Err(invalid("Quá nhiều Chrome Profile"));}
        }
        if profiles==0{return Err(invalid("Không tìm thấy hồ sơ Chrome hợp lệ"));}
        for n in ROOT_CACHES{targets.push(profile.join(n));}
    }
    targets.sort();
    Ok((targets,pins))
}
#[derive(Default,Debug)]
pub struct CacheReport{pub files:u64,pub bytes:u64,pub skipped:Vec<String>}
struct CachePlan{dirs:Vec<File>,files:Vec<(File,u64)>}
const MAX_CACHE_HANDLES:usize=8192;
fn plan_cache(target:&Path)->io::Result<CachePlan>{
    use std::os::windows::fs::OpenOptionsExt;
    fn walk(p:&Path,depth:usize,plan:&mut CachePlan)->io::Result<()>{
        if depth>32||plan.dirs.len()+plan.files.len()>=MAX_CACHE_HANDLES{return Err(invalid("Cache vượt giới hạn kiểm tra"));}
        plan.dirs.push(win_fs::pin(p,true)?);
        for entry in fs::read_dir(p)?{
            let entry=entry?;let name=entry.file_name();let n=name.to_str().ok_or_else(||invalid("Tên cache không phải Unicode"))?;
            if crate::archive_path::safe_member(n)?.len()!=1{return Err(invalid("Tên cache không an toàn"));}
            let path=entry.path();let m=fs::symlink_metadata(&path)?;
            if plan.dirs.len()+plan.files.len()>=MAX_CACHE_HANDLES{return Err(invalid("Cache vượt giới hạn kiểm tra"));}
            if m.is_dir(){walk(&path,depth+1,plan)?;}else{
                win_fs::check(&m,false)?;
                // DELETE + FILE_READ_ATTRIBUTES. Exclusive handle blocks new
                // readers/writers/deleters until the plan is dropped.
                let f=fs::OpenOptions::new().access_mode(0x10080).share_mode(0).custom_flags(0x00200000).open(&path)?;
                win_fs::inspect_file(&f)?;
                let len=f.metadata()?.len();plan.files.push((f,len));
            }
        }Ok(())
    }
    let mut plan=CachePlan{dirs:win_fs::pin_parents(target.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?)?,files:Vec::new()};
    walk(target,0,&mut plan)?;Ok(plan)
}
fn delete_plan(plan:CachePlan,report:&mut CacheReport,mut recheck:impl FnMut()->io::Result<()>)->io::Result<()>{
    // No directory removal, no path-based unlink, no access-rights changes.
    // All handles for this target are validated before removing the first file.
    let CachePlan{dirs:_dirs,files}=plan;
    recheck()?;
    for (i,(f,len)) in files.into_iter().enumerate(){
        if i%128==0{recheck()?;}
        win_fs::delete_cache_file(&f)?;
        drop(f);
        report.files+=1;report.bytes=report.bytes.saturating_add(len);
    }Ok(())
}
pub fn clean_cache(profile:&Path)->io::Result<CacheReport>{
    let (targets,_pins)=cache_scope(profile).map_err(cache_error)?;
    let mut report=CacheReport::default();
    let check=||->io::Result<()>{
        let (now,_)=cache_scope(profile).map_err(cache_error)?;
        if now!=targets{return Err(invalid("Phạm vi Chrome Profile đã thay đổi"));}
        Ok(())
    };
    // Probe every cache before deleting anything. Drop each plan to keep
    // the handle budget per directory, then validate again at deletion.
    let mut ready=Vec::new();
    for target in &targets{
        match fs::symlink_metadata(target){
            Err(e)if e.kind()==io::ErrorKind::NotFound=>continue,
            Err(e)=>return Err(cache_error(e)),
            Ok(_)=>{}
        }
        match plan_cache(target).map_err(cache_error){
            Ok(_)=>ready.push(target),
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>return Err(e),
            Err(e)=>report.skipped.push(format!("{}: {e}",target.display())),
        }
    }
    let mut run=||->io::Result<()>{
        for target in ready{
            check()?;
            let plan=plan_cache(target).map_err(cache_error)?;
            delete_plan(plan,&mut report,&check)?;
        }
        Ok(())
    };
    if let Err(e)=run(){
        return Err(io::Error::new(e.kind(),format!("{e}\nĐã dọn {} tệp trước khi dừng.",report.files)));
    }
    Ok(report)
}

#[cfg(test)]mod tests{use super::*;
    #[test]
    fn busy_profile_blocks_only_its_own_scope_before_deletion(){
        let root=std::env::temp_dir().join(format!("filelock-cache-scope-{}",std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("Local State"),b"{}").unwrap();
        let a=root.join("Default");
        let b=root.join("Profile 1");
        for p in [&a,&b] {
            fs::create_dir_all(p.join("Cache")).unwrap();
            fs::write(p.join("Preferences"),b"{}").unwrap();
            fs::write(p.join("Cache/item"),b"keep").unwrap();
        }
        fs::write(b.join("History"),b"history").unwrap();
        let busy=File::open(b.join("History")).unwrap();
        assert_eq!(check_cache_ready(&b).unwrap_err().kind(),io::ErrorKind::WouldBlock);
        assert!(clean_cache(&b).is_err());
        assert!(clean_cache(&root).is_err());
        assert_eq!(clean_cache(&a).unwrap().files,1);
        drop(busy);
        fs::create_dir(b.join("GPUCache")).unwrap();
        fs::write(b.join("GPUCache/index"),b"busy").unwrap();
        let held=File::open(b.join("GPUCache/index")).unwrap();
        assert_eq!(clean_cache(&b).unwrap_err().kind(),io::ErrorKind::WouldBlock);
        assert!(b.join("Cache/item").exists());
        drop(held);
        assert_eq!(clean_cache(&b).unwrap().files,2);
        assert_eq!(fs::read(b.join("History")).unwrap(),b"history");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]fn cache_allowlist_and_exclusive_handles(){
        let mut b=[0;16];openssl::rand::rand_bytes(&mut b).unwrap();
        let root=std::env::temp_dir().join(format!("filelock-cache-{}",b.iter().map(|x|format!("{x:02x}")).collect::<String>()));
        fs::create_dir(&root).unwrap();fs::write(root.join("Local State"),b"{}").unwrap();
        let p=root.join("Default");fs::create_dir(&p).unwrap();fs::write(p.join("Preferences"),b"{}").unwrap();
        fs::write(p.join("Cookies"),b"keep").unwrap();
        let service=p.join("Service Worker");fs::create_dir(&service).unwrap();fs::write(service.join("CacheStorage"),b"keep").unwrap();
        let cache=p.join("Cache");fs::create_dir(&cache).unwrap();fs::write(cache.join("a"),b"abc").unwrap();
        {let (targets,_pins)=cache_scope(&p).unwrap();assert!(targets.contains(&cache));assert!(!targets.contains(&service));assert!(!targets.contains(&root.join("ShaderCache")));}
        {let (targets,_pins)=cache_scope(&root).unwrap();assert!(targets.contains(&cache));assert!(targets.contains(&root.join("ShaderCache")));}
        let plan=plan_cache(&cache).unwrap();assert!(fs::remove_file(cache.join("a")).is_err());let mut report=CacheReport::default();
        delete_plan(plan,&mut report,||Ok(())).unwrap();
        assert_eq!(report.files,1);assert_eq!(report.bytes,3);assert!(cache.is_dir());assert!(!cache.join("a").exists());assert!(p.join("Cookies").exists());assert!(service.join("CacheStorage").exists());
        fs::write(cache.join("b"),b"keep").unwrap();fs::hard_link(cache.join("b"),p.join("linked")).unwrap();
        assert!(plan_cache(&cache).is_err());assert!(cache.join("b").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]fn auto_launch_only_inside_restored_folder(){
        let root=Path::new(r"C:\Private\Chrome");
        assert!(restored_profile_scope(root,root).is_ok());
        assert!(restored_profile_scope(root,Path::new(r"C:\Private\Chrome\Default")).is_ok());
        assert!(restored_profile_scope(root,Path::new(r"C:\Private\Chrome-other")).is_err());
        assert!(restored_profile_scope(root,Path::new(r"C:\Private\Chrome\..\other")).is_err());
        assert!(restored_profile_scope(root,Path::new("")).is_err());
    }
    #[test]fn refuses_wrong_executable(){assert!(find_chrome(Path::new(r"C:\Windows\notepad.exe")).is_err());assert!(find_chrome(Path::new("chrome.exe")).is_err());}
    #[test]fn scopes_profile_and_blocks_archive(){let mut b=[0;16];openssl::rand::rand_bytes(&mut b).unwrap();let root=std::env::temp_dir().join(format!("filelock-chrome-{}",b.iter().map(|x|format!("{x:02x}")).collect::<String>()));fs::create_dir(&root).unwrap();fs::write(root.join("Local State"),b"{}").unwrap();let p=root.join("Profile 1");fs::create_dir(&p).unwrap();fs::write(p.join("Preferences"),b"{}").unwrap();{let (args,_pins)=profile_args(&p).unwrap();assert_eq!(args.len(),2);assert_eq!(args[1],OsString::from("--profile-directory=Profile 1"));}let lock=root.join("Profile 1.lock");fs::write(&lock,b"sample").unwrap();assert!(profile_args(&p).is_err());fs::remove_dir_all(root).unwrap();}
    #[test]fn refuses_unsigned_chrome(){let p=std::env::temp_dir().join(format!("filelock-unsigned-{}",std::process::id()));fs::create_dir(&p).unwrap();let e=p.join("chrome.exe");fs::write(&e,b"not an executable").unwrap();{let f=win_fs::pin(&e,false).unwrap();assert!(verify_google(&e,&f).is_err());}fs::remove_dir_all(p).unwrap();}
}
