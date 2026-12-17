//! On-demand source-file conflict management.
//! Check running images before lock. No forced termination, no
//! shutdown without explicit consent, no retries after publication.
use crate::win_fs;
use std::{collections::BTreeSet,fs,io,os::windows::ffi::{OsStrExt,OsStringExt},path::{Path,PathBuf},ptr::{null,null_mut},thread,time::Duration};
use windows_sys::Win32::{Foundation::{CloseHandle,FILETIME,HANDLE},System::{RestartManager::*,RemoteDesktop::ProcessIdToSessionId,Threading::{OpenProcess,GetProcessTimes,QueryFullProcessImageNameW,PROCESS_QUERY_LIMITED_INFORMATION}}};
fn denied(msg:&str)->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,msg)}
fn check(code:u32)->io::Result<()>{if code==0{Ok(())}else{Err(io::Error::from_raw_os_error(code as i32))}}
pub(crate) fn access_conflict(e:&io::Error)->bool{e.kind()==io::ErrorKind::PermissionDenied||matches!(e.raw_os_error(),Some(5|32|33))}
#[derive(Debug)]
pub(crate) struct SourceConflict{pub path:PathBuf,source:io::Error}
impl std::fmt::Display for SourceConflict{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"{}: {}",self.path.display(),self.source)}}
impl std::error::Error for SourceConflict{fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(&self.source)}}
pub(crate) fn source_error(path:&Path,e:io::Error)->io::Error{
    if access_conflict(&e){io::Error::new(e.kind(),SourceConflict{path:path.to_owned(),source:e})}else{e}
}
pub fn is_cancelled(e:&io::Error)->bool{e.kind()==io::ErrorKind::Interrupted&&e.to_string()=="Đã hủy do xung đột truy cập."}
fn cancelled()->io::Error{io::Error::new(io::ErrorKind::Interrupted,"Đã hủy do xung đột truy cập.")}
pub struct Prompt{pub title:String,pub message:String,pub button:String}
struct Session(u32);
impl Drop for Session{fn drop(&mut self){unsafe{RmEndSession(self.0);}}}
impl Session{
    fn new()->io::Result<Self>{unsafe{let mut handle=0;let mut key=[0u16;33];check(RmStartSession(&mut handle,0,key.as_mut_ptr()))?;Ok(Self(handle))}}
    fn file(&self,p:&Path)->io::Result<()>{
        let text:Vec<u16>=p.as_os_str().encode_wide().chain(Some(0)).collect();
        if text[..text.len()-1].contains(&0){return Err(denied("Đường dẫn không hợp lệ"));}
        let paths=[text.as_ptr()];unsafe{check(RmRegisterResources(self.0,1,paths.as_ptr(),0,null(),0,null()))}
    }
    fn processes(&self,rows:&[RM_PROCESS_INFO])->io::Result<()>{
        let processes:Vec<RM_UNIQUE_PROCESS>=rows.iter().map(|r|r.Process).collect();
        unsafe{check(RmRegisterResources(self.0,0,null(),processes.len()as u32,processes.as_ptr(),0,null()))}
    }
    fn list(&self)->io::Result<(Vec<RM_PROCESS_INFO>,u32)>{
        let mut rows:Vec<RM_PROCESS_INFO>=Vec::new();let mut reason=0;
        for _ in 0..5{
            let mut needed=0;let mut count=rows.len()as u32;
            let p=if rows.is_empty(){null_mut()}else{rows.as_mut_ptr()};
            let result=unsafe{RmGetList(self.0,&mut needed,&mut count,p,&mut reason)};
            if result==0{if count as usize>rows.len(){return Err(denied("Danh sách tiến trình không hợp lệ"));}rows.truncate(count as usize);return Ok((rows,reason));}
            if result!=234{return Err(io::Error::from_raw_os_error(result as i32));}
            if needed>1024{return Err(denied("Quá nhiều tiến trình đang sử dụng dữ liệu"));}
            rows=vec![unsafe{std::mem::zeroed()};needed.max(1)as usize];
        }
        Err(denied("Danh sách tiến trình thay đổi liên tục"))
    }
    fn shutdown(&self)->io::Result<()>{unsafe{check(RmShutdown(self.0,0,None))}}
}
struct Handle(HANDLE);
impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
fn identity(r:&RM_PROCESS_INFO)->(u32,u32,u32){let p=&r.Process;(p.dwProcessId,p.ProcessStartTime.dwHighDateTime,p.ProcessStartTime.dwLowDateTime)}
fn verified_chrome(row:&RM_PROCESS_INFO)->bool{
    unsafe{
        let (pid,hi,lo)=identity(row);
        if pid==0||pid==std::process::id()||!matches!(row.ApplicationType,0|1|2)||row.strServiceShortName[0]!=0{return false;}
        let mut own=0;let mut other=0;
        if ProcessIdToSessionId(std::process::id(),&mut own)==0||ProcessIdToSessionId(pid,&mut other)==0||row.TSSessionId!=own||other!=own{return false;}
        let h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid);if h.is_null(){return false;}
        let _held=Handle(h);
        let mut created:FILETIME=std::mem::zeroed();let mut exit=created;let mut kernel=created;let mut user=created;
        if GetProcessTimes(h,&mut created,&mut exit,&mut kernel,&mut user)==0||(created.dwHighDateTime,created.dwLowDateTime)!=(hi,lo){return false;}
        let mut buf=vec![0u16;32768];let mut n=buf.len()as u32;
        if QueryFullProcessImageNameW(h,0,buf.as_mut_ptr(),&mut n)==0||n as usize>buf.len(){return false;}
        let path=PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize]));
        path.file_name().is_some_and(|n|n.eq_ignore_ascii_case("chrome.exe"))
    }
}
fn approved_subset(approved:&BTreeSet<(u32,u32,u32)>,current:&BTreeSet<(u32,u32,u32)>)->bool{!current.is_empty()&&current.is_subset(approved)}
fn request_chrome_shutdown(rows:&[RM_PROCESS_INFO])->io::Result<bool>{
    if rows.is_empty()||!rows.iter().all(verified_chrome){return Ok(false);}
    let approved:BTreeSet<_>=rows.iter().map(identity).collect();
    // Register ONLY identities approved by the user; RmShutdown refreshes
    // its list internally. Never register filenames in a shutdown session.
    let session=Session::new()?;session.processes(rows)?;
    let (current,reason)=session.list()?;
    let ids=current.iter().map(identity).collect();
    if reason!=0||!approved_subset(&approved,&ids)||!current.iter().all(verified_chrome){return Ok(false);}
    session.shutdown()?;Ok(true)
}

fn folded_path(path:&Path)->PathBuf{
    let s=path.as_os_str().to_string_lossy();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_lowercase())
}

fn running_images(root:&Path)->io::Result<Vec<(u32,String)>>{
    use windows_sys::Win32::{Foundation::{INVALID_HANDLE_VALUE,GetLastError,ERROR_NO_MORE_FILES},
        System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,Process32FirstW,Process32NextW,PROCESSENTRY32W,TH32CS_SNAPPROCESS}};
    let canonical=folded_path(&fs::canonicalize(root)?);
    let selected=folded_path(root);
    let mut found=Vec::new();
    let mut buf=vec![0u16;32768];
    unsafe{
        let snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
        if snapshot==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error());}
        let _snapshot=Handle(snapshot);
        let mut entry:PROCESSENTRY32W=std::mem::zeroed();
        entry.dwSize=std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot,&mut entry)==0{return Err(io::Error::last_os_error());}
        loop{
            let pid=entry.th32ProcessID;
            // Inaccessible system processes and already exited tasks are common.
            // Keep the independent file sharing and final removal checks.
            if pid!=0&&pid!=std::process::id(){
                let h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid);
                if !h.is_null(){
                    let _held=Handle(h);
                    let mut n=buf.len() as u32;
                    if QueryFullProcessImageNameW(h,0,buf.as_mut_ptr(),&mut n)!=0 && n as usize<=buf.len(){
                        let image=PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize]));
                        let path=folded_path(&image);
                        if path.starts_with(&canonical)||path.starts_with(&selected){
                            let name=image.file_name().unwrap_or_default().to_string_lossy().into_owned();
                            found.push((pid,name));
                        }
                    }
                }
            }
            if Process32NextW(snapshot,&mut entry)==0{
                let err=GetLastError();
                if err==ERROR_NO_MORE_FILES{break;}
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
    }
    Ok(found)
}

fn warning(rows:&[(u32,String)])->String{
    let mut message=String::from("Chưa thể khóa vì các tiến trình sau đang chạy từ thư mục đã chọn hoặc thư mục con:\n\n");
    for (pid,name) in rows.iter().take(6){
        message.push_str(&format!("• {name} (PID {pid})\n"));
    }
    if rows.len()>6{message.push_str(&format!("… và {} tiến trình khác.\n",rows.len()-6));}
    message.push_str("\nHãy lưu công việc và thoát ứng dụng, rồi bấm THỬ LẠI để kiểm tra lại. FileLock không tự đóng các tiến trình này.");
    message
}

pub(crate) fn wait_for_apps(root:&Path,ask:&mut dyn FnMut(Prompt)->bool)->io::Result<()>{
    loop{
        let rows=running_images(root)?;
        if rows.is_empty(){return Ok(());}
        if !ask(Prompt{title:"Ứng dụng vẫn đang chạy".into(),message:warning(&rows),button:"THỬ LẠI".into()}){
            return Err(cancelled());
        }
    }
}

pub(crate) fn ensure_idle(root:&Path)->io::Result<()>{
    let rows=running_images(root)?;
    if rows.is_empty(){return Ok(());}
    Err(denied(&warning(&rows).replace("rồi bấm THỬ LẠI để kiểm tra lại","rồi kiểm tra trạng thái trước khi tiếp tục")))
}

fn safe_file(root:&Path,p:&Path)->io::Result<Vec<fs::File>>{
    if !root.is_absolute()||p==root||!p.starts_with(root)||p.components().any(|c|matches!(c,std::path::Component::ParentDir)){return Err(denied("Tệp nằm ngoài phạm vi khóa"));}
    let pins=win_fs::pin_parents(p.parent().ok_or_else(||denied("Thiếu thư mục cha"))?)?;
    win_fs::check(&fs::symlink_metadata(p)?,false)?;Ok(pins)
}
fn probe(root:&Path,p:&Path)->io::Result<()>{
    let _pins=safe_file(root,p)?;
    // Match the exclusive access needed for final removal, including readers.
    // This is a short-lived test; transaction verification is still required.
    let _file=win_fs::pin_exclusive_read(p)?;Ok(())
}
fn candidates(root:&Path)->io::Result<Vec<PathBuf>>{
    fn regular(p:&Path)->bool{fs::symlink_metadata(p).ok().is_some_and(|m|win_fs::check(&m,false).is_ok())}
    let shared=regular(&root.join("Local State"));let individual=regular(&root.join("Preferences"));
    if !shared&&!individual{return Ok(vec![]);}
    let mut roots=vec![root.to_owned()];
    if shared{for e in fs::read_dir(root)?{let e=e?;let n=e.file_name();let n=n.to_string_lossy();if (n=="Default"||n.starts_with("Profile "))&&win_fs::check(&fs::symlink_metadata(e.path())?,true).is_ok(){roots.push(e.path());if roots.len()>=33{break;}}}}
    let mut out=vec![];
    for r in roots{for name in ["Local State","Preferences","Secure Preferences","History","Network/Cookies","Cache/Cache_Data/data_0","Cache/Cache_Data/index"]{
        let p=r.join(name);if regular(&p){out.push(p);}
    }}
    Ok(out)
}
pub(crate) fn recheck(root:&Path)->io::Result<()>{
    ensure_idle(root)?;
    for p in candidates(root)?{probe(root,&p).map_err(|e|source_error(&p,e))?;}Ok(())
}
pub(crate) fn prepare(root:&Path,ask:&mut dyn FnMut(Prompt)->bool,report:&mut dyn FnMut(&str))->io::Result<()>{
    let _pins=win_fs::pin_parents(root)?;win_fs::guard_user_data(root)?;
    report("Đang kiểm tra ứng dụng và tiến trình trong thư mục…");
    wait_for_apps(root,ask)?;
    let mut handled=0;
    for p in candidates(root)?{
        match probe(root,&p){Ok(())=>{},Err(e)if access_conflict(&e)&&handled<3=>{handled+=1;resolve(root,&p,ask,report)?;},Err(e)=>return Err(source_error(&p,e))}
    }Ok(())
}
pub(crate) fn resolve(root:&Path,p:&Path,ask:&mut dyn FnMut(Prompt)->bool,report:&mut dyn FnMut(&str))->io::Result<()>{
    for ms in [150,400]{thread::sleep(Duration::from_millis(ms));match probe(root,p){Ok(())=>return Ok(()),Err(e)if access_conflict(&e)=>{},Err(e)=>return Err(e)}}
    // Validate the path and pin all parents before registering it. The
    // failed file itself cannot be pinned, so do not claim exclusive ownership.
    let _pins=safe_file(root,p)?;
    let diagnosed=(||{let session=Session::new()?;session.file(p)?;session.list()})();
    let (rows,reason)=match diagnosed{Ok(v)=>v,Err(e)=>{report(&format!("Không thể nhận diện tiến trình: {e}"));(vec![],1)}};
    let auto=!rows.is_empty()&&reason==0&&rows.iter().all(verified_chrome);
    let mut body=format!("Tệp đang không thể truy cập: {}\n",p.file_name().unwrap_or_default().to_string_lossy());
    for row in rows.iter().take(5){let n=row.strAppName.iter().position(|&c|c==0).unwrap_or(row.strAppName.len());let name=String::from_utf16_lossy(&row.strAppName[..n]);body.push_str(&format!("• {} (PID {})\n",if name.is_empty(){"Ứng dụng không xác định"}else{&name},identity(row).0));}
    if rows.len()>5{body.push_str("• Và các tiến trình khác.\n");}
    if rows.is_empty(){body.push_str("\nChưa xác định được tiến trình; có thể do quyền NTFS hoặc ứng dụng khác.\n");}
    let (title,button)=if auto{
        body.push_str("\nHãy lưu công việc và tải xuống đang thực hiện. Cho phép Windows yêu cầu Chrome đóng bình thường? Các cửa sổ dùng chung tiến trình có thể đóng.");
        ("Phát hiện xung đột truy cập","ĐÓNG CHROME")
    }else{
        body.push_str("\nHãy thoát ứng dụng đang sử dụng dữ liệu (Chrome: menu Thoát), hoặc kiểm tra quyền truy cập, rồi chọn THỬ LẠI. Không có tiến trình nào bị tự động đóng.");
        ("Xung đột quyền truy cập","THỬ LẠI")
    };
    if !ask(Prompt{title:title.into(),message:body,button:button.into()}){return Err(cancelled());}
    if auto{match request_chrome_shutdown(&rows){Ok(true)=>{},Ok(false)=>report("Không thể yêu cầu đóng Chrome một cách chắc chắn; hãy thoát thủ công."),Err(e)=>report(&format!("Chrome chưa thể đóng an toàn: {e}"))}}
    for ms in [0,200,400,800,1000,1000]{if ms>0{thread::sleep(Duration::from_millis(ms));}match probe(root,p){Ok(())=>return Ok(()),Err(e)if access_conflict(&e)=>{},Err(e)=>return Err(e)}}
    Err(denied("Tệp vẫn đang được sử dụng hoặc không có quyền truy cập. Hãy thoát hẳn ứng dụng và thử lại."))
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]
    fn nested_process_blocks_until_closed(){
        use std::process::{Command,Stdio};
        let root=std::env::temp_dir().join(format!("filelock-running-{}",std::process::id()));
        let nested=root.join("tools");
        fs::create_dir_all(&nested).unwrap();
        let exe=nested.join("cmd.exe");
        fs::copy(std::env::var_os("ComSpec").unwrap(),&exe).unwrap();
        let mut child=Command::new(&exe).args(["/D","/Q"]).stdin(Stdio::piped())
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let pid=child.id();
        let mut asked=false;
        let err=wait_for_apps(&root,&mut |p|{
            asked=true;
            assert_eq!(p.button,"THỬ LẠI");
            assert!(p.message.contains(&format!("cmd.exe (PID {pid})")));
            false
        }).unwrap_err();
        assert!(asked&&is_cancelled(&err));
        assert!(child.try_wait().unwrap().is_none());
        assert!(ensure_idle(&root).is_err());
        let mut count=0;
        wait_for_apps(&root,&mut |_|{
            count+=1;
            assert!(count<=2);
            if count==2{
                drop(child.stdin.take());
                child.wait().unwrap();
            }
            true
        }).unwrap();
        assert_eq!(count,2);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn process_paths_respect_directory_boundaries(){
        let root=folded_path(Path::new(r"\\?\C:\Data\Game"));
        assert!(folded_path(Path::new(r"C:\DATA\Game\bin\app.exe")).starts_with(&root));
        assert!(!folded_path(Path::new(r"C:\Data\Games\app.exe")).starts_with(&root));
    }
    #[test]
    fn shared_reader_cancels_lock_before_publication(){
        let root=std::env::temp_dir().join(format!("filelock-reader-{}",std::process::id()));
        fs::create_dir(&root).unwrap();
        let file=root.join("ordinary.txt");
        fs::write(&file,b"sample").unwrap();
        let reader=fs::File::open(&file).unwrap();
        let mut asked=false;
        let result=crate::folder::prepare_lock_interactive(&root,b"sample-pass",&mut |p|{
            asked=true;
            assert!(p.message.contains("ordinary.txt"));
            false
        },&mut |_|{});
        assert!(asked&&result.as_ref().err().is_some_and(is_cancelled));
        assert!(!root.with_extension("lock").exists());
        assert_eq!(fs::read(&file).unwrap(),b"sample");
        drop(reader);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]fn approved_pid_and_creation_time_must_match(){let a=BTreeSet::from([(10,1,2),(20,3,4)]);assert!(approved_subset(&a,&BTreeSet::from([(10,1,2)])));assert!(!approved_subset(&a,&BTreeSet::from([(10,1,3)])));assert!(!approved_subset(&a,&BTreeSet::new()));}
    #[test]fn unrelated_chrome_does_not_block_plain_folder(){
        let p=std::env::temp_dir().join(format!("filelock-conflict-{}",std::process::id()));fs::create_dir(&p).unwrap();
        fs::write(p.join("ordinary.txt"),b"sample").unwrap();assert!(candidates(&p).unwrap().is_empty());
        let mut asked=false;prepare(&p,&mut |_|{asked=true;false},&mut |_|{}).unwrap();assert!(!asked);
        fs::remove_dir_all(p).unwrap();
    }
    #[test]fn sharing_conflict_is_scoped_to_file(){
        use std::os::windows::fs::OpenOptionsExt;
        let p=std::env::temp_dir().join(format!("filelock-probe-{}",std::process::id()));fs::create_dir(&p).unwrap();
        let file=p.join("Preferences");fs::write(&file,b"{}").unwrap();
        let writer=fs::OpenOptions::new().write(true).share_mode(3).open(&file).unwrap();
        assert!(access_conflict(&probe(&p,&file).unwrap_err()));drop(writer);assert!(probe(&p,&file).is_ok());
        fs::remove_dir_all(p).unwrap();
    }
}
