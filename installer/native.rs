#![windows_subsystem = "windows"]
// Native per-user installer. No shell, network, elevation or recursive deletion.
#[cfg(not(windows))]
fn main(){eprintln!("Windows only");}
#[cfg(windows)]
mod native {
use std::{ffi::OsStr,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf,Component},process::Command,sync::mpsc};
use sha2::{Digest,Sha256};
use windows::{core::{HSTRING,GUID,Interface,PCWSTR,w},Win32::{
 Foundation::{HWND,WPARAM,LPARAM,LRESULT,RECT,HINSTANCE},
 Graphics::Gdi::{CreateFontW,DeleteObject,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,FF_SWISS,FW_NORMAL,FW_BOLD,COLOR_WINDOW,HFONT,HBRUSH},
 System::{Com::{CoInitializeEx,CoUninitialize,COINIT_APARTMENTTHREADED,CoCreateInstance,CoTaskMemFree,CLSCTX_INPROC_SERVER,IPersistFile},LibraryLoader::GetModuleHandleW,Registry::*},
 UI::{Controls::{InitCommonControlsEx,INITCOMMONCONTROLSEX,ICC_PROGRESS_CLASS,ICC_STANDARD_CLASSES,PROGRESS_CLASSW,PBM_SETPOS,PBM_SETRANGE32,PBS_SMOOTH},
 HiDpi::{AdjustWindowRectExForDpi,GetDpiForWindow,GetDpiForSystem},
 Input::KeyboardAndMouse::EnableWindow,
 Shell::{SHGetKnownFolderPath,FOLDERID_Programs,FOLDERID_Desktop,KF_FLAG_DEFAULT,IShellLinkW,ShellLink,FileOpenDialog,IFileOpenDialog,FOS_PICKFOLDERS,FOS_FORCEFILESYSTEM,SIGDN_FILESYSPATH},
 WindowsAndMessaging::*}
}};
type R<T> = Result<T,Box<dyn std::error::Error>>;
const PAYLOAD:&[u8]=include_bytes!("../dist/FileLock.exe");
const KEY:&str=r"Software\Microsoft\Windows\CurrentVersion\Uninstall\FileLockNative";
const SETUP:&str="FileLock-Uninstall.exe";
const APP:&str="FileLock.exe";
const LINK:&str="FileLock.lnk";
const START:i32=101; const BROWSE:i32=102; const DESKTOP:i32=103; const LAUNCH:i32=104; const PROG:i32=105; const STATUS:i32=106; const INSTALL:i32=107; const CANCEL:i32=108;
fn err(s:&str)->Box<dyn std::error::Error>{std::io::Error::other(s).into()}
fn hash(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
fn file_hash(p:&Path)->R<String>{
    let m=fs::symlink_metadata(p)?;
    use std::os::windows::fs::MetadataExt;
    if !m.is_file()||m.file_attributes()&0x400!=0{return Err(err("Unexpected file or link"));}
    let mut f=File::open(p)?;let mut h=Sha256::new();let mut b=[0;65536];
    loop{let n=f.read(&mut b)?;if n==0{break;}h.update(&b[..n]);}Ok(format!("{:x}",h.finalize()))
}
fn absent(p:&Path)->R<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(false),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e.into())}}
fn local_dir(p:&Path)->R<()>{
    use std::os::windows::fs::MetadataExt;
    use std::path::Prefix;
    if !p.is_absolute()||!matches!(p.components().next(),Some(Component::Prefix(x)) if matches!(x.kind(),Prefix::Disk(_)))||p.components().any(|x|matches!(x,Component::ParentDir|Component::CurDir)){return Err(err("Choose an absolute local drive path"));}
    for a in p.ancestors().filter(|p|!p.as_os_str().is_empty()){
        match fs::symlink_metadata(a){Ok(m) if !m.is_dir()||m.file_attributes()&0x400!=0=>return Err(err("Directory or ancestor is a reparse point")),Ok(_)=>{},Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}
    }Ok(())
}
fn target(p:&Path)->R<()>{
    local_dir(p)?;
    if !p.file_name().is_some_and(|x|x.eq_ignore_ascii_case("FileLock")){return Err(err("Installation directory must end in FileLock"));}
    // Do not install inside the password/config store.
    let base=std::env::var_os("LOCALAPPDATA").ok_or_else(||err("LOCALAPPDATA missing"))?;
    let data=PathBuf::from(base).join("FileLock");
    let fold=|v:&Path|v.to_string_lossy().to_lowercase();
    if fold(p)==fold(&data)||fold(p).starts_with(&(fold(&data)+"\\")){return Err(err("Choose a directory outside FileLock user data"));}
    Ok(())
}
fn same(a:&Path,b:&Path)->bool{a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())}
fn put(name:&str,v:&str)->R<()>{
    let d:Vec<u16>=v.encode_utf16().chain(Some(0)).collect();
    unsafe{RegSetKeyValueW(HKEY_CURRENT_USER,&HSTRING::from(KEY),&HSTRING::from(name),REG_SZ.0,Some(d.as_ptr().cast()),(d.len()*2)as u32).ok()?;}Ok(())
}
fn get(name:&str)->Option<String>{
    let mut b=vec![0u16;32768];let mut n=(b.len()*2)as u32;
    unsafe{RegGetValueW(HKEY_CURRENT_USER,&HSTRING::from(KEY),&HSTRING::from(name),RRF_RT_REG_SZ,None,Some(b.as_mut_ptr().cast()),Some(&mut n)).ok()?;}
    if n<2||n as usize>b.len()*2||n%2!=0{return None;}
    String::from_utf16(&b[..n as usize/2-1]).ok()
}
fn clear_registration()->R<()>{unsafe{RegDeleteTreeW(HKEY_CURRENT_USER,&HSTRING::from(KEY)).ok()?;}Ok(())}
fn known(id:&GUID)->R<PathBuf>{unsafe{
    let p=SHGetKnownFolderPath(id,KF_FLAG_DEFAULT,None)?;
    let value=p.to_string();CoTaskMemFree(Some(p.0.cast()));Ok(PathBuf::from(value?))
}}
struct Com;
impl Com{fn init()->R<Self>{unsafe{CoInitializeEx(None,COINIT_APARTMENTTHREADED).ok()?;}Ok(Self)}}
impl Drop for Com{fn drop(&mut self){unsafe{CoUninitialize();}}}
fn link_file(p:&Path,exe:&Path)->R<()>{unsafe{
    let l:IShellLinkW=CoCreateInstance(&ShellLink,None,CLSCTX_INPROC_SERVER)?;
    l.SetPath(&HSTRING::from(exe.as_os_str()))?;
    l.SetWorkingDirectory(&HSTRING::from(exe.parent().ok_or_else(||err("Missing parent"))?.as_os_str()))?;
    l.SetIconLocation(&HSTRING::from(exe.as_os_str()),0)?;
    l.SetDescription(w!("FileLock"))?;
    l.cast::<IPersistFile>()?.Save(&HSTRING::from(p.as_os_str()),true)?;
}Ok(())}
fn write_new(p:&Path,b:&[u8])->R<()>{let mut f=OpenOptions::new().write(true).create_new(true).open(p)?;f.write_all(b)?;f.sync_all()?;drop(f);if file_hash(p)?!=hash(b){return Err(err("File checksum mismatch"));}Ok(())}
fn verify_owned(p:&Path,expected:&str)->R<()>{if expected.len()!=64||file_hash(p)?!=expected{return Err(err("Installed file changed. No unverified file will be removed or replaced."));}Ok(())}
fn temp_name(dir:&Path,prefix:&str)->PathBuf{dir.join(format!("{prefix}-{}-{}.tmp",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()))}
fn default_dir()->PathBuf{get("InstallLocation").map(PathBuf::from).unwrap_or_else(||std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default().join("Programs").join("FileLock"))}
fn install(dir:&Path,desktop:bool,mut progress:impl FnMut(u32,&str))->R<()>{
    target(dir)?;let _com=Com::init()?;
    if PAYLOAD.len()<2||&PAYLOAD[..2]!=b"MZ"{return Err(err("Embedded executable is missing"));}
    let exe=dir.join(APP);let uninst=dir.join(SETUP);
    let menu=known(&FOLDERID_Programs)?.join(LINK);let desk=known(&FOLDERID_Desktop)?.join(LINK);
    let old=get("InstallLocation");
    if let Some(old)=old {
        if !same(Path::new(&old),dir){return Err(err("Uninstall the existing FileLock first to change installation folder."));}
        verify_owned(&exe,&get("PayloadHash").ok_or_else(||err("Missing registered checksum"))?)?;
        verify_owned(&uninst,&get("SetupHash").ok_or_else(||err("Missing setup checksum"))?)?;
        progress(20,"Updating application; close FileLock before updating.");
        let stage=temp_name(dir,"filelock-update");
        write_new(&stage,PAYLOAD)?;
        // Atomic same-volume replacement; a running/locked executable fails
        // without forcibly terminating FileLock or altering locked data.
        if let Err(e)=fs::rename(&stage,&exe){let _=fs::remove_file(&stage);return Err(e.into());}
        put("PayloadHash",&hash(PAYLOAD))?;
        if desktop&&absent(&desk)?{link_file(&desk,&exe)?;put("DesktopHash",&file_hash(&desk)?)?;}
        progress(100,"Update complete.");return Ok(());
    }
    if !absent(dir)?&&fs::read_dir(dir)?.next().is_some(){return Err(err("Choose an empty new FileLock folder; existing data will not be overwritten."));}
    if !absent(&menu)?||(desktop&&!absent(&desk)?){return Err(err("FileLock shortcut already exists; it will not be overwritten."));}
    progress(10,"Preparing installation folder...");
    fs::create_dir_all(dir)?;target(dir)?;
    let me=std::env::current_exe()?;let setup_bytes=fs::read(me)?;
    progress(35,"Installing FileLock.exe...");
    // If an error interrupts first install, preserve all files rather than
    // recursively deleting an installation directory chosen by the user.
    write_new(&exe,PAYLOAD)?;write_new(&uninst,&setup_bytes)?;
    progress(75,"Creating shortcuts...");
    link_file(&menu,&exe)?;let menu_hash=file_hash(&menu)?;
    let desk_hash=if desktop{link_file(&desk,&exe)?;file_hash(&desk)?}else{String::new()};
    progress(90,"Registering with Windows Settings...");
    put("DisplayName","FileLock")?;put("Publisher","FileLock")?;
    put("DisplayIcon",&format!("\"{}\",0",exe.display()))?;
    put("PayloadHash",&hash(PAYLOAD))?;put("SetupHash",&hash(&setup_bytes))?;
    put("MenuHash",&menu_hash)?;put("DesktopHash",&desk_hash)?;
    put("UninstallString",&format!("\"{}\" --uninstall",uninst.display()))?;
    put("QuietUninstallString",&format!("\"{}\" --uninstall --silent",uninst.display()))?;
    put("InstallLocation",&dir.to_string_lossy())?;
    progress(100,"Installation complete.");Ok(())
}
fn remove_owned(p:&Path,h:Option<String>)->R<()>{
    if absent(p)?{return Ok(());}verify_owned(p,&h.ok_or_else(||err("Missing checksum"))?)?;fs::remove_file(p)?;Ok(())
}
fn uninstall(dir:&Path)->R<()>{
    target(dir)?;
    let _com=Com::init()?;
    if !get("InstallLocation").is_some_and(|p|same(Path::new(&p),dir)){return Err(err("Installation is not registered"));}
    let exe=dir.join(APP);let uninst=dir.join(SETUP);
    // Verify every existing binary before any removal. Only exact installed
    // names, never a recursive directory operation.
    if !absent(&exe)?{verify_owned(&exe,&get("PayloadHash").ok_or_else(||err("Missing checksum"))?)?;}
    if !absent(&uninst)?{verify_owned(&uninst,&get("SetupHash").ok_or_else(||err("Missing checksum"))?)?;}
    remove_owned(&exe,get("PayloadHash"))?;
    remove_owned(&uninst,get("SetupHash"))?;
    for (id,name) in [(&FOLDERID_Programs,"MenuHash"),(&FOLDERID_Desktop,"DesktopHash")]{
        let p=known(id)?.join(LINK);
        // Preserve shortcuts not created by this setup or changed by user.
        if let Some(h)=get(name){if !h.is_empty()&&!absent(&p)?&&file_hash(&p).ok().as_deref()==Some(h.as_str()){fs::remove_file(&p)?;}}
    }
    clear_registration()?;
    // Keep the selected installation folder and all personal data.
    Ok(())
}
fn msg(owner:Option<HWND>,s:&str,flags:MESSAGEBOX_STYLE)->MESSAGEBOX_RESULT{unsafe{MessageBoxW(owner,&HSTRING::from(s),w!("FileLock Setup"),flags)}}
fn browse(owner:HWND)->R<Option<PathBuf>>{unsafe{
    let d:IFileOpenDialog=CoCreateInstance(&FileOpenDialog,None,CLSCTX_INPROC_SERVER)?;
    d.SetOptions(d.GetOptions()?|FOS_PICKFOLDERS|FOS_FORCEFILESYSTEM)?;
    if d.Show(Some(owner)).is_err(){return Ok(None);}
    let item=d.GetResult()?;let p=item.GetDisplayName(SIGDN_FILESYSPATH)?;let s=p.to_string();CoTaskMemFree(Some(p.0.cast()));
    let mut path=PathBuf::from(s?);if !path.file_name().is_some_and(|n|n.eq_ignore_ascii_case("FileLock")){path.push("FileLock");}Ok(Some(path))
}}
#[derive(Default)]
struct Args{uninstall:bool,silent:bool,desktop:bool,launch:bool,dir:Option<PathBuf>,worker:Option<u32>}
fn parse(items:impl IntoIterator<Item=String>)->Args{
    let mut a=Args{desktop:true,launch:true,..Default::default()};
    for s in items{match s.as_str(){"--uninstall"=>a.uninstall=true,"--silent"|"/S"=>a.silent=true,"--no-desktop"=>a.desktop=false,"--no-launch"=>a.launch=false,_=>{if let Some(v)=s.strip_prefix("--dir="){a.dir=Some(PathBuf::from(v));}if let Some(v)=s.strip_prefix("--uninstall-worker="){a.worker=v.parse().ok();}}}}a
}
fn wait_parent(pid:u32)->R<()>{
    use windows_sys::Win32::{Foundation::CloseHandle,System::Threading::{OpenProcess,WaitForSingleObject}};
    unsafe{let h=OpenProcess(0x00100000,0,pid);if !h.is_null(){let r=WaitForSingleObject(h,30000);CloseHandle(h);if r!=0{return Err(err("Installer did not exit"));}}}Ok(())
}
fn run_uninstall(a:&Args)->R<()>{
    let dir=PathBuf::from(get("InstallLocation").ok_or_else(||err("FileLock is not installed"))?);
    if a.dir.as_ref().is_some_and(|p|!same(p,&dir)){return Err(err("Uninstall location does not match registration"));}
    if let Some(pid)=a.worker{wait_parent(pid)?;uninstall(&dir)?;if !a.silent{msg(None,"FileLock removed. Your data and installation folder are retained.",MB_OK|MB_ICONINFORMATION);}return Ok(());}
    if !a.silent&&msg(None,"Remove FileLock? Your passwords, settings, locked files and all other data will be retained.",MB_YESNO|MB_ICONQUESTION)!=IDYES{return Ok(());}
    let current=std::env::current_exe()?;
    if same(&current,&dir.join(SETUP)){
        verify_owned(&current,&get("SetupHash").ok_or_else(||err("Missing setup checksum"))?)?;
        let temp=std::env::temp_dir();let worker=temp_name(&temp,"FileLock-uninstall").with_extension("exe");write_new(&worker,&fs::read(&current)?)?;
        let mut cmd=Command::new(&worker);cmd.arg(format!("--uninstall-worker={}",std::process::id()));if a.silent{cmd.arg("--silent");}cmd.spawn()?;return Ok(());
    }
    uninstall(&dir)?;if !a.silent{msg(None,"FileLock removed. Your data and installation folder are retained.",MB_OK|MB_ICONINFORMATION);}Ok(())
}
enum Event{Progress(u32,String),Done(Result<(),String>)}
struct State{edit:HWND,browse:HWND,desktop:HWND,launch:HWND,progress:HWND,status:HWND,install:HWND,cancel:HWND,body:HFONT,title:HFONT,rx:Option<mpsc::Receiver<Event>>,dir:PathBuf,done:bool}
fn set(h:HWND,s:&str){unsafe{let _=SetWindowTextW(h,&HSTRING::from(s));}}
fn read(h:HWND)->String{unsafe{let mut b=vec![0u16;(GetWindowTextLengthW(h).max(0)+1)as usize];let n=GetWindowTextW(h,&mut b);String::from_utf16_lossy(&b[..n.max(0)as usize])}}
fn checked(h:HWND)->bool{unsafe{SendMessageW(h,BM_GETCHECK,Some(WPARAM(0)),Some(LPARAM(0))).0==1}}
fn enable(h:HWND,b:bool){unsafe{let _=EnableWindow(h,b);}}
unsafe fn ctrl(h:HWND,class:PCWSTR,label:&str,style:u32,x:i32,y:i32,w:i32,ht:i32,id:i32,font:HFONT)->HWND{
    let c=CreateWindowExW(WINDOW_EX_STYLE(0),class,&HSTRING::from(label),WINDOW_STYLE(WS_CHILD.0|WS_VISIBLE.0|style),x,y,w,ht,Some(h),Some(HMENU(id as usize as *mut _)),None,None).unwrap_or_default();
    let _=SendMessageW(c,WM_SETFONT,Some(WPARAM(font.0 as usize)),Some(LPARAM(1)));c
}
unsafe extern "system" fn wnd(h:HWND,m:u32,wparam:WPARAM,l:LPARAM)->LRESULT{
    let p=GetWindowLongPtrW(h,GWLP_USERDATA)as *mut State;
    match m{
        WM_CREATE=>{
            let d=GetDpiForWindow(h).max(96)as i32;let sc=|v:i32|(v*d+48)/96;
            let font=|size:i32,bold:bool|CreateFontW(-sc(size),0,0,0,if bold{FW_BOLD.0 as i32}else{FW_NORMAL.0 as i32},0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,(DEFAULT_PITCH.0|FF_SWISS.0)as u32,w!("Segoe UI"));
            let title=font(22,true);let body=font(14,false);
            let staticc=|s:&str,x,y,wi,he,f|ctrl(h,w!("STATIC"),s,0,sc(x),sc(y),sc(wi),sc(he),0,f);
            staticc("FileLock",24,18,480,30,title);staticc("Cài đặt FileLock — bảo vệ thư mục và Chrome Profile.",24,52,480,22,body);
            staticc("Thư mục cài đặt:",24,87,480,20,body);
            let dir=default_dir();
            let edit=ctrl(h,w!("EDIT"),&dir.to_string_lossy(),WS_TABSTOP.0|WS_BORDER.0|ES_AUTOHSCROLL as u32,sc(24),sc(110),sc(386),sc(27),START,body);
            let btn=|s:&str,x,y,wi,id,sty|ctrl(h,w!("BUTTON"),s,WS_TABSTOP.0|sty,sc(x),sc(y),sc(wi),sc(30),id,body);
            let browse=btn("Chọn...",418,109,90,BROWSE,BS_PUSHBUTTON as u32);
            let desktop=btn("Tạo biểu tượng trên Desktop",24,149,480,DESKTOP,BS_AUTOCHECKBOX as u32);
            let launch=btn("Mở FileLock sau khi cài đặt",24,181,480,LAUNCH,BS_AUTOCHECKBOX as u32);
            let _=SendMessageW(desktop,BM_SETCHECK,Some(WPARAM(1)),Some(LPARAM(0)));
            let _=SendMessageW(launch,BM_SETCHECK,Some(WPARAM(1)),Some(LPARAM(0)));
            let progress=ctrl(h,PROGRESS_CLASSW,"",PBS_SMOOTH,sc(24),sc(226),sc(484),sc(18),PROG,body);
            let _=SendMessageW(progress,PBM_SETRANGE32,Some(WPARAM(0)),Some(LPARAM(100)));
            let status=ctrl(h,w!("STATIC"),"Sẵn sàng cài đặt.",0,sc(24),sc(254),sc(484),sc(28),STATUS,body);
            let install=btn("Cài đặt",310,300,94,INSTALL,BS_DEFPUSHBUTTON as u32);let cancel=btn("Hủy",414,300,94,CANCEL,BS_PUSHBUTTON as u32);
            let state=State{edit,browse,desktop,launch,progress,status,install,cancel,body,title,rx:None,dir,done:false};
            SetWindowLongPtrW(h,GWLP_USERDATA,Box::into_raw(Box::new(state))as isize);LRESULT(0)
        }
        WM_COMMAND if !p.is_null()=>{
            let s=&mut *p;match (wparam.0&0xffff)as i32{
                BROWSE if s.rx.is_none()&&!s.done=>{if let Ok(Some(d))=browse(h){set(s.edit,&d.to_string_lossy());}},
                INSTALL if s.done=>{if checked(s.launch){if let Err(e)=Command::new(s.dir.join(APP)).spawn(){msg(Some(h),&e.to_string(),MB_OK|MB_ICONERROR);return LRESULT(0);}}let _=DestroyWindow(h);},
                INSTALL if s.rx.is_none()=>{
                    let dir=PathBuf::from(read(s.edit));let desktop=checked(s.desktop);
                    if let Err(e)=target(&dir){msg(Some(h),&e.to_string(),MB_OK|MB_ICONERROR);return LRESULT(0);}
                    s.dir=dir.clone();let (tx,rx)=mpsc::channel();s.rx=Some(rx);
                    for c in [s.edit,s.browse,s.desktop,s.install,s.cancel]{enable(c,false);}set(s.install,"Đang cài...");
                    std::thread::spawn(move||{let r=install(&dir,desktop,|n,t|{let _=tx.send(Event::Progress(n,t.into()));}).map_err(|e|e.to_string());let _=tx.send(Event::Done(r));});
                    SetTimer(Some(h),1,60,None);
                },
                CANCEL if s.rx.is_none()=>{let _=DestroyWindow(h);},
                _=>{}
            }LRESULT(0)
        }
        WM_TIMER if !p.is_null()=>{
            let s=&mut *p;
            while let Some(ev)=s.rx.as_ref().and_then(|r|match r.try_recv(){Ok(v)=>Some(v),Err(mpsc::TryRecvError::Disconnected)=>Some(Event::Done(Err("Installer worker stopped".into()))),Err(_)=>None}){
                match ev{Event::Progress(n,t)=>{let _=SendMessageW(s.progress,PBM_SETPOS,Some(WPARAM(n as usize)),Some(LPARAM(0)));set(s.status,&t);},Event::Done(r)=>{
                    s.rx=None;let _=KillTimer(Some(h),1);match r{Ok(())=>{s.done=true;set(s.install,"Hoàn tất");set(s.status,"Cài đặt thành công.");enable(s.install,true);},Err(e)=>{msg(Some(h),&e,MB_OK|MB_ICONERROR);set(s.status,"Cài đặt thất bại. Dữ liệu được giữ nguyên.");set(s.install,"Cài đặt");for c in [s.edit,s.browse,s.desktop,s.install,s.cancel]{enable(c,true);}}}break;
                }}
            }LRESULT(0)
        }
        WM_CLOSE if !p.is_null()&&(*p).rx.is_some()=>LRESULT(0),
        WM_DESTROY=>{if !p.is_null(){SetWindowLongPtrW(h,GWLP_USERDATA,0);let s=Box::from_raw(p);let _=DeleteObject(s.body.into());let _=DeleteObject(s.title.into());}PostQuitMessage(0);LRESULT(0)},
        _=>DefWindowProcW(h,m,wparam,l)
    }
}
fn gui()->R<()>{let _com=Com::init()?;unsafe{
    let ic=INITCOMMONCONTROLSEX{dwSize:std::mem::size_of::<INITCOMMONCONTROLSEX>()as u32,dwICC:ICC_PROGRESS_CLASS|ICC_STANDARD_CLASSES};let _=InitCommonControlsEx(&ic);
    let instance:HINSTANCE=GetModuleHandleW(None)?.into();let class=w!("FileLockNativeSetup");
    let wc=WNDCLASSEXW{cbSize:std::mem::size_of::<WNDCLASSEXW>()as u32,style:CS_HREDRAW|CS_VREDRAW,lpfnWndProc:Some(wnd),hInstance:instance,hIcon:LoadIconW(Some(instance),PCWSTR(101 as *const u16)).unwrap_or_default(),hCursor:LoadCursorW(None,IDC_ARROW)?,hbrBackground:HBRUSH((COLOR_WINDOW.0+1)as *mut _),lpszClassName:class,..Default::default()};
    if RegisterClassExW(&wc)==0{return Err(err("Could not register setup window"));}
    let dpi=GetDpiForSystem().max(96);let style=WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX;let mut rc=RECT{left:0,top:0,right:(532*dpi/96)as i32,bottom:(350*dpi/96)as i32};
    let _=AdjustWindowRectExForDpi(&mut rc,style,false,WINDOW_EX_STYLE(0),dpi);
    let h=CreateWindowExW(WINDOW_EX_STYLE(0),class,w!("Cài đặt FileLock"),style,CW_USEDEFAULT,CW_USEDEFAULT,rc.right-rc.left,rc.bottom-rc.top,None,None,Some(instance),None)?;
    let _=ShowWindow(h,SW_SHOW);let mut m=MSG::default();
    loop{let result=GetMessageW(&mut m,None,0,0).0;if result<0{return Err(err("Message loop failed"));}if result==0{break;}if !IsDialogMessageW(h,&m).as_bool(){let _=TranslateMessage(&m);DispatchMessageW(&m);}}
}Ok(())}
pub fn main(){
    let a=parse(std::env::args().skip(1));let r=if a.uninstall||a.worker.is_some(){run_uninstall(&a)}else if a.silent{
        let d=a.dir.clone().unwrap_or_else(default_dir);install(&d,a.desktop,|_,_|{}).and_then(|_|{if a.launch{Command::new(d.join(APP)).spawn()?;}Ok(())})
    }else{gui()};
    if let Err(e)=r{if !a.silent{msg(None,&e.to_string(),MB_OK|MB_ICONERROR);}std::process::exit(1);}
}
#[cfg(test)]mod tests{use super::*;
    #[test]fn arguments(){let a=parse(["--silent","--no-desktop","--no-launch","--dir=C:\\Apps\\FileLock"].map(str::to_owned));assert!(a.silent&&!a.desktop&&!a.launch);assert_eq!(a.dir,Some(PathBuf::from(r"C:\Apps\FileLock")));}
    #[test]fn refuses_non_local_paths(){assert!(target(Path::new("FileLock")).is_err());assert!(target(Path::new(r"\\server\share\FileLock")).is_err());assert!(target(Path::new(r"C:\Windows")).is_err());}
    #[test]fn payload_present(){assert!(PAYLOAD.starts_with(b"MZ"));}
}
}
#[cfg(windows)]
fn main(){native::main();}
