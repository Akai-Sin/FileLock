//! Win32 window with native editors and shared-canvas main buttons.
//! Native frame by default; opt-in extended frame uses documented DWM messages.
use filelock::{archive_guard::ArchiveGuard,chrome,folder,password_store,layout::*};
use crate::renderer::{Renderer,fill,rgb,blend};
use std::{cell::RefCell, collections::BTreeMap, ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf, ptr::{null,null_mut}, sync::mpsc, time::Instant};
use windows_sys::Win32::{Foundation::*,Graphics::{Gdi::*,Dwm::*},System::{LibraryLoader::*,Com::*,DataExchange::{OpenClipboard,CloseClipboard,EmptyClipboard,SetClipboardData},Memory::{GlobalAlloc,GlobalLock,GlobalUnlock,GMEM_MOVEABLE}},UI::{WindowsAndMessaging::*,Controls::*,Shell::*,HiDpi::*,Input::KeyboardAndMouse::*}};
use zeroize::{Zeroize,Zeroizing};
const ID_FOLDER:i32=101;const ID_PW:i32=102;const ID_PROFILE:i32=103;const ID_CHROME:i32=104;const ID_LOG:i32=105;const LOG_BAR:i32=106;
const OPEN:i32=201;const LOCK:i32=202;const REFRESH:i32=203;const CLEAR:i32=204;const BROWSE:i32=205;const CHANGE:i32=206;const FORGET:i32=207;const SHOW:i32=208;const UNLOCK:i32=209;const BROWSE_PROFILE:i32=210;const BROWSE_CHROME:i32=211;const CACHE:i32=212;const LAUNCH:i32=213;const AUTO:i32=214;
const VERIFY:i32=215;const BROWSE_ARCHIVE:i32=216;const ACK_UNLOCK:i32=217;
const RECOVER_PASSWORD:i32=218;
const TIMER:usize=1;
// Full workflow is enabled by default; --no-default-features builds copy-only mode.
const FINALIZE:bool=cfg!(feature="experimental-finalize");
thread_local! {static APP:RefCell<Option<App>>=const{RefCell::new(None)};static CUSTOM:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};static MODAL:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};static AUTO_CHECKED:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
fn archive_path(folder:&std::path::Path)->PathBuf{let mut n=folder.as_os_str().to_os_string();n.push(".lock");PathBuf::from(n)}
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
fn px(v:i32,s:f32)->i32{(v as f32*s).round() as i32}
unsafe fn get_text(h:HWND)->Vec<u16>{let n=GetWindowTextLengthW(h).max(0) as usize;let mut b=vec![0;n+1];let got=GetWindowTextW(h,b.as_mut_ptr(),b.len() as i32).max(0) as usize;b.truncate(got);b}
unsafe fn set_text(h:HWND,s:&str){SetWindowTextW(h,wide(s).as_ptr());}
// Use the Unicode bullet (U+2022) in every native password editor.
// Windows may choose a different default mask depending on the edit theme.
const PASSWORD_MASK:usize='•' as usize;
unsafe fn set_password_visibility(h:HWND,visible:bool){
    let mut start=0u32;let mut end=0u32;
    SendMessageW(h,EM_GETSEL,(&mut start as *mut u32)as usize,(&mut end as *mut u32)as isize);
    SendMessageW(h,EM_SETPASSWORDCHAR,if visible{0}else{PASSWORD_MASK},0);
    SendMessageW(h,EM_SETSEL,start as usize,end as isize);
    // Invalidate the entire editor, including its previously painted mask,
    // when the glyph width changes. Native EDIT retains text and selection.
    RedrawWindow(h,null(),null_mut(),RDW_INVALIDATE|RDW_ERASE|RDW_UPDATENOW);
}
unsafe fn child(h:HWND,class:&str,text:&str,style:u32,id:i32)->HWND{CreateWindowExW(0,wide(class).as_ptr(),wide(text).as_ptr(),WS_CHILD|WS_VISIBLE|style,0,0,1,1,h,id as usize as HMENU,GetModuleHandleW(null()),null())}
unsafe fn scale(h:HWND)->f32{let dpi=GetDpiForWindow(h);if dpi==0{1.0}else{dpi as f32/96.}}
// Tk Entry has one flat highlight border. Draw that border and background
// on the canvas, and place a borderless native single-line EDIT inside it.
// Do not alter WM_NCCALCSIZE/WM_NCPAINT: native EDIT must not paint any
// second border around the shorter line-height client area.
fn centered_insets(height:i32,line:i32)->(i32,i32){
    let spare=height.saturating_sub(line.max(1)).max(0);
    (spare/2,spare-spare/2)
}
unsafe fn edit_line_height(hwnd:HWND)->i32{
    let dc=GetDC(hwnd);if dc.is_null(){return px(20,scale(hwnd)).max(1);}
    let f=SendMessageW(hwnd,WM_GETFONT,0,0)as HFONT;
    let old=if f.is_null(){null_mut()}else{SelectObject(dc,f)};
    let mut tm:TEXTMETRICW=std::mem::zeroed();let ok=GetTextMetricsW(dc,&mut tm)!=0;
    if !old.is_null(){SelectObject(dc,old);}ReleaseDC(hwnd,dc);
    if ok{tm.tmHeight+px(2,scale(hwnd)).max(1)}else{px(20,scale(hwnd)).max(1)}
}
fn inner_edit_rect(outer:Rect,line:i32,inset:i32)->Rect{
    let inset=inset.max(1).min((outer.w.saturating_sub(1)/2).max(0)).min((outer.h.saturating_sub(1)/2).max(0));
    let available=(outer.h-2*inset).max(1);
    let line=line.clamp(1,available);
    let (top,_)=centered_insets(available,line);
    Rect::new(outer.x+inset,outer.y+inset+top,(outer.w-2*inset).max(1),line)
}
unsafe fn centered_edit_rect(hwnd:HWND,outer:Rect)->Rect{
    inner_edit_rect(outer,edit_line_height(hwnd),px(1,scale(hwnd)))
}
unsafe fn init_flat_edit(hwnd:HWND,secret:bool){
    SetWindowSubclass(hwnd,Some(flat_edit_proc),2,secret as usize);
    // Match Tk's small left/right inner padding, without adding a border.
    let margin=px(2,scale(hwnd)).max(1) as isize;
    SendMessageW(hwnd,EM_SETMARGINS,3,margin|(margin<<16));
}
fn scaled_rect(r:Rect,s:f32,offset:i32)->Rect{
    Rect::new(px(r.x,s),offset+px(r.y,s),px(r.w,s),px(r.h,s))
}
fn main_edit_boxes(l:Layout)->[(i32,Rect);4]{
    let x=l.right+21;let width=l.rw-137;
    [(ID_FOLDER,Rect::new(x,191,width,39)),(ID_PW,Rect::new(x,388,width,37)),
     (ID_PROFILE,Rect::new(x,621,width,36)),(ID_CHROME,Rect::new(x,698,width,36))]
}
unsafe fn draw_edit_box(dc:HDC,r:Rect,edit:HWND,s:f32){
    if r.w<=0||r.h<=0{return;}
    let edge=if !edit.is_null()&&GetFocus()==edit&&IsWindowEnabled(edit)!=0{ACCENT}else{BORDER};
    let stroke=px(1,s).max(1).min(r.w).min(r.h);
    fill(dc,r,edge);
    if r.w>stroke*2&&r.h>stroke*2{
        fill(dc,Rect::new(r.x+stroke,r.y+stroke,r.w-stroke*2,r.h-stroke*2),FIELD);
    }
}
fn rect_contains(r:Rect,x:i32,y:i32)->bool{
    x>=r.x&&y>=r.y&&x<r.x.saturating_add(r.w)&&y<r.y.saturating_add(r.h)
}
unsafe fn focus_edit_padding(parent:HWND,edit:HWND,l:LPARAM){
    if edit.is_null()||IsWindowEnabled(edit)==0{return;}
    let mut pt=POINT{x:(l as i16)as i32,y:((l>>16)as i16)as i32};
    if ClientToScreen(parent,&mut pt)==0||ScreenToClient(edit,&mut pt)==0{return;}
    let mut r:RECT=std::mem::zeroed();if GetClientRect(edit,&mut r)==0||r.right<=0||r.bottom<=0{return;}
    // Forward clicks in the painted padding to the real editor; native
    // selection, caret positioning, capture and IME remain in charge.
    SetFocus(edit);
    let x=pt.x.clamp(0,r.right-1);let y=pt.y.clamp(0,r.bottom-1);
    SendMessageW(edit,WM_LBUTTONDOWN,1,((x as u16 as u32)|((y as u16 as u32)<<16))as isize);
}
#[cfg(test)]
mod center_edit_tests{
    use super::*;
    #[test]fn native_password_mask_is_consistent(){
        unsafe{
            let h=CreateWindowExW(0,wide("EDIT").as_ptr(),wide("").as_ptr(),WS_POPUP|ES_PASSWORD as u32|ES_AUTOHSCROLL as u32,0,0,180,30,null_mut(),null_mut(),GetModuleHandleW(null()),null());
            assert!(!h.is_null());
            set_password_visibility(h,false);
            assert_eq!(SendMessageW(h,EM_GETPASSWORDCHAR,0,0)as usize,0x2022);
            set_text(h,"Synthetic-test");
            SendMessageW(h,EM_SETSEL,2,5);
            let selection=SendMessageW(h,EM_GETSEL,0,0);
            for visible in [true,false,true,false]{
                set_password_visibility(h,visible);
                assert_eq!(SendMessageW(h,EM_GETPASSWORDCHAR,0,0)as usize,if visible{0}else{PASSWORD_MASK});
                assert_eq!(get_text(h), "Synthetic-test".encode_utf16().collect::<Vec<_>>());
                assert_eq!(SendMessageW(h,EM_GETSEL,0,0),selection);
            }
            set_text(h,"");SendMessageW(h,EM_EMPTYUNDOBUFFER,0,0);
            DestroyWindow(h);
        }
    }
    #[test]fn password_select_all_and_replacement_work_in_both_visibility_modes(){
        unsafe{
            let h=CreateWindowExW(0,wide("EDIT").as_ptr(),wide("").as_ptr(),WS_POPUP|ES_PASSWORD as u32|ES_AUTOHSCROLL as u32,0,0,180,30,null_mut(),null_mut(),GetModuleHandleW(null()),null());
            assert!(!h.is_null());init_flat_edit(h,true);
            for visible in [false,true]{
                set_password_visibility(h,visible);
                set_text(h,"Synthetic-123");SendMessageW(h,EM_SETSEL,2,4);
                SendMessageW(h,WM_CHAR,1,0);
                assert_eq!(edit_selection(h),(0,13));
                let replacement=wide("Replaced");
                SendMessageW(h,EM_REPLACESEL,1,replacement.as_ptr()as isize);
                assert_eq!(get_text(h),"Replaced".encode_utf16().collect::<Vec<_>>());
            }
            set_text(h,"");SendMessageW(h,EM_EMPTYUNDOBUFFER,0,0);DestroyWindow(h);
        }
    }
    #[test]fn password_copy_payload_does_not_expose_masked_text(){
        let text:Vec<u16>="Synthetic-123".encode_utf16().collect();
        assert_eq!(&*password_clipboard_payload(&text,2,6,PASSWORD_MASK as u16),&[0x2022,0x2022,0x2022,0x2022,0]);
        assert_eq!(&*password_clipboard_payload(&text,2,6,0),&[110,116,104,101,0]);
        assert_eq!(&*password_clipboard_payload(&text,13,13,0),&[0]);
    }
    // Uses a disposable hosted Windows runner's real clipboard. Never run
    // implicitly on a developer's desktop (including a self-hosted runner).
    #[test]
    #[ignore = "requires a disposable hosted Windows clipboard"]
    fn password_clipboard_roundtrip_on_ci(){
        use windows_sys::Win32::System::{DataExchange::{GetClipboardData,GetClipboardOwner},Memory::GlobalSize};
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(),Ok("true"));
        assert_eq!(std::env::var("RUNNER_ENVIRONMENT").as_deref(),Ok("github-hosted"));
        unsafe fn open_with_retry(h:HWND)->bool{
            for _ in 0..50{
                if OpenClipboard(h)!=0{return true;}
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            false
        }
        struct TestEditor(HWND);
        impl Drop for TestEditor{
            fn drop(&mut self){unsafe{
                // Do not clear clipboard data owned by another application.
                if open_with_retry(self.0){
                    if GetClipboardOwner()==self.0{EmptyClipboard();}
                    CloseClipboard();
                }
                set_text(self.0,"");SendMessageW(self.0,EM_EMPTYUNDOBUFFER,0,0);
                DestroyWindow(self.0);
            }}
        }
        unsafe fn clipboard_text(h:HWND)->Vec<u16>{
            assert!(open_with_retry(h),"Cannot open hosted test clipboard");
            let owner=GetClipboardOwner();
            let data=GetClipboardData(13);
            let mut result=None;
            if !data.is_null(){
                let units=GlobalSize(data)/std::mem::size_of::<u16>();
                let ptr=GlobalLock(data)as *const u16;
                if !ptr.is_null(){
                    let text=std::slice::from_raw_parts(ptr,units.min(2048));
                    if let Some(end)=text.iter().position(|&x|x==0){
                        result=Some(text[..end].to_vec());
                    }
                    GlobalUnlock(data);
                }
            }
            CloseClipboard();
            assert_eq!(owner,h,"Clipboard is not owned by the test editor");
            result.expect("Missing Unicode clipboard text")
        }
        unsafe{
            let h=CreateWindowExW(0,wide("EDIT").as_ptr(),wide("").as_ptr(),WS_POPUP|ES_PASSWORD as u32|ES_AUTOHSCROLL as u32,0,0,180,30,null_mut(),null_mut(),GetModuleHandleW(null()),null());
            assert!(!h.is_null());
            let _cleanup=TestEditor(h);
            init_flat_edit(h,true);
            set_password_visibility(h,false);
            set_text(h,"Synthetic-123");SendMessageW(h,EM_SETSEL,2,6);
            SendMessageW(h,WM_COPY,0,0);
            assert_eq!(clipboard_text(h),vec![0x2022u16;4]);
            assert_eq!(get_text(h),"Synthetic-123".encode_utf16().collect::<Vec<_>>());
            // A masked cut removes only the selection and copies mask glyphs.
            SendMessageW(h,WM_CUT,0,0);
            assert_eq!(clipboard_text(h),vec![0x2022u16;4]);
            assert_eq!(get_text(h),"Sytic-123".encode_utf16().collect::<Vec<_>>());
            assert_eq!(SendMessageW(h,EM_GETPASSWORDCHAR,0,0)as usize,PASSWORD_MASK);
            // Visible Unicode text can be copied, then pasted while masked.
            set_password_visibility(h,true);set_text(h,"Aé日Z");
            SendMessageW(h,EM_SETSEL,1,3);SendMessageW(h,WM_COPY,0,0);
            assert_eq!(clipboard_text(h),"é日".encode_utf16().collect::<Vec<_>>());
            set_password_visibility(h,false);set_text(h,"Replace-me");
            SendMessageW(h,WM_CHAR,1,0);SendMessageW(h,WM_PASTE,0,0);
            // The control character following handled Ctrl+V must not paste twice.
            SendMessageW(h,WM_CHAR,22,0);
            assert_eq!(get_text(h),"é日".encode_utf16().collect::<Vec<_>>());
            assert_eq!(SendMessageW(h,EM_GETPASSWORDCHAR,0,0)as usize,PASSWORD_MASK);
            set_password_visibility(h,true);SendMessageW(h,WM_CHAR,1,0);
            SendMessageW(h,WM_CUT,0,0);SendMessageW(h,WM_CHAR,24,0);
            assert!(get_text(h).is_empty());
            assert_eq!(clipboard_text(h),"é日".encode_utf16().collect::<Vec<_>>());
            let demo="0123-4567-89AB-CDEF-0123-4567-89AB-CDEF";
            assert!(copy_backup_code(h,demo));
            assert_eq!(clipboard_text(h),demo.encode_utf16().collect::<Vec<_>>());
        }
    }
    #[test]fn vertical_padding_is_balanced(){
        assert_eq!(centered_insets(37,20),(8,9));
        assert_eq!(centered_insets(36,20),(8,8));
        assert_eq!(centered_insets(18,20),(0,0));
        assert_eq!(centered_insets(54,30),(12,12));
    }
    #[test]fn editor_has_one_outer_border_and_balanced_padding(){
        for (height,line,inset) in [(39,19,1),(37,19,1),(36,19,1),(59,28,2),(3,20,1)]{
            let outer=Rect::new(10,20,335,height);let inner=inner_edit_rect(outer,line,inset);
            let top=inner.y-outer.y;let bottom=outer.y+outer.h-inner.y-inner.h;
            assert!(top>=1&&bottom>=1&&(top-bottom).abs()<=1);
            assert!(inner.x>outer.x&&inner.x+inner.w<outer.x+outer.w);
            assert!(inner.h>=1);
        }
    }
}
thread_local!{
    static FIELD_BRUSH:std::cell::Cell<HBRUSH>=const{std::cell::Cell::new(null_mut())};
    static READY_FRAME:std::cell::Cell<(HDC,i32,i32)>=const{std::cell::Cell::new((null_mut(),0,0))};
}
struct PaintResources;
impl Drop for PaintResources{
    fn drop(&mut self){unsafe{
        READY_FRAME.with(|c|c.set((null_mut(),0,0)));
        let b=FIELD_BRUSH.with(|c|c.replace(null_mut()));if !b.is_null(){DeleteObject(b);}
    }}
}
unsafe fn field_brush(dc:HDC)->HBRUSH{
    let b=FIELD_BRUSH.with(|c|{let mut b=c.get();if b.is_null(){b=CreateSolidBrush(rgb(FIELD));c.set(b);}b});
    if !b.is_null(){b}else{SetDCBrushColor(dc,rgb(FIELD));GetStockObject(DC_BRUSH)as HBRUSH}
}
unsafe fn control_colors(dc:HDC,child:HWND)->LRESULT{
    // WM_CTLCOLOR* can be sent synchronously from MoveWindow, SetWindowText,
    // EnableWindow and modal loops while App is mutably borrowed. NEVER
    // consult APP (or a mutable dialog state) for these messages.
    let color=if GetDlgCtrlID(child)==ID_LOG{MUTED}else if IsWindowEnabled(child)==0{SOFT}else{WHITE};
    SetTextColor(dc,rgb(color));SetBkColor(dc,rgb(FIELD));SetBkMode(dc,OPAQUE as i32);
    field_brush(dc)as isize
}
// Tk Entry copies the displayed selection: when masked, only mask glyphs
// enter the clipboard. Never temporarily reveal a password to copy it.
unsafe fn edit_selection(hwnd:HWND)->(usize,usize){
    let mut start=0u32;let mut end=0u32;
    SendMessageW(hwnd,EM_GETSEL,(&mut start as *mut u32)as usize,(&mut end as *mut u32)as isize);
    (start.min(end)as usize,start.max(end)as usize)
}
fn password_clipboard_payload(text:&[u16],start:usize,end:usize,mask:u16)->Zeroizing<Vec<u16>>{
    let selection=&text[start.min(text.len())..end.max(start).min(text.len())];
    let mut out=Zeroizing::new(if mask==0{selection.to_vec()}else{vec![mask;selection.len()]});
    out.push(0);out
}
unsafe fn copy_password_selection(hwnd:HWND)->bool{
    if IsWindowEnabled(hwnd)==0{return false;}
    let (start,end)=edit_selection(hwnd);
    if start==end{return false;}
    let mask=SendMessageW(hwnd,EM_GETPASSWORDCHAR,0,0)as u16;
    let data=if mask==0{
        let text=Zeroizing::new(get_text(hwnd));
        password_clipboard_payload(&text,start,end,0)
    }else{
        // Native selection indices are UTF-16 units. Do not read plaintext
        // for a masked copy, even transiently.
        let n=GetWindowTextLengthW(hwnd).max(0)as usize;
        let mut v=Zeroizing::new(vec![mask;end.min(n).saturating_sub(start.min(n))]);
        v.push(0);v
    };
    copy_unicode(hwnd,data)
}
unsafe fn copy_backup_code(hwnd:HWND,code:&str)->bool{
    copy_unicode(hwnd,Zeroizing::new(wide(code)))
}
unsafe fn copy_unicode(hwnd:HWND,mut data:Zeroizing<Vec<u16>>)->bool{
    if data.len()<=1||data.last()!=Some(&0){return false;}
    let bytes=data.len()*std::mem::size_of::<u16>();
    let mem=GlobalAlloc(GMEM_MOVEABLE,bytes);
    if mem.is_null(){return false;}
    let ptr=GlobalLock(mem)as *mut u16;
    if ptr.is_null(){GlobalFree(mem);return false;}
    std::ptr::copy_nonoverlapping(data.as_ptr(),ptr,data.len());
    data.zeroize();GlobalUnlock(mem);
    // CF_UNICODETEXT = 13. The OS owns the movable allocation only after
    // SetClipboardData succeeds; otherwise wipe and free it ourselves.
    let copied=if OpenClipboard(hwnd)!=0{
        let ok=EmptyClipboard()!=0&&!SetClipboardData(13,mem).is_null();
        CloseClipboard();ok
    }else{false};
    if !copied{
        let ptr=GlobalLock(mem)as *mut u8;
        if !ptr.is_null(){std::ptr::write_bytes(ptr,0,bytes);GlobalUnlock(mem);}
        GlobalFree(mem);
    }
    copied
}
unsafe fn select_all_edit(hwnd:HWND){
    SendMessageW(hwnd,EM_SETSEL,0,-1);InvalidateRect(hwnd,null(),0);
}
unsafe extern "system" fn flat_edit_proc(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM,id:usize,data:usize)->LRESULT{
    match msg{
        WM_KEYDOWN if (GetKeyState(VK_CONTROL as i32)as u16&0x8000)!=0&&(GetKeyState(VK_MENU as i32)as u16&0x8000)==0=>{
            match w as u32{
                0x41=>{select_all_edit(hwnd);return 0;},
                0x43=>{SendMessageW(hwnd,WM_COPY,0,0);return 0;},
                0x56=>{SendMessageW(hwnd,WM_PASTE,0,0);return 0;},
                0x58=>{SendMessageW(hwnd,WM_CUT,0,0);return 0;},
                _=>{}
            }
        },
        // TranslateMessage can still post these control characters after the
        // handled keydown. Do not paste twice or insert a control character.
        WM_CHAR if w==1=>{select_all_edit(hwnd);return 0;},
        WM_CHAR if [3,22,24].contains(&w)=>return 0,
        WM_COPY if data!=0=>{copy_password_selection(hwnd);return 0;},
        WM_CUT if data!=0=>{
            if GetWindowLongW(hwnd,GWL_STYLE)as u32&ES_READONLY as u32==0&&copy_password_selection(hwnd){
                SendMessageW(hwnd,EM_REPLACESEL,1,[0u16].as_ptr()as isize);
            }
            return 0;
        },
        WM_ERASEBKGND=>{
            let mut r:RECT=std::mem::zeroed();
            if w!=0&&GetClientRect(hwnd,&mut r)!=0{
                FillRect(w as HDC,&r,field_brush(w as HDC));return 1;
            }
        },
        WM_NCDESTROY=>{RemoveWindowSubclass(hwnd,Some(flat_edit_proc),id);},
        _=>{}
    }
    DefSubclassProc(hwnd,msg,w,l)
}
unsafe fn invalidate_canvas(hwnd:HWND){
    RedrawWindow(hwnd,null(),null_mut(),RDW_INVALIDATE|RDW_NOCHILDREN|RDW_NOERASE);
}
unsafe fn draw_ready_frame(hwnd:HWND,dc:HDC){
    let mut r:RECT=std::mem::zeroed();GetClientRect(hwnd,&mut r);
    let (src,w,h)=READY_FRAME.with(|c|c.get());
    if !src.is_null()&&w==r.right&&h==r.bottom{BitBlt(dc,0,0,w,h,src,0,0,SRCCOPY);}
    else{fill(dc,Rect::new(0,0,r.right,r.bottom),BACK.0);}
}
fn custom()->bool{CUSTOM.with(|c|c.get())}
struct SceneCache{dc:HDC,bmp:HBITMAP,old:HGDIOBJ,key:(i32,i32,i32,i32,i32),pixels:*mut u32}
impl Drop for SceneCache{fn drop(&mut self){unsafe{READY_FRAME.with(|c|if c.get().0==self.dc{c.set((null_mut(),0,0));});SelectObject(self.dc,self.old);DeleteObject(self.bmp);DeleteDC(self.dc);}}}
enum ConflictEvent{Log(String),Ask(filelock::conflicts::Prompt,mpsc::SyncSender<bool>)}
struct WorkerResult{message:String,guard:Option<(PathBuf,ArchiveGuard)>,selection:Option<PathBuf>}
// Main buttons are logical items on the parent canvas, never child HWNDs.
struct MainCanvasButton{id:i32,rect:Rect,text:String,enabled:bool,visible:bool}
impl MainCanvasButton{
    fn new(id:i32,text:&str,enabled:bool)->Self{Self{id,rect:Rect::new(0,0,0,0),text:text.into(),enabled,visible:false}}
    fn hit(&self,x:i32,y:i32)->bool{self.visible&&self.enabled&&rect_contains(self.rect,x,y)}
}
const MAIN_TAB_ORDER:[i32;19]=[ID_FOLDER,BROWSE,OPEN,LOCK,REFRESH,CLEAR,CHANGE,FORGET,ID_PW,SHOW,RECOVER_PASSWORD,UNLOCK,ID_PROFILE,BROWSE_PROFILE,ID_CHROME,BROWSE_CHROME,AUTO,CACHE,LAUNCH];
fn next_canvas_tab(order:&[i32],current:Option<i32>,reverse:bool)->Option<i32>{
    if order.is_empty(){return None;}
    let i=current.and_then(|id|order.iter().position(|v|*v==id));
    Some(order[match (i,reverse){(Some(i),true)=>(i+order.len()-1)%order.len(),(Some(i),false)=>(i+1)%order.len(),(None,true)=>order.len()-1,(None,false)=>0}])
}
struct App{hwnd:HWND,recovered_at:Option<Instant>,controls:Vec<(i32,HWND)>,buttons:Vec<MainCanvasButton>,canvas_focus:Option<i32>,canvas_pressed:Option<i32>,font:HFONT,log_font:HFONT,log_scroll:(i32,i32,i32),last_log_check:Instant,first_frame_ready:bool,label_fonts:BTreeMap<(i32,bool,i32),HFONT>,scene:Option<SceneCache>,frame:Option<SceneCache>,particles:crate::renderer::Particles,header:Option<Vec<u8>>,last_motion:Instant,hover:Option<i32>,wheel_remainder:i32,renderer:Renderer,icon:HICON,scroll:i32,moving:bool,show_pw:bool,busy:bool,active_action:i32,rx:Option<mpsc::Receiver<Result<WorkerResult,String>>>,conflict_rx:Option<mpsc::Receiver<ConflictEvent>>,guards:BTreeMap<PathBuf,ArchiveGuard>,status:String,detail:String,current:String,saved_label:String,saved_color:u32,path_dirty:Option<Instant>,footer:String,logs:Vec<String>,start:Instant,force_gdi:bool}
impl App{
    unsafe fn new(hwnd:HWND,icon:HICON)->Self{Self::new_with_restore(hwnd,icon,true)}
    // A hidden test window uses the actual controls but no saved user paths,
    // credentials, or archive handles. Production always restores settings.
    unsafe fn new_with_restore(hwnd:HWND,icon:HICON,restore_ui:bool)->Self{
        let font=font(14,false,scale(hwnd));
        let mut a=Self{hwnd,controls:vec![],buttons:vec![],canvas_focus:None,canvas_pressed:None,font,log_font:null_mut(),log_scroll:(-1,-1,-1),last_log_check:Instant::now(),first_frame_ready:false,label_fonts:BTreeMap::new(),scene:None,frame:None,particles:crate::renderer::Particles::new(),header:crate::renderer::header_rgba(),last_motion:Instant::now(),hover:None,wheel_remainder:0,renderer:Renderer::new(),icon,scroll:0,moving:false,recovered_at:None,show_pw:false,busy:false,active_action:0,rx:None,conflict_rx:None,guards:BTreeMap::new(),status:"● CHƯA CHỌN THƯ MỤC".into(),detail:"Chọn đường dẫn thư mục hoặc tệp .lock để kiểm tra.".into(),current:"Chưa chọn đường dẫn".into(),saved_label:"Chưa lưu mật khẩu".into(),saved_color:SOFT,path_dirty:None,footer:"Sẵn sàng".into(),logs:vec![],start:Instant::now(),force_gdi:std::env::args().any(|x|x=="--gdi")};
        for (id,secret) in [(ID_FOLDER,false),(ID_PW,true),(ID_PROFILE,false),(ID_CHROME,false)]{let h=child(hwnd,"EDIT","",WS_TABSTOP|ES_AUTOHSCROLL as u32|if secret{ES_PASSWORD as u32}else{0},id);SendMessageW(h,EM_SETLIMITTEXT,if secret{1024}else{32767},0);a.add(id,h);init_flat_edit(h,secret);if secret{set_password_visibility(h,false);}}
        let h=child(hwnd,"EDIT","",ES_MULTILINE as u32|ES_AUTOVSCROLL as u32|ES_READONLY as u32,ID_LOG);a.add(ID_LOG,h);
        SendMessageW(h,EM_SETMARGINS,3,0);
        a.log_font=log_font(scale(hwnd));if !a.log_font.is_null(){SendMessageW(h,WM_SETFONT,a.log_font as usize,0);}
        let bar=child(hwnd,"FileLockLogBar","",0,LOG_BAR);a.add(LOG_BAR,bar);
        for (id,t,enabled) in [(OPEN,"📂  MỞ THƯ MỤC",true),(LOCK,if FINALIZE{"🔒  KHÓA THƯ MỤC"}else{"🔒  TẠO BẢN MÃ HÓA"},true),(REFRESH,"↻  LÀM MỚI TRẠNG THÁI",true),(CLEAR,"Xóa nhật ký",true),(BROWSE,"DUYỆT",true),(CHANGE,"ĐỔI MẬT KHẨU",true),(FORGET,"XÓA ĐÃ LƯU",true),(SHOW,"HIỆN",true),(RECOVER_PASSWORD,"Quên mật khẩu",true),(UNLOCK,if FINALIZE{"▣  MỞ KHÓA FILELOCK"}else{"▣  KHÔI PHỤC BẢN SAO"},true),(BROWSE_PROFILE,"DUYỆT",true),(BROWSE_CHROME,"DUYỆT",true),(CACHE,"DỌN CACHE",true),(LAUNCH,"▶  MỞ CHROME PROFILE",true)]{a.buttons.push(MainCanvasButton::new(id,t,enabled));}
        a.buttons.push(MainCanvasButton::new(AUTO,"Tự mở Chrome Profile sau khi mở khóa",FINALIZE));
        a.log(if FINALIZE{"Giao diện đã sẵn sàng. Chọn thư mục và bắt đầu."}else{"Chế độ thử nghiệm chỉ tạo bản sao và giữ nguyên dữ liệu gốc."});
        if restore_ui{
            match password_store::load_ui_paths(){
                Ok(Some(paths))=>{for (id,path) in [ID_FOLDER,ID_PROFILE,ID_CHROME].into_iter().zip(paths){set_text(a.control(id),&path);}},
                Ok(None)=>{},Err(e)=>a.log(&format!("Không đọc được cấu hình đường dẫn: {e}"))
            }
        }
        AUTO_CHECKED.with(|c|c.set(restore_ui&&password_store::load_auto_launch().unwrap_or(false)));a.refresh();if restore_ui{a.reattach_protection();}a
    }
    unsafe fn save_ui(&mut self)->std::io::Result<()>{
        let mut paths=[String::new(),String::new(),String::new()];
        for (slot,id) in paths.iter_mut().zip([ID_FOLDER,ID_PROFILE,ID_CHROME]){
            *slot=String::from_utf16(&get_text(self.control(id))).map_err(|_|std::io::Error::new(std::io::ErrorKind::InvalidData,"Đường dẫn Unicode không hợp lệ"))?;
        }
        password_store::save_ui_paths(&paths)?;
        password_store::save_auto_launch(AUTO_CHECKED.with(|c|c.get()))
    }
    unsafe fn add(&mut self,id:i32,h:HWND){assert!(!h.is_null(),"Native control creation failed");SendMessageW(h,WM_SETFONT,self.font as usize,0);self.controls.push((id,h));}
    fn control(&self,id:i32)->HWND{self.controls.iter().find(|(i,_)|*i==id).map(|(_,h)|*h).unwrap_or(null_mut())}
    fn button(&self,id:i32)->Option<&MainCanvasButton>{self.buttons.iter().find(|b|b.id==id)}
    fn button_mut(&mut self,id:i32)->Option<&mut MainCanvasButton>{self.buttons.iter_mut().find(|b|b.id==id)}
    fn button_enabled(&self,id:i32)->bool{self.button(id).is_some_and(|b|b.enabled)}
    fn button_text(&mut self,id:i32,text:&str){if let Some(b)=self.button_mut(id){b.text=text.into();}unsafe{invalidate_canvas(self.hwnd);}}
    fn set_button_enabled(&mut self,id:i32,enabled:bool){if let Some(b)=self.button_mut(id){b.enabled=enabled;}if !enabled{if self.canvas_focus==Some(id){self.canvas_focus=None;}if self.canvas_pressed==Some(id){self.canvas_pressed=None;}if self.hover==Some(id){self.hover=None;}}}
    fn button_at(&self,x:i32,y:i32)->Option<i32>{self.buttons.iter().find(|b|b.hit(x,y)).map(|b|b.id)}
    unsafe fn hover_at_cursor(&self)->Option<i32>{
        if self.busy||MODAL.with(|m|m.get())||IsWindowEnabled(self.hwnd)==0{return None;}
        let mut p:POINT=std::mem::zeroed();
        if GetCursorPos(&mut p)==0||WindowFromPoint(p)!=self.hwnd||ScreenToClient(self.hwnd,&mut p)==0{return None;}
        self.button_at(p.x,p.y)
    }
    unsafe fn set_hover(&mut self,next:Option<i32>){if self.hover!=next{self.hover=next;invalidate_canvas(self.hwnd);}}
    unsafe fn tab_target(&mut self,reverse:bool)->Option<HWND>{
        let focused=GetFocus();
        let current=if focused==self.hwnd{self.canvas_focus}else{self.controls.iter().find(|(_,h)|*h==focused).map(|(id,_)|*id)};
        let order:Vec<i32>=MAIN_TAB_ORDER.iter().copied().filter(|id|if self.button(*id).is_some(){self.button_enabled(*id)}else{let h=self.control(*id);!h.is_null()&&IsWindowEnabled(h)!=0}).collect();
        let id=next_canvas_tab(&order,current,reverse)?;
        let mut client:RECT=std::mem::zeroed();GetClientRect(self.hwnd,&mut client);
        let sc=scale(self.hwnd);let top=if custom(){px(34,sc)}else{0};
        let layout=Layout::new((client.right as f32/sc).round()as i32);
        let rect=self.button(id).map(|b|b.rect).or_else(||main_edit_boxes(layout).into_iter().find(|(i,_)|*i==id).map(|(_,r)|scaled_rect(r,sc,top-self.scroll)));
        if let Some(r)=rect{
            if r.y<top{self.scroll=self.scroll.saturating_sub(top-r.y);self.layout();}
            else if r.y+r.h>client.bottom{self.scroll=self.scroll.saturating_add(r.y+r.h-client.bottom);self.layout();}
        }
        let h=if self.button(id).is_some(){self.canvas_focus=Some(id);self.hwnd}else{self.canvas_focus=None;self.control(id)};
        self.canvas_pressed=None;invalidate_canvas(self.hwnd);Some(h)
    }
    unsafe fn log(&mut self,s:&str){
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;
        let mut now:SYSTEMTIME=std::mem::zeroed();GetLocalTime(&mut now);
        self.footer=if s.chars().count()>48{format!("{}…",s.chars().take(48).collect::<String>())}else{s.into()};
        self.logs.push(format!("[{:02}:{:02}:{:02}] {s}",now.wHour,now.wMinute,now.wSecond));
        if self.logs.len()>200{self.logs.remove(0);}
        let h=self.control(ID_LOG);set_text(h,&self.logs.join("\r\n"));
        let end=GetWindowTextLengthW(h).max(0);
        SendMessageW(h,EM_SETSEL,end as usize,end as isize);SendMessageW(h,EM_SCROLLCARET,0,0);InvalidateRect(self.control(LOG_BAR),null(),0);InvalidateRect(self.hwnd,null(),0);
    }
    unsafe fn path(&self,id:i32)->PathBuf {PathBuf::from(OsString::from_wide(&get_text(self.control(id))))}
    unsafe fn refresh(&mut self){
        self.path_dirty=None;
        let p=self.path(ID_FOLDER);
        let folder=if p.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))&&!p.is_dir(){p.with_extension("")}else{p.clone()};
        let archive=archive_path(&folder);
        let suffix=|s:&str|{let mut n=archive.as_os_str().to_os_string();n.push(s);PathBuf::from(n)};
        let valid=p.is_absolute()&&folder.file_name().is_some()&&!folder.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"));
        let mut unknown=false;
        let mut meta=|p:&std::path::Path|match std::fs::symlink_metadata(p){Ok(m)=>Some(m),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>None,Err(_)=>{unknown=true;None}};
        use std::os::windows::fs::MetadataExt;
        let f=meta(&folder);let ar=meta(&archive);
        let opened=valid&&f.as_ref().is_some_and(|m|m.is_dir()&&m.file_attributes()&0x400==0);
        let locked=valid&&ar.as_ref().is_some_and(|m|m.is_file()&&m.file_attributes()&0x400==0);
        let journal=valid&&meta(&suffix("-journal")).is_some();
        let recovery=valid&&meta(&suffix("-recovery")).is_some();
        let conflict=valid&&(unknown||journal||recovery||(f.is_some()&&ar.is_some())||(f.is_some()&&!opened)||(ar.is_some()&&!locked));
        let orphan_candidate=FINALIZE&&opened&&ar.is_none()&&journal&&!recovery&&!unknown;
        let (status,detail)=if p.as_os_str().is_empty(){("● CHƯA CHỌN THƯ MỤC","Chọn đường dẫn thư mục cần bảo vệ.")}
        else if !valid{("● KHÔNG KHẢ DỤNG","Chọn thư mục hoặc tệp .lock bằng đường dẫn tuyệt đối hợp lệ.")}
        else if conflict&&locked{("● CẦN KIỂM TRA","Có giao dịch chưa hoàn tất. Chọn KHÔI PHỤC để giữ mọi bản; chỉ tiếp tục khóa nếu dữ liệu khớp.")}
        else if orphan_candidate{("● CẦN KIỂM TRA","Còn journal nhưng không có archive. Kiểm tra dữ liệu; có thể thử lại khóa hoặc lưu journal hoàn tất mở khóa.")}
        else if conflict{("● CẦN KIỂM TRA","Không có archive khả dụng hoặc chưa xác minh được trạng thái. Giữ mọi bản dữ liệu và journal.")}
        else if locked{("● ĐÃ KHÓA","Thư mục đã được mã hóa. Nhập mật khẩu để khôi phục.")}
        else if opened{("● ĐÃ MỞ KHÓA","Dữ liệu đang ở trạng thái mở, chưa được mã hóa.")}
        else{("● KHÔNG KHẢ DỤNG","Không tìm thấy thư mục hoặc tệp đã khóa.")};
        self.status=status.into();self.detail=detail.into();
        self.current=if p.as_os_str().is_empty(){"Chưa chọn đường dẫn".into()}else{format!("Đang chọn: {}",tail_text(&p.to_string_lossy(),65))};
        let saved=if valid{password_store::has_record(&folder).ok()}else{Some(false)};
        (self.saved_label,self.saved_color)=match saved{
            Some(true)=>("● Đã lưu mật khẩu khi khóa".into(),GREEN),
            Some(false)=>("Chưa lưu mật khẩu".into(),SOFT),
            None=>("Chưa kiểm tra mật khẩu lưu".into(),ORANGE)
        };
        let resume_lock=FINALIZE&&locked&&conflict&&(!recovery||(!opened&&journal));
        self.button_text(LOCK,if orphan_candidate{"🔒  THỬ LẠI KHÓA"}else if resume_lock{"🔒  TIẾP TỤC KHÓA"}else if FINALIZE{"🔒  KHÓA THƯ MỤC"}else{"🔒  TẠO BẢN MÃ HÓA"});
        self.button_text(UNLOCK,if orphan_candidate{"▣  XỬ LÝ JOURNAL"}else if locked&&conflict{"▣  KHÔI PHỤC GIAO DỊCH"}else if FINALIZE{"▣  MỞ KHÓA FILELOCK"}else{"▣  KHÔI PHỤC BẢN SAO"});
        let busy=self.busy;
        for &(id,h) in &self.controls{EnableWindow(h,(!busy||id==ID_LOG||id==LOG_BAR)as i32);}
        let states:Vec<_>=self.buttons.iter().map(|b|{
            let enabled=match b.id{
                OPEN=>opened&&(!conflict||orphan_candidate),LOCK=>(opened&&!conflict)||resume_lock||orphan_candidate,UNLOCK=>locked||orphan_candidate,
                CHANGE=>saved==Some(true)&&(opened||locked)&&!conflict,FORGET=>saved==Some(true),AUTO=>FINALIZE,_=>true
            };
            (b.id,enabled&&!busy)
        }).collect();
        for (id,enabled) in states{self.set_button_enabled(id,enabled);}
        InvalidateRect(self.hwnd,null(),0);
    }
    unsafe fn reattach_protection(&mut self){
        if self.busy{return;}
        let selected=self.path(ID_FOLDER);
        if !selected.is_absolute(){return;}
        let p=if selected.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))&&!selected.is_dir(){selected}else{archive_path(&selected)};
        if !p.is_file()||self.guards.contains_key(&p){return;}
        match ArchiveGuard::hold_protected(&p){
            Ok(Some(g))=>{self.guards.insert(p,g);self.log("Đang chặn ghi và xóa tệp .lock. Chưa xác thực nội dung.");},
            Ok(None)=>{},
            Err(e)=>self.log(&format!("Không thể bật lại chế độ chống xóa tệp .lock: {e}"))
        }
    }
    unsafe fn layout(&mut self){if IsIconic(self.hwnd)!=0{return;}let mut r:RECT=std::mem::zeroed();GetClientRect(self.hwnd,&mut r);let s=scale(self.hwnd);let top=if custom(){px(34,s)}else{0};let l=Layout::new((r.right as f32/s).round() as i32);let full=px(HEIGHT,s)+top;self.scroll=self.scroll.clamp(0,(full-r.bottom).max(0));
        let x=l.left;let p=x+21;let rgt=l.right;let q=rgt+21;let lw=l.lw;let rw=l.rw;let placements=[(OPEN,Rect::new(p-3,386,lw-36,36)),(LOCK,Rect::new(p-3,432,lw-36,36)),(REFRESH,Rect::new(p-3,478,lw-36,36)),(CLEAR,Rect::new(x+lw-116,640,96,23)),(ID_LOG,Rect::new(p+7,678,lw-71,175)),(LOG_BAR,Rect::new(x+lw-33,669,15,193)),(BROWSE,Rect::new(rgt+rw-94,191,74,39)),(CHANGE,Rect::new(rgt+rw-254,323,136,31)),(FORGET,Rect::new(rgt+rw-110,323,90,31)),(SHOW,Rect::new(rgt+rw-94,388,74,37)),(RECOVER_PASSWORD,Rect::new(rgt+rw-148,431,128,28)),(UNLOCK,Rect::new(q,465,rw-42,37)),(BROWSE_PROFILE,Rect::new(rgt+rw-94,621,74,36)),(BROWSE_CHROME,Rect::new(rgt+rw-94,698,74,36)),(AUTO,Rect::new(q,747,rw-42,24)),(CACHE,Rect::new(rgt+rw-140,773,119,27)),(LAUNCH,Rect::new(q,841,rw-42,37))];
        let mut defer=BeginDeferWindowPos(placements.len() as i32+4);for (id,b) in placements.into_iter().chain(main_edit_boxes(l)) {let outer=scaled_rect(b,s,top-self.scroll);if let Some(button)=self.button_mut(id){button.rect=outer;button.visible=(!custom()||outer.y>=top)&&outer.y+outer.h>top&&outer.y<r.bottom;continue;}let h=self.control(id);let inner=if [ID_FOLDER,ID_PW,ID_PROFILE,ID_CHROME].contains(&id){centered_edit_rect(h,outer)}else{outer};let (xx,yy,ww,hh)=(inner.x,inner.y,inner.w,inner.h);if custom(){ShowWindow(h,if outer.y<top{SW_HIDE}else{SW_SHOWNA});}if !defer.is_null(){defer=DeferWindowPos(defer,h,null_mut(),xx,yy,ww,hh,SWP_NOZORDER|SWP_NOACTIVATE);}else{MoveWindow(h,xx,yy,ww,hh,1);}}if !defer.is_null(){EndDeferWindowPos(defer);}self.canvas_pressed=None;self.hover=self.hover_at_cursor();InvalidateRect(self.hwnd,null(),0);
    }
    unsafe fn read_password(&mut self)->Option<Zeroizing<Vec<u8>>>{
        self.recovered_at=None;let h=self.control(ID_PW);let mut raw=Zeroizing::new(get_text(h));let decoded=String::from_utf16(&raw);raw.zeroize();set_text(h,"");SendMessageW(h,EM_EMPTYUNDOBUFFER,0,0);if self.show_pw{self.show_pw=false;set_password_visibility(h,false);self.button_text(SHOW,"HIỆN");InvalidateRect(h,null(),1);}
        match decoded{Ok(s)=>Some(Zeroizing::new(s.into_bytes())),Err(_)=>{self.log("Mật khẩu Unicode không hợp lệ.");None}}
    }
    unsafe fn change_password(&mut self){
        if self.busy{return;}let selected=self.path(ID_FOLDER);
        let p=if selected.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))&&!selected.is_dir(){selected.with_extension("")}else{selected};
        if archive_path(&p).is_file(){
            themed_message(self.hwnd,wide("Thư mục đang được khóa. Vui lòng mở khóa bằng mật khẩu hiện tại trước khi đổi mật khẩu.").as_ptr(),wide("Yêu cầu mở khóa").as_ptr(),MB_OK|MB_ICONWARNING);return;
        }
        if !p.is_dir()||!p.is_absolute(){self.log("Chọn thư mục đã mở khóa để đổi mật khẩu đã lưu.");return;}
        let Some(values)=password_dialog(self.hwnd,PasswordMode::Change)else{return;};
        let Some(code)=self.confirm_backup()else{return;};
        let _=self.read_password();self.busy=true;self.active_action=CHANGE;self.refresh();self.log("Đang đổi mật khẩu đã lưu…");
        let(tx,rx)=mpsc::channel();self.rx=Some(rx);std::thread::spawn(move||{
            let r=password_store::change(&p,&values[0],&values[1],&code).map(|_|WorkerResult{message:"Đã đổi mật khẩu cho lần khóa tiếp theo.".into(),guard:None,selection:Some(p)}).map_err(|e|e.to_string());let _=tx.send(r);
        });
    }
    unsafe fn recovery_notice(&self,body:&str){
        themed_message(self.hwnd,wide(body).as_ptr(),wide("Quên mật khẩu").as_ptr(),MB_OK|MB_ICONINFORMATION);
    }
    unsafe fn confirm_backup(&self)->Option<password_store::BackupCode>{
        let Ok(code)=password_store::BackupCode::generate() else{
            self.recovery_notice("Không tạo được mã dự phòng. Thao tác đã dừng.");return None;
        };
        let display=code.display_once();
        let prompt="Lưu mã bên ngoài thư mục sẽ khóa. FileLock chỉ hiển thị mã lần này. Giữ cả mã và bản lưu trong %LOCALAPPDATA%\\FileLock.\n\nBấm Tiếp tục rồi dán mã để xác nhận.";
        let body=wide(prompt);
        loop{
            if themed_message_with_code(self.hwnd,body.as_ptr(),wide("Lưu mã dự phòng").as_ptr(),MB_YESNO|MB_ICONINFORMATION|MB_DEFBUTTON2,Some("Tiếp tục"),Some(display.as_str()))!=IDYES{return None;}
            let values=password_dialog(self.hwnd,PasswordMode::ConfirmCode)?;
            if code.matches(&values[0]){return Some(code);}
            self.recovery_notice("Mã nhập lại không khớp. Kiểm tra mã và thử lại hoặc chọn Hủy.");
        }
    }
    unsafe fn recover_password(&mut self){
        if self.busy{return;}
        let path=self.path(ID_FOLDER);
        if !path.is_absolute(){
            self.recovery_notice("Chọn thư mục hoặc tệp .lock tại đường dẫn ban đầu rồi thử lại.");return;
        }
        match password_store::has_backup(&path){
            Ok(true)=>{},
            Ok(false)=>{self.recovery_notice("Không có mã dự phòng cho đường dẫn này. Nếu đã khóa trước khi có mã, hãy mở bằng mật khẩu gốc rồi dùng ĐỔI MẬT KHẨU để tạo mã.");return;},
            Err(e)=>{self.recovery_notice(&format!("Không đọc được kho mật khẩu. {e}"));return;}
        }
        let Some(values)=password_dialog(self.hwnd,PasswordMode::Recover) else{return;};
        if path.as_os_str()!=self.path(ID_FOLDER).as_os_str(){return;}
        let secret=match password_store::recover(&path,&values[0]){
            Ok(v)=>v,Err(e)=>{self.recovery_notice(&e.to_string());return;}
        };
        let Ok(value)=std::str::from_utf8(&secret) else{return;};
        if value.contains('\0'){self.recovery_notice("Bản lưu không hợp lệ.");return;}
        let h=self.control(ID_PW);
        self.show_pw=false;
        self.button_text(SHOW,"HIỆN");
        set_password_visibility(h,false);
        if SendMessageW(h,EM_GETPASSWORDCHAR,0,0) as usize!=PASSWORD_MASK{return;}
        let buf=Zeroizing::new(wide(value));
        if SetWindowTextW(h,buf.as_ptr())==0 || GetWindowTextLengthW(h) as usize+1!=buf.len(){
            set_text(h,"");SendMessageW(h,EM_EMPTYUNDOBUFFER,0,0);
            self.recovery_notice("Không thể điền mật khẩu đã lưu.");return;
        }
        SendMessageW(h,EM_EMPTYUNDOBUFFER,0,0);
        self.recovered_at=Some(Instant::now());
        self.log("Đã điền mật khẩu đã lưu. Ô mật khẩu sẽ được xóa sau 60 giây.");
    }
    unsafe fn forget_password(&mut self){
        if self.busy{return;}let _=self.read_password();let selected=self.path(ID_FOLDER);let p=if selected.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))&&!selected.is_dir(){selected.with_extension("")}else{selected};
        if !p.is_absolute(){self.log("Chọn đường dẫn trước khi xóa mật khẩu đã lưu.");return;}
        if themed_message(self.hwnd,wide("Xóa bản lưu cũng vô hiệu hóa mã dự phòng tại đây. Mật khẩu tệp .lock không thay đổi. Hãy chắc chắn rằng bạn vẫn nhớ mật khẩu.").as_ptr(),wide("Xóa mật khẩu đã lưu?").as_ptr(),MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES{return;}
        match password_store::forget(&p){Ok(())=>{self.log("Đường dẫn này không còn mật khẩu đã lưu.");self.refresh();},Err(e)=>self.log(&format!("Không xóa được mật khẩu đã lưu: {e}"))}
    }
    unsafe fn launch_chrome(&mut self){
        if self.busy{return;}let profile=self.path(ID_PROFILE);let exe=self.path(ID_CHROME);self.busy=true;self.active_action=LAUNCH;self.refresh();
        self.log("Đang xác minh và mở Chrome Profile…");let(tx,rx)=mpsc::channel();self.rx=Some(rx);std::thread::spawn(move||{let r=chrome::launch(&profile,&exe).map(|_|WorkerResult{message:"Đã gửi lệnh mở Chrome Profile.".into(),guard:None,selection:None}).map_err(|e|e.to_string());let _=tx.send(r);});
    }
    unsafe fn clean_cache(&mut self){
        if self.busy{return;}
        let profile=self.path(ID_PROFILE);
        if !profile.is_absolute(){self.log("Hãy chọn Chrome Profile hiện có.");return;}
        if let Err(e)=chrome::check_cache_ready(&profile){
            let title=if e.kind()==std::io::ErrorKind::WouldBlock{"Chrome Profile đang được sử dụng"}else{"Không thể kiểm tra Chrome Profile"};
            let body=format!("{e}\n\nChưa xóa tệp cache nào.\n{}",profile.display());
            self.log(&body);
            themed_message(self.hwnd,wide(&body).as_ptr(),wide(title).as_ptr(),MB_OK|MB_ICONWARNING);
            return;
        }
        let scope=if profile.join("Preferences").is_file(){"Chỉ dọn cache của hồ sơ đã chọn"}else{"Dọn cache chung và tất cả hồ sơ trong thư mục này"};
        let prompt=format!("{scope}?\n{}\n\nGiữ nguyên cookie, phiên đăng nhập, dữ liệu tiện ích và Service Worker.",profile.display());
        if themed_message(self.hwnd,wide(&prompt).as_ptr(),wide("Dọn cache Chrome").as_ptr(),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES{return;}
        self.busy=true;self.active_action=CACHE;self.refresh();
        self.log("Đang kiểm tra phạm vi và dọn cache Chrome…");
        let(tx,rx)=mpsc::channel();self.rx=Some(rx);
        std::thread::spawn(move||{
            let result=chrome::clean_cache(&profile).map(|r|{
                let mut message=format!("Đã dọn {} tệp cache ({:.2} MiB).",r.files,r.bytes as f64/1048576.);
                for s in r.skipped.iter().take(20){message.push_str(&format!("\r\nBỏ qua: {s}"));}
                if r.skipped.len()>20{message.push_str("\r\nCòn mục chưa dọn.");}
                WorkerResult{message,guard:None,selection:None}
            }).map_err(|e|e.to_string());
            let _=tx.send(result);
        });
    }
    unsafe fn acknowledge_unlock_journal(&mut self){
        if self.busy{return;}
        let selected=self.path(ID_FOLDER);
        let archive=if selected.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))&&!selected.is_dir(){selected}else{archive_path(&selected)};
        if !archive.is_absolute(){self.log("Chọn đường dẫn tuyệt đối.");return;}
        if themed_message(self.hwnd,wide("Chỉ lưu journal hoàn tất mở khóa sang lịch sử nếu thư mục gốc còn và archive/.lock-recovery đều không tồn tại. Không thể xác minh dữ liệu với archive đã mất. Hãy kiểm tra nội dung và sao lưu độc lập trước khi xác nhận. Không xóa hoặc sửa dữ liệu. Tiếp tục?").as_ptr(),wide("Lưu journal lịch sử").as_ptr(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES{return;}
        self.busy=true;self.active_action=ACK_UNLOCK;self.refresh();self.log("Đang kiểm tra nhật ký giao dịch mở khóa…");
        let(tx,rx)=mpsc::channel();self.rx=Some(rx);
        std::thread::spawn(move||{
            let r=folder::archive_orphaned_unlock_journal(&archive).map(|history|WorkerResult{message:format!("Đã lưu nhật ký giao dịch tại {}. Thiếu tệp .lock để đối chiếu. Hãy giữ bản sao độc lập.",history.display()),guard:None,selection:Some(archive.with_extension(""))}).map_err(|e|e.to_string());
            let _=tx.send(r);
        });
    }
    unsafe fn operation(&mut self,id:i32){
        if self.busy{return;}let selected=self.path(ID_FOLDER);if !selected.is_absolute(){self.log("Hãy chọn đường dẫn tuyệt đối.");return;}
        let p=if id!=LOCK&&(selected.is_dir()||!selected.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))){archive_path(&selected)}else if id==LOCK&&selected.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))&&!selected.is_dir(){selected.with_extension("")}else{selected};
        if (id==LOCK&&!p.is_dir()&&!(FINALIZE&&archive_path(&p).is_file()))||(id!=LOCK&&!p.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))){self.log("Chọn thư mục để tạo bản mã hóa, hoặc tệp .lock để kiểm tra/khôi phục.");return;}
        if id==LOCK&&p.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){
            self.log("Tên thư mục không được kết thúc bằng .lock; hãy đổi tên trước khi khóa.");return;
        }
        if id==UNLOCK&&p.with_extension("").is_dir()&&matches!(std::fs::symlink_metadata(&p),Err(e)if e.kind()==std::io::ErrorKind::NotFound){
            self.acknowledge_unlock_journal();return;
        }
        let existing_source=id==UNLOCK&&p.with_extension("").exists();
        let existing_archive=id==LOCK&&archive_path(&p).is_file();
        let archive_for_recovery=if id==LOCK{archive_path(&p)}else{p.clone()};
        let mut recovery_name=archive_for_recovery.as_os_str().to_os_string();recovery_name.push("-recovery");
        // Any error other than absence must be treated as an unknown/conflict
        // state, not permission to discard an existing recovery directory.
        let has_recovery=match std::fs::symlink_metadata(PathBuf::from(recovery_name)){
            Ok(_)=>true,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>false,
            Err(e)=>{self.log(&format!("Không xác minh được .lock-recovery: {e}. Giữ mọi bản dữ liệu."));true}
        };
        let recovery=if id==UNLOCK&&has_recovery{
            if themed_message(self.hwnd,wide("Có .lock-recovery từ giao dịch cũ. Khôi phục archive sang thư mục riêng? FileLock giữ nguyên archive, thư mục recovery, thư mục gốc và journal. Không tự mở Chrome.").as_ptr(),wide("Khôi phục an toàn").as_ptr(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES{return;}true
        }else if existing_source{
            let prompt=if FINALIZE{"Thư mục đích đã tồn tại.\nCó: đối chiếu toàn bộ với archive và hoàn tất mở khóa nếu khớp.\nKhông: khôi phục sang thư mục riêng, giữ mọi bản dữ liệu.\nHủy: không thao tác."}else{"Thư mục đích đã tồn tại. Khôi phục sang thư mục riêng?"};
            if FINALIZE{
                match themed_message(self.hwnd,wide(prompt).as_ptr(),wide("Tiếp tục hoặc phục hồi riêng").as_ptr(),MB_YESNOCANCEL|MB_ICONQUESTION|MB_DEFBUTTON3){IDYES=>false,IDNO=>true,_=>return}
            }else{
                if themed_message(self.hwnd,wide(prompt).as_ptr(),wide("Khôi phục riêng").as_ptr(),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES{return;}true
            }
        }else if id==UNLOCK{
            let mut marker=p.as_os_str().to_os_string();marker.push("-journal");
            if std::fs::symlink_metadata(PathBuf::from(marker)).is_ok(){
                match themed_message(self.hwnd,wide("Có journal thao tác cũ.\nCó: khôi phục sang thư mục riêng.\nKhông: thử lại thư mục gốc.\nHủy: không thao tác.").as_ptr(),wide("Phục hồi giao dịch").as_ptr(),MB_YESNOCANCEL|MB_ICONQUESTION|MB_DEFBUTTON3){
                    IDYES=>true,IDNO=>false,_=>return
                }
            }else{false}
        }else{false};
        let Some(mut pwd)=self.read_password() else{return;};
        let mut backup_code=None;
        if id==LOCK&&existing_archive{
            // Resume an existing archive with its actual password, never the
            // new-password dialog. An explicitly entered password takes priority.
            if pwd.is_empty(){
                match password_store::load(&p){Ok(Some(saved))=>pwd=saved,Ok(None)=>{},Err(e)=>self.log(&format!("Không đọc được mật khẩu đã lưu: {e}. Hãy nhập mật khẩu của tệp .lock."))}
            }
            if pwd.is_empty(){let Some(mut values)=password_dialog(self.hwnd,PasswordMode::Unlock)else{return;};pwd=values.remove(0);}
        }else if id==LOCK{
            match password_store::load(&p){
                Ok(Some(saved))=>{pwd=saved;},
                Ok(None)=>{
                    let Some(mut values)=password_dialog(self.hwnd,PasswordMode::Create)else{return;};
                    let Some(code)=self.confirm_backup()else{return;};
                    backup_code=Some(code);
                    pwd=values.remove(0);
                },
                Err(e)=>{self.log(&format!("Không đọc được mật khẩu đã lưu: {e}. Không tạo bản mã hóa."));return;}
            }
        }else if pwd.is_empty(){
            let Some(mut values)=password_dialog(self.hwnd,PasswordMode::Unlock)else{return;};
            pwd=values.remove(0);
        }
        let finalize=FINALIZE&&!recovery&&(id==LOCK||id==UNLOCK);
        let auto=finalize&&id==UNLOCK&&AUTO_CHECKED.with(|c|c.get());
        let profile=self.path(ID_PROFILE);let exe=self.path(ID_CHROME);
        if finalize{
            let prompt=if id==LOCK&&existing_archive&&has_recovery{"Tiếp tục khóa từ .lock-recovery? Chỉ xóa dữ liệu còn sót nếu journal đúng, thư mục gốc không tồn tại và tất cả nội dung khớp archive đã xác thực. Nếu không khớp, giữ nguyên mọi bản."}else if id==LOCK&&existing_archive{"Archive đã tồn tại. Tiếp tục khóa bằng cách xác thực archive và đối chiếu các mục nguồn còn lại. Chỉ xóa mục đã xác minh; nếu không có journal khóa, phải khớp toàn bộ. Tiếp tục?"}else if id==LOCK{"Tạo archive, đối chiếu nội dung rồi xóa các mục nguồn đã xác minh. Có thể cần phục hồi riêng nếu gián đoạn. Tiếp tục?"}else{"Khôi phục và đối chiếu rồi xóa archive đã xác thực. Có bản sao độc lập trước khi tiếp tục?"};
            if (existing_archive||existing_source)&&themed_message(self.hwnd,wide(prompt).as_ptr(),wide("FileLock — xác nhận thao tác").as_ptr(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES{return;}
            // ACL consent is automatic for every selected lock target, not
            // only Chrome. The explicit operation confirmation remains.
            self.log("FileLock không khôi phục các quyền truy cập tùy chỉnh cũ.");
            if id==UNLOCK{
                // Drop only handles for this archive, including paths selected
                // earlier through a different spelling of the same file.
                let actual=std::fs::canonicalize(&p).ok();
                self.guards.retain(|path,_|path!=&p&&!(actual.is_some()&&std::fs::canonicalize(path).ok()==actual));
            }
        }
        self.busy=true;self.active_action=id;self.refresh();
        let start=match id{
            LOCK if finalize&&existing_archive=>"Tiếp tục khóa bằng tệp .lock hiện có",
            LOCK if finalize=>"Bắt đầu khóa thư mục",
            LOCK=>"Tạo bản mã hóa và giữ nguyên thư mục nguồn",
            UNLOCK if recovery=>"Khôi phục bản sao riêng và giữ nguyên dữ liệu cũ",
            UNLOCK if finalize&&existing_source=>"Tiếp tục mở khóa bằng cách đối chiếu thư mục hiện có",
            UNLOCK if finalize=>"Bắt đầu mở khóa",
            UNLOCK=>"Khôi phục bản sao và giữ nguyên tệp .lock",
            _=>"Kiểm tra tính toàn vẹn của tệp .lock",
        };
        self.log(&format!("{start}: {}",p.display()));
        let(tx,rx)=mpsc::channel();self.rx=Some(rx);
        let(events,requests)=mpsc::channel();self.conflict_rx=Some(requests);
        std::thread::spawn(move||{
            let started=Instant::now();
            let mut ask=|prompt|{let(reply,answer)=mpsc::sync_channel(1);if events.send(ConflictEvent::Ask(prompt,reply)).is_err(){return false;}answer.recv().unwrap_or(false)};
            let mut report=|text:&str|{let _=events.send(ConflictEvent::Log(text.into()));};
            let result=(||->std::io::Result<WorkerResult>{
                if id==VERIFY{
                    let (guard,v)=ArchiveGuard::hold_verified(&p,&pwd)?;
                    let mut message=format!("Xác thực thành công: {} byte TAR; SHA-256 {}. Đang chặn ghi và xóa tệp .lock.",v.plaintext_bytes,v.tar_sha256.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(""));
                    match folder::reconcile_completed(&p,&pwd){
                        Ok(true)=>message.push_str(" Hai bản dữ liệu khớp. Đã dọn nhật ký giao dịch và giữ nguyên dữ liệu."),
                        Ok(false)=>{},
                        Err(e)=>message.push_str(&format!(" Không thể đối chiếu nhật ký giao dịch: {e}. Giữ nguyên dữ liệu."))
                    }
                    return Ok(WorkerResult{message,guard:Some((p.clone(),guard)),selection:None});
                }
                let (archive,mut message)=match id{
                    LOCK=>{
                        let mut prepared=None;
                        let v=if finalize&&existing_archive{let a=archive_path(&p);filelock::crypto::authenticate_file(&a,&pwd)?;a}
                            else if finalize{let tx=folder::prepare_lock_interactive(&p,&pwd,&mut ask,&mut report)?;let path=tx.path().to_path_buf();prepared=Some(tx);path}
                            else{folder::backup_interactive(&p,&pwd,false,&mut ask,&mut report)?};
                        let persisted=match backup_code.as_ref(){
                            Some(code)=>password_store::remember_with_backup(&p,&pwd,code).map(|_|password_store::SaveStatus::Saved),
                            None=>password_store::remember_status(&p,&pwd),
                        };
                        let saved=match persisted{
                            Ok(password_store::SaveStatus::Saved)=>String::from("Đã lưu mật khẩu."),
                            Ok(password_store::SaveStatus::Unchanged)=>String::from("Giữ nguyên mật khẩu đã lưu."),
                            Err(e) if finalize=>return Err(std::io::Error::other(format!("Không lưu được mật khẩu: {e}. Đã dừng trước bước xóa nguồn. Giữ tệp {}.",v.display()))),
                            Err(e)=>format!("Không lưu được mật khẩu: {e}")
                        };
                        if finalize{
                            report(&saved);
                            report("Đang xác thực tệp .lock và đối chiếu nguồn…");
                            let guard=match prepared{Some(tx)=>tx.finish_interactive(&mut report)?,None=>folder::resume_lock_interactive(&v,&pwd,&mut report)?};
                            let message=format!("Đã khóa thư mục. Tệp mã hóa: {}. Đang chặn ghi và xóa tệp .lock.",v.display());
                            return Ok(WorkerResult{message,guard:Some((v.clone(),guard)),selection:Some(v)});
                        }
                        let msg=format!("Đã tạo bản mã hóa; thư mục nguồn vẫn còn: {}. {saved}",v.display());
                        (v,msg)
                    },
                    UNLOCK=>{
                        let mut prepared=None;
                        let v=if recovery{folder::restore_recovery_interactive(&p,&pwd,&mut report)?}
                            else if finalize&&existing_source{filelock::crypto::authenticate_file(&p,&pwd)?;p.with_extension("")}
                            else if finalize{let tx=folder::prepare_restore_interactive(&p,&pwd,&mut report)?;let path=tx.path().to_path_buf();prepared=Some(tx);path}
                            else{folder::restore_copy(&p,&pwd)?};
                        // A recovered copy uses its own folder password record. Never
                        // overwrite the original path's record during a separate recovery.
                        let saved=match password_store::remember_status(&v,&pwd){
                            Ok(password_store::SaveStatus::Saved)=>String::from("Đã lưu mật khẩu."),
                            Ok(password_store::SaveStatus::Unchanged)=>String::from("Giữ nguyên mật khẩu đã lưu."),
                            Err(e) if finalize=>return Err(std::io::Error::other(format!("Không lưu được mật khẩu cho {}: {e}. Đã dừng trước bước xóa tệp .lock.",v.display()))),
                            Err(e)=>format!("Không lưu được mật khẩu: {e}")
                        };
                        if finalize{
                            report(&saved);
                            report("Đang đối chiếu thư mục đích với tệp .lock…");
                            match prepared{Some(tx)=>tx.finish_interactive(&mut report)?,None=>folder::resume_unlock_interactive(&p,&pwd,&mut report)?};
                            let mut message=format!("Đã mở khóa thư mục: {}.",v.display());
                            if auto{
                                match chrome::launch_restored(&v,&profile,&exe){
                                    Ok(())=>message.push_str(" Đã gửi lệnh mở Chrome Profile."),
                                    Err(e)=>message.push_str(&format!(" Không tự mở Chrome: {e}"))
                                }
                            }
                            return Ok(WorkerResult{message,guard:None,selection:Some(v)});
                        }
                        if recovery{
                            // Select the independent verified copy for the user;
                            // keep the old archive and its protection untouched.
                            return Ok(WorkerResult{message:format!("Đã khôi phục riêng: {}. Giữ nguyên tệp .lock và các bản cũ. {saved}",v.display()),guard:None,selection:Some(v)});
                        }
                        (p.clone(),format!("Đã khôi phục bản sao: {}. Tệp .lock vẫn còn. {saved}",v.display()))
                    },
                    _=>return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"Thao tác không hợp lệ"))
                };
                let guard=match ArchiveGuard::hold_verified(&archive,&pwd){Ok((g,_))=>{message.push_str(" Đang chặn ghi và xóa tệp .lock.");Some((archive,g))},Err(e)=>{message.push_str(&format!(" Không thể chặn ghi và xóa tệp .lock: {e}"));None}};
                Ok(WorkerResult{message,guard,selection:if finalize&&id==LOCK{Some(p.clone())}else{None}})
            })().map_err(|e|e.to_string());
            report(&format!("Tổng thời gian xử lý: {:.2} giây.",started.elapsed().as_secs_f64()));
            let _=tx.send(result);
        });
    }
    unsafe fn drain_progress(&mut self){
        while let Some(event)=self.conflict_rx.as_ref().and_then(|r|r.try_recv().ok()){
            match event{
                ConflictEvent::Log(text)=>self.log(&text),
                ConflictEvent::Ask(prompt,reply)=>{
                    let accepted=themed_message_action(self.hwnd,wide(&prompt.message).as_ptr(),wide(&prompt.title).as_ptr(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2,Some(&prompt.button))==IDYES;
                    let _=reply.send(accepted);
                }
            }
        }
    }
    unsafe fn tick(&mut self){
        if self.recovered_at.is_some_and(|t|t.elapsed().as_secs()>=60){
            self.recovered_at=None;
            let h=self.control(ID_PW);set_text(h,"");SendMessageW(h,EM_EMPTYUNDOBUFFER,0,0);
            self.show_pw=false;set_password_visibility(h,false);self.button_text(SHOW,"HIỆN");
        }
        self.drain_progress();
        if !self.busy&&self.path_dirty.is_some_and(|t|t.elapsed().as_millis()>=75){self.refresh();self.reattach_protection();}
        let finished=match self.rx.as_ref().map(|r|r.try_recv()){
            Some(Ok(v))=>Some(v),
            Some(Err(mpsc::TryRecvError::Disconnected))=>Some(Err("Tiến trình bị gián đoạn. Kiểm tra bản tạm nếu có; không xóa bản gốc.".into())),
            _=>None
        };
        if let Some(v)=finished{
            // The worker may have queued progress between the two channel polls.
            self.drain_progress();
            self.rx=None;self.conflict_rx=None;self.busy=false;let action=std::mem::take(&mut self.active_action);
            match v{
                Ok(v)=>{
                    if let Some((p,g))=v.guard{self.guards.insert(p,g);}
                    if let Some(p)=v.selection{let text:Vec<u16>=std::os::windows::ffi::OsStrExt::encode_wide(p.as_os_str()).chain(Some(0)).collect();SetWindowTextW(self.control(ID_FOLDER),text.as_ptr());}
                    self.log(&v.message);self.refresh();self.reattach_protection();
                    if let Err(e)=self.save_ui(){self.log(&format!("Không lưu được đường dẫn mới: {e}"));}
                    if action==CACHE{themed_message(self.hwnd,wide(&v.message).as_ptr(),wide("Dọn cache hoàn tất").as_ptr(),MB_OK|MB_ICONINFORMATION);}
                },
                Err(e)=>{
                    self.refresh();self.reattach_protection();
                    if e=="Đã hủy do xung đột truy cập."{self.log("Đã hủy khóa do xung đột truy cập.");return;}
                    let title=match action{LOCK=>"Không thể khóa",UNLOCK=>"Không thể mở khóa",CHANGE=>"Không thể hoàn tất đổi mật khẩu",LAUNCH=>"Không thể mở Chrome Profile",CACHE=>"Dừng dọn cache",VERIFY=>"Không thể xác thực tệp .lock",ACK_UNLOCK=>"Không thể lưu nhật ký giao dịch",_=>"Lỗi FileLock"};
                    self.log(&format!("{title}: {e}"));
                    let body=if action==LOCK||action==UNLOCK{format!("{e}\n\nNếu còn bản .lock-recovery hoặc cả thư mục và tệp mã hóa, hãy giữ lại tất cả để kiểm tra.")}else{e};
                    themed_message(self.hwnd,wide(&body).as_ptr(),wide(title).as_ptr(),MB_OK|if action==CACHE{MB_ICONWARNING}else{MB_ICONERROR});
                }
            }
        }
        if self.last_log_check.elapsed().as_millis()>=100{self.last_log_check=Instant::now();let metrics=log_metrics(self.control(ID_LOG));if metrics!=self.log_scroll{self.log_scroll=metrics;InvalidateRect(self.control(LOG_BAR),null(),0);}}
        if !self.moving&&IsIconic(self.hwnd)==0&&IsWindowVisible(self.hwnd)!=0{
        let next=self.hover_at_cursor();self.set_hover(next);
        if !MODAL.with(|m|m.get())&&self.last_motion.elapsed().as_millis()>250{invalidate_canvas(self.hwnd);}
    }}
    unsafe fn paint(&mut self,dc:HDC){let mut r:RECT=std::mem::zeroed();GetClientRect(self.hwnd,&mut r);let(w,h)=(r.right,r.bottom);if w<1||h<1{return;}if self.first_frame_ready{self.first_frame_ready=false;let(src,fw,fh)=READY_FRAME.with(|c|c.get());if !src.is_null()&&fw==w&&fh==h{BitBlt(dc,0,0,w,h,src,0,0,SRCCOPY);return;}}let s=scale(self.hwnd);let top=if custom(){px(34,s)}else{0};let l=Layout::new((w as f32/s).round() as i32);let key=(w,h,top,self.scroll,(s*96.) as i32);
        // Reuse the paint surface between animation frames. Reallocate only
        // when client dimensions change; the background cache remains separate.
        let frame_key=(w,h,0,0,0);
        if self.frame.as_ref().map(|c|c.key)!=Some(frame_key){
            self.frame=None;let mem=CreateCompatibleDC(dc);if mem.is_null(){return;}
            let mut bi:BITMAPINFO=std::mem::zeroed();bi.bmiHeader.biSize=std::mem::size_of::<BITMAPINFOHEADER>()as u32;bi.bmiHeader.biWidth=w;bi.bmiHeader.biHeight=-h;bi.bmiHeader.biPlanes=1;bi.bmiHeader.biBitCount=32;bi.bmiHeader.biCompression=BI_RGB;
            let mut bits:*mut std::ffi::c_void=null_mut();let bmp=CreateDIBSection(dc,&bi,DIB_RGB_COLORS,&mut bits,null_mut(),0);if bmp.is_null()||bits.is_null(){if !bmp.is_null(){DeleteObject(bmp);}DeleteDC(mem);return;}
            let old=SelectObject(mem,bmp);self.frame=Some(SceneCache{dc:mem,bmp,old,key:frame_key,pixels:bits.cast()});
        }
        let mem=self.frame.as_ref().unwrap().dc;
        READY_FRAME.with(|c|c.set((null_mut(),0,0)));
        if self.scene.as_ref().map(|c|c.key)!=Some(key){self.scene=None;let bgdc=CreateCompatibleDC(dc);if !bgdc.is_null(){let b=CreateCompatibleBitmap(dc,w,h);if !b.is_null(){let o=SelectObject(bgdc,b);self.renderer.background(bgdc,w,h,l,s,top,self.scroll,self.force_gdi);self.scene=Some(SceneCache{dc:bgdc,bmp:b,old:o,key,pixels:null_mut()});}else{DeleteDC(bgdc);}}}
        if let Some(c)=&self.scene{BitBlt(mem,0,0,w,h,c.dc,0,0,SRCCOPY);}else{self.renderer.background(mem,w,h,l,s,top,self.scroll,self.force_gdi);}
        GdiFlush();
        // The frame is a top-down 32-bit DIB. Composite the cached
        // Gaussian particle masks against the already-rendered background.
        let pixels=std::slice::from_raw_parts_mut(self.frame.as_ref().unwrap().pixels,w as usize*h as usize);
        self.particles.paint(pixels,w,h,s,top-self.scroll,!self.moving&&self.last_motion.elapsed().as_millis()>250);
        if let Some(header)=&self.header{
            crate::renderer::overlay_rgba(pixels,w,h,px(25,s),top+px(21,s)-self.scroll,px(56,s),px(56,s),header,56,56);
        }else{DrawIconEx(mem,px(25,s),top+px(21,s)-self.scroll,self.icon,px(56,s),px(56,s),0,null_mut(),DI_NORMAL);}
        // Frame the log on the canvas, keeping the native text area inset like Tk Text.
        draw_edit_box(mem,scaled_rect(Rect::new(l.left+18,669,l.lw-51,193),s,top-self.scroll),null_mut(),s);
        for (id,r) in main_edit_boxes(l){draw_edit_box(mem,scaled_rect(r,s,top-self.scroll),self.control(id),s);}
        let p=l.left+21;let q=l.right+21;
        for y in [527,625]{fill(mem,Rect::new(px(p-3,s),top+px(y,s)-self.scroll,px(l.lw-36,s),1),BORDER);}
        let status_color=if self.status=="● ĐÃ MỞ KHÓA"{GREEN}else if self.status=="● ĐÃ KHÓA"{ORANGE}else if self.status=="● CẦN KIỂM TRA"||self.status=="● KHÔNG KHẢ DỤNG"{RED}else{SOFT};
        let title=&self.status;
        let detail=&self.detail;
        let title_font=*self.label_fonts.entry((27,true,(s*96.)as i32)).or_insert_with(||font(27,true,s));
        crate::renderer::gradient_title(mem,px(98,s),top+px(23,s)-self.scroll,title_font,"FileLock",0xF3FAFF,0x62C8FF);
        let mut labels:Vec<(Rect,&str,i32,bool,u32)>=vec![(Rect::new(98,63,400,24),"BẢO MẬT THƯ MỤC TRÊN WINDOWS",12,true,0x8FB4DB),(Rect::new(p,122,l.lw-42,24),"TRẠNG THÁI THƯ MỤC",12,true,SOFT),(Rect::new(p,162,l.lw-42,34),title,22,true,status_color),(Rect::new(p,205,l.lw-42,44),detail,14,false,MUTED),(Rect::new(p,250,l.lw-42,26),&self.current,12,false,SOFT),(Rect::new(p,321,l.lw-42,26),"THAO TÁC THƯ MỤC",16,true,WHITE),(Rect::new(p,352,l.lw-42,24),"Mã hóa và quản lý thư mục được bảo vệ.",12,false,MUTED),(Rect::new(p,548,l.lw-42,24),"Lưu ý",14,true,ORANGE),(Rect::new(p,577,l.lw-42,48),if FINALIZE{"Đóng Chrome và mọi tệp đang mở trước khi khóa. Hãy giữ bản sao lưu riêng và ghi nhớ mật khẩu để khôi phục dữ liệu."}else{"Bản thử nghiệm giữ nguyên nguồn. Bảo vệ handle chỉ khi FileLock đang chạy."},13,false,MUTED),(Rect::new(p,643,l.lw-150,24),"NHẬT KÝ HOẠT ĐỘNG",12,true,SOFT),(Rect::new(p,874,l.lw-42,34),&self.footer,12,false,SOFT),(Rect::new(q,123,l.rw-42,28),"ĐƯỜNG DẪN THƯ MỤC",16,true,WHITE),(Rect::new(q,166,l.rw-42,25),"Thư mục hoặc tệp .lock",12,false,MUTED),(Rect::new(q,288,l.rw-42,28),"MỞ KHÓA FILELOCK",16,true,WHITE),(Rect::new(q,329,(l.rw-290).max(20),35),&self.saved_label,12,false,self.saved_color),(Rect::new(q,367,l.rw-42,24),"Mật khẩu FileLock (nhập khi mở khóa)",12,false,MUTED),(Rect::new(q,437,(l.rw-177).max(1),24),"Tự dùng mật khẩu đã lưu khi khóa lại.",12,false,SOFT),(Rect::new(q,559,l.rw-42,28),"CHROME PROFILE",16,true,WHITE),(Rect::new(q,599,l.rw-42,24),"Thư mục lưu Chrome Profile",13,false,MUTED),(Rect::new(q,676,l.rw-42,24),"Ứng dụng Chrome (tự tìm nếu để trống)",13,false,MUTED),(Rect::new(q,802,l.rw-42,34),"Lưu ý: Đóng toàn bộ cửa sổ Chrome Profile trước khi khóa.",11,false,ORANGE)];
        for (b,txt,size,bold,c) in labels.drain(..){let f=*self.label_fonts.entry((size,bold,(s*96.)as i32)).or_insert_with(||font(size,bold,s));draw_label(mem,Rect::new(px(b.x,s),top+px(b.y,s)-self.scroll,px(b.w,s),px(b.h,s)),txt,f,c);}
        // Every main button is painted into the exact same frame as the
        // gradient panels, particles and text. No separate native surface.
        let bf=*self.label_fonts.entry((13,true,(s*96.)as i32)).or_insert_with(||font(13,true,s));
        let cf=*self.label_fonts.entry((12,false,(s*96.)as i32)).or_insert_with(||font(12,false,s));
        let parent_focused=GetFocus()==self.hwnd;
        for button in &self.buttons{
            if !button.visible{continue;}
            let b=button.rect;
            let r=RECT{left:b.x,top:b.y,right:b.x+b.w,bottom:b.y+b.h};
            let focused=parent_focused&&self.canvas_focus==Some(button.id)&&button.enabled;
            let text:Vec<u16>=button.text.encode_utf16().collect();
            if button.id==AUTO{
                paint_main_checkbox(mem,r,s,!button.enabled,AUTO_CHECKED.with(|c|c.get()),&text,cf,focused);
            }else{
                let (base,hot,fg)=main_button_palette(button.id);
                let colors=canvas_button_colors(base,hot,fg,!button.enabled,self.hover==Some(button.id));
                paint_canvas_button(mem,r,&text,bf,colors,focused);
            }
        }
        if custom(){fill(mem,Rect::new(0,0,w,top),BACK.0);let f=*self.label_fonts.entry((12,false,(s*96.)as i32)).or_insert_with(||font(12,false,s));draw_label(mem,Rect::new(px(12,s),px(4,s),px(180,s),px(25,s)),"FileLock",f,MUTED);}
        READY_FRAME.with(|c|c.set((mem,w,h)));
        BitBlt(dc,0,0,w,h,mem,0,0,SRCCOPY);
    }
}
unsafe fn font(size:i32,bold:bool,s:f32)->HFONT{CreateFontW(-px(size,s),0,0,0,if bold{700}else{400},0,0,0,DEFAULT_CHARSET as u32,0,0,CLEARTYPE_QUALITY as u32,0,wide("Segoe UI").as_ptr())}
unsafe fn log_font(s:f32)->HFONT{CreateFontW(-px(12,s),0,0,0,400,0,0,0,DEFAULT_CHARSET as u32,0,0,CLEARTYPE_QUALITY as u32,0,wide("Consolas").as_ptr())}
unsafe fn draw_label(dc:HDC,b:Rect,txt:&str,f:HFONT,color:u32){let old=SelectObject(dc,f);SetBkMode(dc,TRANSPARENT as i32);SetTextColor(dc,rgb(color));let mut r=RECT{left:b.x,top:b.y,right:b.x+b.w,bottom:b.y+b.h};let t=Zeroizing::new(wide(txt));DrawTextW(dc,t.as_ptr() as *mut u16,t.len() as i32-1,&mut r,DT_LEFT|DT_WORDBREAK|DT_NOPREFIX);SelectObject(dc,old);}
// CanvasButton: flat opaque horizontal gradient, centered bold
// text, hover palette, muted disabled state; keyboard focus does not alter the caption.
// Keep native BUTTON input semantics (keyboard, accessibility and safe dialog
// activation); only the visual surface is custom, with no system focus box.
fn canvas_button_colors(base:u32,hot:u32,fg:u32,disabled:bool,hover:bool)->(u32,u32,u32){
    let c=if disabled{blend(RAISED,base,0.15)}else if hover{hot}else{base};
    (blend(c,WHITE,0.07),blend(c,BG,0.15),if disabled{MUTED}else{fg})
}
fn canvas_button_text(text:&[u16],_focus:bool)->Vec<u16>{text.to_vec()}
fn lock_caption(text:&[u16])->Option<&[u16]>{
    text.strip_prefix(&[0xd83d,0xdd12,32,32])
}
thread_local!{static CANVAS_HOVER:std::cell::Cell<HWND>=const{std::cell::Cell::new(null_mut())};}
unsafe fn canvas_button_hover(h:HWND)->bool{
    let mut p:POINT=std::mem::zeroed();
    IsWindowEnabled(h)!=0&&GetCursorPos(&mut p)!=0&&WindowFromPoint(p)==h
}
unsafe fn init_canvas_button(h:HWND){
    if !h.is_null(){SetWindowSubclass(h,Some(canvas_button_proc),3,0);}
}
unsafe extern "system" fn canvas_button_proc(h:HWND,msg:u32,w:WPARAM,l:LPARAM,id:usize,_data:usize)->LRESULT{
    match msg{
        // The buffered canvas fully covers the client area; never expose a
        // separately erased native button background during layout or hover.
        WM_ERASEBKGND=>return 1,
        WM_MOUSEMOVE=>{
            if canvas_button_hover(h){
                CANVAS_HOVER.with(|c|{
                    let old=c.replace(h);
                    if old!=h{
                        if !old.is_null(){InvalidateRect(old,null(),0);}
                        InvalidateRect(h,null(),0);
                        let mut track=TRACKMOUSEEVENT{cbSize:std::mem::size_of::<TRACKMOUSEEVENT>()as u32,dwFlags:TME_LEAVE,hwndTrack:h,dwHoverTime:0};
                        TrackMouseEvent(&mut track);
                    }
                });
            }
        },
        WM_MOUSELEAVE=>{
            CANVAS_HOVER.with(|c|if c.get()==h{c.set(null_mut());});
            InvalidateRect(h,null(),0);
        },
        WM_SETCURSOR if IsWindowEnabled(h)!=0&&(l as u16)as u32==HTCLIENT=>{
            SetCursor(LoadCursorW(null_mut(),IDC_HAND));return 1;
        },
        WM_NCDESTROY=>{
            CANVAS_HOVER.with(|c|if c.get()==h{c.set(null_mut());});
            RemoveWindowSubclass(h,Some(canvas_button_proc),id);
        },
        _=>{}
    }
    let result=DefSubclassProc(h,msg,w,l);
    if matches!(msg,WM_ENABLE|WM_SETTEXT|WM_SETFOCUS|WM_KILLFOCUS|WM_UPDATEUISTATE){
        InvalidateRect(h,null(),0);
    }
    result
}
// Design coordinates are 16 x 16. Leave the keyhole transparent to the gradient.
fn lock_ink(x:f32,y:f32)->bool{
    let dx=(x-8.0).abs();
    let dy=(5.0-y).max(0.0);
    let radius2=dx*dx+dy*dy;
    let shackle=y<=7.5 && (6.25..=20.25).contains(&radius2);
    let corner_x=(dx-4.5).max(0.0);
    let corner_y=((y-11.0).abs()-2.5).max(0.0);
    let body=corner_x*corner_x+corner_y*corner_y<=4.0;
    let hole=dx*dx+(y-10.5)*(y-10.5)<=2.25 || (dx<=0.85 && (10.5..=13.5).contains(&y));
    shackle || (body && !hole)
}
#[derive(Clone,Copy)]
enum ButtonMark { Lock, Folder }

fn marked_caption(text:&[u16])->Option<(ButtonMark,&[u16])>{
    if let Some(label)=lock_caption(text){return Some((ButtonMark::Lock,label));}
    text.strip_prefix(&[0xd83d,0xdcc2,32,32]).map(|label|(ButtonMark::Folder,label))
}

// A raised tab and a slanted front flap, separated by a transparent seam.
fn folder_ink(x:f32,y:f32)->bool{
    let top=2.0+(x-5.5).clamp(0.0,1.75);
    let back=(1.0..=14.0).contains(&x) && y>=top && y<=5.5;
    let spine=(1.0..=2.5).contains(&x) && (5.5..=13.5).contains(&y);
    let shift=(14.0-y)*0.25;
    let flap=(6.75..=14.0).contains(&y) && x>=1.5+shift && x<=14.0+shift;
    back || spine || flap
}
unsafe fn draw_button_mark(mark:ButtonMark,dc:HDC,r:RECT,left:i32,top:i32,n:i32,colors:(u32,u32,u32)){
    // Cache coverage across animation frames, not the button's hover/disabled colors.
    thread_local!{
        static LOCK_MASK:RefCell<(i32,Vec<u8>)>=RefCell::new((0,Vec::new()));
        static FOLDER_MASK:RefCell<(i32,Vec<u8>)>=RefCell::new((0,Vec::new()));
    }
    let (cache_key,ink):(_,fn(f32,f32)->bool)=match mark{
        ButtonMark::Lock=>(&LOCK_MASK,lock_ink),
        ButtonMark::Folder=>(&FOLDER_MASK,folder_ink),
    };
    cache_key.with(|cache|{
        let mut mask=cache.borrow_mut();
        if mask.0!=n{
            let step=4.0/n as f32;
            let mut coverage=Vec::with_capacity((n*n) as usize);
            for y in 0..n{for x in 0..n{
                let mut count=0u8;
                for j in 0..4{for i in 0..4{
                    count+=ink(((4*x+i) as f32+0.5)*step,((4*y+j) as f32+0.5)*step) as u8;
                }}
                coverage.push(count);
            }}
            *mask=(n,coverage);
        }
        for x in 0..n{
            let bg=blend(colors.0,colors.1,(left+x-r.left) as f32/(r.right-r.left).max(1) as f32);
            for y in 0..n{
                let a=mask.1[(y*n+x) as usize];
                if a!=0{SetPixelV(dc,left+x,top+y,rgb(blend(bg,colors.2,a as f32/16.0)));}
            }
        }
    });
}
unsafe fn paint_canvas_button(dc:HDC,r:RECT,text:&[u16],f:HFONT,colors:(u32,u32,u32),focus:bool){
    crate::renderer::horizontal_gradient(dc,Rect::new(r.left,r.top,r.right-r.left,r.bottom-r.top),colors.0,colors.1);
    let mut rr=r;let old=SelectObject(dc,f);
    SetBkMode(dc,TRANSPARENT as i32);SetTextColor(dc,rgb(colors.2));
    let mut t=canvas_button_text(text,focus);
    let flags=DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX;
    if let Some((mark,label))=marked_caption(&t){
        let mut measured:SIZE=std::mem::zeroed();
        GetTextExtentPoint32W(dc,label.as_ptr(),label.len() as i32,&mut measured);
        let icon=measured.cy.clamp(12,96).min((r.bottom-r.top).max(1));
        let gap=(icon*3/8).max(3);
        let left=r.left+((r.right-r.left-measured.cx-icon-gap)/2).max(0);
        draw_button_mark(mark,dc,r,left,r.top+(r.bottom-r.top-icon)/2,icon,colors);
        rr.left=left+icon+gap;
        DrawTextW(dc,label.as_ptr() as *mut u16,label.len() as i32,&mut rr,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);
    }else{DrawTextW(dc,t.as_mut_ptr(),t.len()as i32,&mut rr,flags);}
    SelectObject(dc,old);
}
unsafe fn draw_canvas_button(d:&DRAWITEMSTRUCT,base:u32,hot:u32,fg:u32){
    let r=d.rcItem;let width=r.right-r.left;let height=r.bottom-r.top;
    if width<=0||height<=0{return;}
    let disabled=d.itemState&ODS_DISABLED!=0||IsWindowEnabled(d.hwndItem)==0;
    let focus=!disabled&&d.itemState&ODS_FOCUS!=0;
    let colors=canvas_button_colors(base,hot,fg,disabled,canvas_button_hover(d.hwndItem));
    let text=get_text(d.hwndItem);let f=font(13,true,scale(d.hwndItem));
    let mem=CreateCompatibleDC(d.hDC);
    let bmp=if mem.is_null(){null_mut()}else{CreateCompatibleBitmap(d.hDC,width,height)};
    if !bmp.is_null(){
        let old=SelectObject(mem,bmp);
        paint_canvas_button(mem,RECT{left:0,top:0,right:width,bottom:height},&text,f,colors,focus);
        BitBlt(d.hDC,r.left,r.top,width,height,mem,0,0,SRCCOPY);
        SelectObject(mem,old);DeleteObject(bmp);
    }else{
        paint_canvas_button(d.hDC,r,&text,f,colors,focus);
    }
    if !mem.is_null(){DeleteDC(mem);}
    if !f.is_null(){DeleteObject(f);}
}
fn main_button_palette(id:i32)->(u32,u32,u32){
    match id{OPEN=>(GREEN,GREEN_HOVER,BG),LOCK=>(ORANGE,ORANGE_HOVER,BG),UNLOCK|LAUNCH=>(ACCENT,ACCENT_HOVER,BG),CLEAR|RECOVER_PASSWORD=>(PANEL,RAISED,ACCENT),CACHE=>(RAISED,BORDER,ACCENT),_=>(RAISED,BORDER,WHITE)}
}
unsafe fn paint_main_checkbox(dc:HDC,r:RECT,sc:f32,disabled:bool,checked:bool,text:&[u16],font:HFONT,focus:bool){
    let h=r.bottom-r.top;let sz=px(13,sc).max(3);let x=r.left+px(3,sc);let y=r.top+(h-sz)/2;
    // Draw only the checkbox and its text; background remains the canvas.
    fill(dc,Rect::new(x,y,sz,sz),if disabled{BORDER}else{MUTED});fill(dc,Rect::new(x+1,y+1,sz-2,sz-2),FIELD);
    if checked{let pen=CreatePen(PS_SOLID,px(2,sc).max(1),rgb(if disabled{SOFT}else{WHITE}));if !pen.is_null(){let old=SelectObject(dc,pen);MoveToEx(dc,x+px(3,sc),y+px(6,sc),null_mut());LineTo(dc,x+px(5,sc),y+px(9,sc));LineTo(dc,x+px(10,sc),y+px(3,sc));SelectObject(dc,old);DeleteObject(pen);}}
    let old=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT as i32);SetTextColor(dc,rgb(if disabled{SOFT}else{WHITE}));
    let mut rr=RECT{left:x+sz+px(5,sc),top:r.top,right:r.right,bottom:r.bottom};let mut t=canvas_button_text(text,focus);
    DrawTextW(dc,t.as_mut_ptr(),t.len()as i32,&mut rr,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_NOPREFIX);SelectObject(dc,old);
}
// The log has a thumb-only 15px scrollbar, separate from the
// text control. Keep native EDIT wrapping/selection and synchronize lines.
unsafe fn log_metrics(log:HWND)->(i32,i32,i32){
    if log.is_null(){return(0,1,1);}
    let total=(SendMessageW(log,EM_GETLINECOUNT,0,0)as i32).max(1);let first=(SendMessageW(log,EM_GETFIRSTVISIBLELINE,0,0)as i32).max(0);
    let mut rc:RECT=std::mem::zeroed();GetClientRect(log,&mut rc);
    let dc=GetDC(log);let mut tm:TEXTMETRICW=std::mem::zeroed();let f=SendMessageW(log,WM_GETFONT,0,0)as HFONT;let old=SelectObject(dc,f);GetTextMetricsW(dc,&mut tm);SelectObject(dc,old);ReleaseDC(log,dc);
    (first,total,(rc.bottom/tm.tmHeight.max(1)).max(1))
}
fn thumb(h:i32,first:i32,total:i32,page:i32)->(i32,i32){
    let h=h.max(1);let max=(total-page).max(0);if max==0{return(0,h);}
    let size=((h as i64*page as i64/total.max(1)as i64)as i32).clamp(12.min(h),h);
    let top=((h-size)as i64*first.clamp(0,max)as i64/max as i64)as i32;(top,size)
}
fn log_grip(width:i32,y:i32,size:i32)->Rect{
    let inset=((width*2+7)/15).min((width-1).max(0)/2);
    Rect::new(inset,y,(width-2*inset).max(1),size)
}
unsafe extern "system" fn log_bar_proc(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->LRESULT{
    let log=GetDlgItem(GetParent(hwnd),ID_LOG);
    match msg{
        WM_ERASEBKGND=>return 1,
        WM_PAINT=>{let mut ps:PAINTSTRUCT=std::mem::zeroed();let dc=BeginPaint(hwnd,&mut ps);let mut r:RECT=std::mem::zeroed();GetClientRect(hwnd,&mut r);let(first,total,page)=log_metrics(log);let(y,size)=thumb(r.bottom,first,total,page);
            fill(dc,Rect::new(0,0,r.right,r.bottom),FIELD);let mut cursor:POINT=std::mem::zeroed();let hover=GetCursorPos(&mut cursor)!=0&&WindowFromPoint(cursor)==hwnd&&ScreenToClient(hwnd,&mut cursor)!=0&&cursor.y>=y&&cursor.y<y+size;let c=if GetCapture()==hwnd{ACCENT}else if hover{BORDER}else{RAISED};let grip=log_grip(r.right,y,size);
            fill(dc,grip,if c==RAISED{BORDER}else{blend(c,ACCENT,0.35)});
            if grip.w>2 && size>2{fill(dc,Rect::new(grip.x+1,y+1,grip.w-2,size-2),c);}EndPaint(hwnd,&ps);return 0;},
        WM_LBUTTONDOWN|WM_MOUSEMOVE=>{
            if msg==WM_MOUSEMOVE&&GetCapture()!=hwnd{let mut track=TRACKMOUSEEVENT{cbSize:std::mem::size_of::<TRACKMOUSEEVENT>()as u32,dwFlags:TME_LEAVE,hwndTrack:hwnd,dwHoverTime:0};TrackMouseEvent(&mut track);InvalidateRect(hwnd,null(),0);return 0;}
            let mut r:RECT=std::mem::zeroed();GetClientRect(hwnd,&mut r);let(first,total,page)=log_metrics(log);let(y,size)=thumb(r.bottom,first,total,page);let pos=((l>>16)as i16)as i32;
            if msg==WM_LBUTTONDOWN{if total<=page{return 0;}
                if pos<y || pos>=y+size{
                    let lines=if pos<y{-page}else{page};
                    SendMessageW(log,EM_LINESCROLL,0,lines as isize);
                    InvalidateRect(hwnd,null(),0);return 0;
                }
                let offset=pos-y;SetWindowLongPtrW(hwnd,GWLP_USERDATA,(offset+1)as isize);SetCapture(hwnd);}
            let offset=(GetWindowLongPtrW(hwnd,GWLP_USERDATA)as i32-1).max(0);let track=(r.bottom-size).max(1);let target=((pos-offset).clamp(0,track)as i64*(total-page).max(0)as i64/track as i64)as i32;
            SendMessageW(log,EM_LINESCROLL,0,(target-first)as isize);InvalidateRect(hwnd,null(),0);return 0;
        },
        WM_MOUSELEAVE=>{InvalidateRect(hwnd,null(),0);return 0;},
        WM_LBUTTONUP=>{if GetCapture()==hwnd{ReleaseCapture();}InvalidateRect(hwnd,null(),0);return 0;},
        WM_CAPTURECHANGED=>{SetWindowLongPtrW(hwnd,GWLP_USERDATA,0);InvalidateRect(hwnd,null(),0);return 0;},
        WM_MOUSEWHEEL=>{SendMessageW(log,msg,w,l);InvalidateRect(hwnd,null(),0);return 0;},
        _=>{}
    }DefWindowProcW(hwnd,msg,w,l)
}
#[cfg(test)]mod scroll_tests{use super::*;
    #[test]fn open_folder_mark_has_tab_seam_and_flap(){
        let text:Vec<u16>="📂  MỞ THƯ MỤC".encode_utf16().collect();
        let (mark,label)=marked_caption(&text).unwrap();
        assert!(matches!(mark,ButtonMark::Folder));
        assert_eq!(String::from_utf16(label).unwrap(),"MỞ THƯ MỤC");
        assert!(folder_ink(3.0,2.5) && !folder_ink(10.0,2.5));
        assert!(!folder_ink(8.0,6.0) && folder_ink(8.0,9.0));
        assert!(folder_ink(15.0,7.0) && !folder_ink(15.0,13.0));
    }
    #[test]fn lock_silhouette_and_keyhole(){
        assert!(lock_ink(8.0,1.5) && lock_ink(4.5,6.0) && lock_ink(11.5,6.0));
        assert!(!lock_ink(8.0,4.0) && !lock_ink(8.0,10.5) && !lock_ink(8.0,13.0));
        assert!(lock_ink(5.0,11.0) && lock_ink(8.0,14.5));
    }
    #[test]fn log_track_has_symmetric_gutters(){
        for w in [15,19,23,30]{
            let g=log_grip(w,7,40);
            assert_eq!(g.x*2+g.w,w);assert_eq!((g.y,g.h),(7,40));
        }
        assert_eq!(log_grip(15,0,193).w,11);
    }
    #[test]fn thumb_bounds(){assert_eq!(thumb(193,0,1,10),(0,193));let(t,n)=thumb(193,90,100,10);assert_eq!(t+n,193);assert_eq!(thumb(3,5,10,1).1,3);}}
// A standard Win32 modal dialog with a FileLock palette and native controls.
// Dialog manager owns the modal loop, owner disabling and keyboard navigation.
// Confirmation semantics are identical to the replaced MessageBox calls.
const COPY_BACKUP:i32=303;
struct DialogState{backup:Option<Zeroizing<String>>,body:Zeroizing<Vec<u16>>,title:String,action:Option<String>,flags:u32,font:HFONT,brush:HBRUSH,initialized:bool,scroll_body:bool}
fn dialog_choices(flags:u32)->(&'static[(i32,&'static str)],i32){
    match flags&0xf{
        3=>(&[(IDYES,"Có"),(IDNO,"Không"),(IDCANCEL,"HỦY")],IDCANCEL),
        4=>(&[(IDYES,"OK"),(IDNO,"HỦY")],IDNO),
        _=>(&[(IDOK,"OK")],IDOK)
    }
}
unsafe extern "system" fn themed_dialog_proc(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->isize{
    if [WM_CTLCOLOREDIT,WM_CTLCOLORSTATIC,WM_CTLCOLORBTN,WM_CTLCOLORDLG].contains(&msg){return control_colors(w as HDC,l as HWND);}
    if msg==WM_INITDIALOG{
        let state=l as *mut DialogState;
        if state.is_null(){EndDialog(hwnd,-1);return 1;}
        SetWindowLongPtrW(hwnd,GWLP_USERDATA,l);
        let st=&mut *state;st.initialized=true;
        let sc=scale(hwnd);st.font=font(13,false,sc);st.brush=CreateSolidBrush(rgb(FIELD));
        if st.font.is_null()||st.brush.is_null(){EndDialog(hwnd,-1);return 1;}
        let top=if st.backup.is_some(){126}else{82};
        // Dialog layout: 470 px, height measured
        // from wrapped text. Keep scrollable body only for oversized messages.
        let dc=GetDC(hwnd);let old=SelectObject(dc,st.font);
        let mut measure=RECT{left:0,top:0,right:px(414,sc),bottom:0};
        DrawTextW(dc,st.body.as_ptr() as *mut u16,st.body.len().saturating_sub(1)as i32,&mut measure,DT_CALCRECT|DT_WORDBREAK|DT_NOPREFIX);
        SelectObject(dc,old);ReleaseDC(hwnd,dc);
        let mut window:RECT=std::mem::zeroed();let mut client:RECT=std::mem::zeroed();GetWindowRect(hwnd,&mut window);GetClientRect(hwnd,&mut client);
        let max_height=(GetSystemMetrics(SM_CYSCREEN)-px(100,sc)).max(px(190,sc));
        let natural=(px(top+80,sc)+measure.bottom).max(px(190,sc));
        st.scroll_body=natural>max_height;
        let ch=natural.min(max_height);let cw=px(470,sc);
        let ww=cw+window.right-window.left-client.right;let hh=ch+window.bottom-window.top-client.bottom;
        let mut parent:RECT=std::mem::zeroed();GetWindowRect(GetWindow(hwnd,GW_OWNER),&mut parent);
        SetWindowPos(hwnd,null_mut(),parent.left+(parent.right-parent.left-ww)/2,parent.top+(parent.bottom-parent.top-hh)/2,ww,hh,SWP_NOZORDER|SWP_NOACTIVATE);
        if st.scroll_body{
            let body_hwnd=CreateWindowExW(0,wide("EDIT").as_ptr(),st.body.as_ptr(),WS_CHILD|WS_VISIBLE|WS_TABSTOP|WS_VSCROLL|ES_MULTILINE as u32|ES_READONLY as u32|ES_AUTOVSCROLL as u32,px(28,sc),px(top,sc),px(414,sc),(ch-px(top+80,sc)).max(px(30,sc)),hwnd,302usize as HMENU,GetModuleHandleW(null()),null());
            if body_hwnd.is_null(){EndDialog(hwnd,-1);return 1;}SendMessageW(body_hwnd,WM_SETFONT,st.font as usize,1);
        }
        let (choices,safe)=dialog_choices(st.flags);
        if let Some(code)=st.backup.as_ref(){
            let value=Zeroizing::new(wide(code.as_str()));
            let field=CreateWindowExW(0,wide("EDIT").as_ptr(),value.as_ptr(),WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_READONLY as u32|ES_AUTOHSCROLL as u32,px(28,sc),px(86,sc),px(298,sc),px(22,sc),hwnd,304usize as HMENU,GetModuleHandleW(null()),null());
            let copy=child(hwnd,"BUTTON","Sao chép",WS_TABSTOP|BS_OWNERDRAW as u32,COPY_BACKUP);
            if field.is_null()||copy.is_null(){EndDialog(hwnd,-1);return 1;}
            SendMessageW(field,WM_SETFONT,st.font as usize,1);
            init_canvas_button(copy);SendMessageW(copy,WM_SETFONT,st.font as usize,1);
            MoveWindow(copy,px(334,sc),px(78,sc),px(108,sc),px(34,sc),1);
        }
        let mut safe_handle=null_mut();
        for (idx,&(id,label)) in choices.iter().enumerate(){
            let (x,width)=match choices.len(){1=>(366,74),2=>if idx==0{(218,124)}else{(352,88)},_=>(116+idx as i32*108,98)};
            let label=if id==IDYES&&choices.len()==2{
                if let Some(action)=st.action.as_deref(){action}else if st.title.starts_with("Xóa mật khẩu"){"XÓA"}else if st.title.starts_with("Dọn cache"){"DỌN CACHE"}else{"OK"}
            }else{label};
            let h=child(hwnd,"BUTTON",label,WS_TABSTOP|BS_OWNERDRAW as u32,id);
            if h.is_null(){EndDialog(hwnd,-1);return 1;}
            init_canvas_button(h);SendMessageW(h,WM_SETFONT,st.font as usize,1);MoveWindow(h,px(x,sc),ch-px(56,sc),px(width,sc),px(36,sc),1);
            if id==safe{safe_handle=h;}
        }
        // Enter with no explicitly focused affirmative control must never
        // approve a destructive operation. Escape/window close cancel.
        SendMessageW(hwnd,WM_USER+1,safe as usize,0);
        SetFocus(safe_handle);return 0;
    }
    let ptr=GetWindowLongPtrW(hwnd,GWLP_USERDATA) as *mut DialogState;
    if ptr.is_null(){return 0;}
    let st=&*ptr;
    match msg{
        WM_ERASEBKGND=>return 1,
        WM_PAINT=>{
            let mut ps:PAINTSTRUCT=std::mem::zeroed();let dc=BeginPaint(hwnd,&mut ps);let sc=scale(hwnd);let mut r:RECT=std::mem::zeroed();GetClientRect(hwnd,&mut r);
            for y in 0..r.bottom.max(1){fill(dc,Rect::new(0,y,r.right,1),blend(0x102033,0x09111D,y as f32/r.bottom.max(1)as f32));}
            for (n,c) in [(8,BORDER),(16,0x355B85)]{let i=px(n,sc);let ww=r.right-2*i;let hh=r.bottom-2*i;for b in [Rect::new(i,i,ww,1),Rect::new(i,i+hh-1,ww,1),Rect::new(i,i,1,hh),Rect::new(i+ww-1,i,1,hh)]{fill(dc,b,c);}}
            let confirm=st.flags&0xf!=0;let tone=if confirm||st.flags&0xf0==MB_ICONWARNING{ORANGE}else if st.flags&0xf0==MB_ICONERROR{RED}else if st.title.starts_with("Dọn cache hoàn tất"){GREEN}else{ACCENT};
            let br=CreateSolidBrush(rgb(tone));let pen=CreatePen(PS_SOLID,1,rgb(blend(tone,WHITE,0.2)));let ob=SelectObject(dc,br);let op=SelectObject(dc,pen);Ellipse(dc,px(28,sc),px(34,sc),px(56,sc),px(62,sc));SelectObject(dc,op);SelectObject(dc,ob);DeleteObject(pen);DeleteObject(br);
            let f=font(20,true,sc);draw_label(dc,Rect::new(px(72,sc),px(30,sc),px(370,sc),px(50,sc)),&st.title,f,WHITE);
            let mark=if confirm{"?"}else if tone==ORANGE{"!"}else if tone==GREEN{"✓"}else{"×"};
            let old=SelectObject(dc,f);SetBkMode(dc,TRANSPARENT as i32);SetTextColor(dc,rgb(if tone==RED||tone==ACCENT{WHITE}else{BG}));let mut mr=RECT{left:px(28,sc),top:px(34,sc),right:px(56,sc),bottom:px(62,sc)};let text=wide(mark);DrawTextW(dc,text.as_ptr()as *mut u16,1,&mut mr,DT_CENTER|DT_VCENTER|DT_SINGLELINE|DT_NOPREFIX);SelectObject(dc,old);DeleteObject(f);
            let top=if st.backup.is_some(){126}else{82};
            if !st.scroll_body{draw_label(dc,Rect::new(px(28,sc),px(top,sc),px(414,sc),r.bottom-px(top+80,sc)),&Zeroizing::new(String::from_utf16_lossy(&st.body[..st.body.len().saturating_sub(1)])),st.font,MUTED);}
            EndPaint(hwnd,&ps);return 1;
        },
        WM_CTLCOLORDLG=>return st.brush as isize,
        WM_CTLCOLORSTATIC|WM_CTLCOLOREDIT|WM_CTLCOLORBTN=>{
            let dc=w as HDC;SetBkColor(dc,rgb(FIELD));SetTextColor(dc,rgb(if GetDlgCtrlID(l as HWND)==301{ORANGE}else{WHITE}));return st.brush as isize;
        },
        WM_DRAWITEM if l!=0=>{
            let d=&*(l as *const DRAWITEMSTRUCT);if d.CtlType!=ODT_BUTTON{return 0;}
            let color=if d.CtlID as i32==IDYES{ORANGE}else if d.CtlID as i32==IDOK||d.CtlID as i32==COPY_BACKUP{ACCENT}else{RAISED};
            let hot=if color==ORANGE{ORANGE_HOVER}else if color==ACCENT{ACCENT_HOVER}else{BORDER};
            draw_canvas_button(d,color,hot,if color==RAISED{WHITE}else{BG});return 1;
        },
        WM_COMMAND=>{
            let id=(w&0xffff)as i32;
            if id==COPY_BACKUP{
                let button=GetDlgItem(hwnd,COPY_BACKUP);
                if !button.is_null()&&l as HWND==button&&((w>>16)&0xffff)==BN_CLICKED as usize{
                    if let Some(code)=st.backup.as_ref(){
                        let ok=copy_backup_code(hwnd,code.as_str());
                        set_text(button,if ok{"Đã sao chép"}else{"Thử lại"});
                        InvalidateRect(button,null(),0);
                    }
                }
                return 1;
            }
            let (choices,safe)=dialog_choices(st.flags);
            if id==IDCANCEL{EndDialog(hwnd,safe as isize);return 1;}
            if choices.iter().any(|(i,_)|*i==id){
                // For Yes, accept only a button notification or keyboard
                // activation of that button, not an unrelated default IDOK.
                if id==IDYES&&l!=0&&GetDlgCtrlID(l as HWND)==IDYES&&((w>>16)&0xffff)==BN_CLICKED as usize{
                    EndDialog(hwnd,IDYES as isize);return 1;
                }
                if id!=IDYES{EndDialog(hwnd,id as isize);return 1;}
            }
            return 0;
        },
        WM_CLOSE=>{let (_,safe)=dialog_choices(st.flags);EndDialog(hwnd,safe as isize);return 1;},
        _=>{}
    }
    0
}
unsafe fn themed_message(owner:HWND,body:*const u16,title:*const u16,flags:u32)->i32{
    themed_message_action(owner,body,title,flags,None)
}
unsafe fn themed_message_action(owner:HWND,body:*const u16,title:*const u16,flags:u32,action:Option<&str>)->i32{
    themed_message_with_code(owner,body,title,flags,action,None)
}
unsafe fn themed_message_with_code(owner:HWND,body:*const u16,title:*const u16,flags:u32,action:Option<&str>,backup:Option<&str>)->i32{
    let (_,safe)=dialog_choices(flags);
    if MODAL.with(|m|m.replace(true)){return safe;}
    struct ModalReset;
    impl Drop for ModalReset{fn drop(&mut self){MODAL.with(|m|m.set(false));}}
    let _reset=ModalReset;
    // Only internally generated, NUL-terminated strings are accepted.
    unsafe fn copy_wide(p:*const u16)->Vec<u16>{
        if p.is_null(){return vec![0];}
        let mut n=0usize;while *p.add(n)!=0{n+=1;}std::slice::from_raw_parts(p,n+1).to_vec()
    }
    let title_text=copy_wide(title);let mut st=DialogState{backup:backup.map(|code|Zeroizing::new(code.to_owned())),body:Zeroizing::new(copy_wide(body)),title:String::from_utf16_lossy(&title_text[..title_text.len().saturating_sub(1)]),action:action.map(str::to_owned),flags,font:null_mut(),brush:null_mut(),initialized:false,scroll_body:false};
    let title_words=wide("FileLock");
    // Standard DLGTEMPLATE: DWORD style/exstyle, WORD item count,
    // signed DLU geometry, no menu, default dialog class, title string.
    // The backing u32 allocation guarantees DWORD alignment.
    let style=WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_MODALFRAME as u32|DS_CENTER as u32|WS_CLIPCHILDREN;
    let mut words=vec![style as u16,(style>>16)as u16,0,0,0,0,0,250,150,0,0];
    words.extend_from_slice(&title_words);
    let aligned:Vec<u32>=words.chunks(2).map(|p|p[0]as u32|((p.get(1).copied().unwrap_or(0)as u32)<<16)).collect();
    let result=DialogBoxIndirectParamW(GetModuleHandleW(null()),aligned.as_ptr().cast(),owner,Some(themed_dialog_proc),(&mut st as *mut DialogState)as isize);
    if !st.font.is_null(){DeleteObject(st.font);}if !st.brush.is_null(){DeleteObject(st.brush);}
    if result==-1&&!st.initialized&&action.is_none(){return MessageBoxW(owner,body,title,flags);}
    let (choices,safe)=dialog_choices(flags);
    let result=result as i32;
    if choices.iter().any(|(id,_)|*id==result){result}else{safe}
}

// Password dialogs follow the shared layout dimensions, labels and
// password entry flow. Plaintext stays in zeroizing buffers; cancel and
// successful submit clear the native edit contents and undo history.
#[derive(Clone,Copy)]
enum PasswordMode{Create,Unlock,Change,ConfirmCode,Recover}
impl PasswordMode{
    fn geometry(self)->(i32,i32){match self{Self::Create=>(456,268),Self::ConfirmCode|Self::Recover=>(500,240),Self::Unlock=>(456,220),Self::Change=>(480,412)}}
    fn title(self)->&'static str{match self{Self::Create=>"Tạo mật khẩu mới",Self::ConfirmCode=>"Xác nhận mã dự phòng",Self::Recover=>"Quên mật khẩu",Self::Unlock=>"Mở khóa FileLock",Self::Change=>"ĐỔI MẬT KHẨU"}}
    fn body(self)->&'static str{match self{Self::Create=>"Thiết lập mật khẩu cho thư mục này. Mật khẩu sẽ được lưu lại để những lần khóa sau không cần nhập lại.",Self::ConfirmCode=>"Nhập lại mã vừa lưu. Chọn Hủy để dừng thao tác.",Self::Recover=>"Nhập mã dự phòng đã lưu để điền lại mật khẩu ở dạng ẩn.",Self::Unlock=>"Nhập mật khẩu để giải mã và khôi phục thư mục.",Self::Change=>"Mật khẩu mới sẽ được dùng cho lần khóa tiếp theo."}}
    fn fields(self)->&'static[(&'static str,i32)]{match self{Self::Create=>&[("Mật khẩu mới",98),("Nhập lại mật khẩu",150)],Self::Recover|Self::ConfirmCode=>&[("Mã dự phòng (32 ký tự, có thể bỏ dấu gạch nối)",104)],Self::Unlock=>&[("Mật khẩu",104)],Self::Change=>&[("Mật khẩu hiện tại",106),("Mật khẩu mới (ít nhất 8 ký tự)",176),("Nhập lại mật khẩu mới",246)]}}
}
struct PasswordState{mode:PasswordMode,entries:Vec<HWND>,font:HFONT,brush:HBRUSH,visible:bool,error:String,result:Option<Vec<Zeroizing<Vec<u8>>>>}
unsafe fn clear_password_entries(st:&PasswordState){
    for &h in &st.entries{set_text(h,"");SendMessageW(h,EM_EMPTYUNDOBUFFER,0,0);}
}
unsafe fn password_dialog_proc_inner(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->isize{
    if [WM_CTLCOLOREDIT,WM_CTLCOLORSTATIC,WM_CTLCOLORBTN,WM_CTLCOLORDLG].contains(&msg){return control_colors(w as HDC,l as HWND);}
    if msg==WM_COMMAND&&(401..=403).contains(&((w&0xffff)as i32)){if ((w>>16)&0xffff)==EN_SETFOCUS as usize||((w>>16)&0xffff)==EN_KILLFOCUS as usize{invalidate_canvas(hwnd);}return 0;}
    if msg==WM_INITDIALOG{
        let ptr=l as *mut PasswordState;if ptr.is_null(){EndDialog(hwnd,0);return 1;}
        SetWindowLongPtrW(hwnd,GWLP_USERDATA,l);let st=&mut *ptr;
        let sc=scale(hwnd);let (width,height)=st.mode.geometry();
        let mut window:RECT=std::mem::zeroed();let mut client:RECT=std::mem::zeroed();GetWindowRect(hwnd,&mut window);GetClientRect(hwnd,&mut client);
        let ww=px(width,sc)+window.right-window.left-client.right;let hh=px(height,sc)+window.bottom-window.top-client.bottom;
        let mut parent:RECT=std::mem::zeroed();GetWindowRect(GetWindow(hwnd,GW_OWNER),&mut parent);
        SetWindowPos(hwnd,null_mut(),parent.left+(parent.right-parent.left-ww)/2,parent.top+(parent.bottom-parent.top-hh)/2,ww,hh,SWP_NOZORDER|SWP_NOACTIVATE);
        st.font=font(13,false,sc);st.brush=CreateSolidBrush(rgb(FIELD));
        if st.font.is_null()||st.brush.is_null(){EndDialog(hwnd,0);return 1;}
        let dark=1i32;let _=DwmSetWindowAttribute(hwnd,20,(&dark as *const i32).cast(),4);
        let bg=rgb(BACK.0);let _=DwmSetWindowAttribute(hwnd,35,(&bg as *const u32).cast(),4);
        let change=matches!(st.mode,PasswordMode::Change);
        let entry_width=if change{width-52}else{width-124};
        for (idx,(_,y)) in st.mode.fields().iter().enumerate(){
            let h=child(hwnd,"EDIT","",WS_TABSTOP|ES_PASSWORD as u32|ES_AUTOHSCROLL as u32,401+idx as i32);
            if h.is_null(){EndDialog(hwnd,0);return 1;}
            SendMessageW(h,WM_SETFONT,st.font as usize,0);SendMessageW(h,EM_SETLIMITTEXT,1024,0);set_password_visibility(h,false);init_flat_edit(h,true);
            let outer=scaled_rect(Rect::new(if change{26}else{28},*y,entry_width,if change{36}else{38}),sc,0);
            let inner=centered_edit_rect(h,outer);MoveWindow(h,inner.x,inner.y,inner.w,inner.h,1);st.entries.push(h);
        }
        let (tx,ty,tw)=if change{(26,height-62,78)}else{(width-88,st.mode.fields()[0].1,52)};
        let buttons=[(404,"HIỆN",tx,ty,tw),(IDOK,if change{"ĐỔI MẬT KHẨU"}else{"OK"},if change{200}else{width-180},if change{height-62}else{height-56},if change{158}else{70}),(IDCANCEL,"HỦY",if change{368}else{width-98},if change{height-62}else{height-56},if change{86}else{70})];
        for (id,title,x,y,bw) in buttons{
            let h=child(hwnd,"BUTTON",title,WS_TABSTOP|BS_OWNERDRAW as u32,id);if h.is_null(){EndDialog(hwnd,0);return 1;}
            init_canvas_button(h);SendMessageW(h,WM_SETFONT,st.font as usize,0);MoveWindow(h,px(x,sc),px(y,sc),px(bw,sc),px(36,sc),1);
        }
        SendMessageW(hwnd,WM_USER+1,IDOK as usize,0);SetFocus(st.entries[0]);return 0;
    }
    let ptr=GetWindowLongPtrW(hwnd,GWLP_USERDATA) as *mut PasswordState;if ptr.is_null(){return 0;}let st=&mut *ptr;
    match msg{
        WM_PAINT=>{
            let mut ps:PAINTSTRUCT=std::mem::zeroed();let dc=BeginPaint(hwnd,&mut ps);
            let sc=scale(hwnd);let (width,height)=st.mode.geometry();
            for y in 0..px(height,sc).max(1){fill(dc,Rect::new(0,y,px(width,sc),1),blend(0x102033,0x09111D,y as f32/px(height,sc).max(1)as f32));}
            for (inset,color) in [(8,BORDER),(16,0x355B85)]{if inset==16&&matches!(st.mode,PasswordMode::Change){continue;}
                let i=px(inset,sc);let ww=px(width,sc)-2*i;let hh=px(height,sc)-2*i;
                for r in [Rect::new(i,i,ww,1),Rect::new(i,i+hh-1,ww,1),Rect::new(i,i,1,hh),Rect::new(i+ww-1,i,1,hh)]{fill(dc,r,color);}
            }
            let title=font(20,true,sc);
            let change=matches!(st.mode,PasswordMode::Change);let left=if change{26}else{28};draw_label(dc,Rect::new(px(left,sc),px(if change{24}else{22},sc),px(width-2*left,sc),px(30,sc)),st.mode.title(),title,WHITE);DeleteObject(title);
            draw_label(dc,Rect::new(px(left,sc),px(if change{58}else{50},sc),px(width-2*left,sc),px(48,sc)),st.mode.body(),st.font,MUTED);
            for &(label,y) in st.mode.fields(){let ly=if change{y-22}else if matches!(st.mode,PasswordMode::Unlock|PasswordMode::Recover|PasswordMode::ConfirmCode){82}else{y-16};draw_label(dc,Rect::new(px(left,sc),px(ly,sc),px(width-2*left,sc),px(20,sc)),label,st.font,SOFT);}
            let entry_width=if change{width-52}else{width-124};
            for (idx,&(_,y)) in st.mode.fields().iter().enumerate(){if let Some(&h)=st.entries.get(idx){draw_edit_box(dc,scaled_rect(Rect::new(left,y,entry_width,if change{36}else{38}),sc,0),h,sc);}}
            let ey=match st.mode{PasswordMode::Create=>202,PasswordMode::Unlock|PasswordMode::Recover|PasswordMode::ConfirmCode=>154,PasswordMode::Change=>296};
            draw_label(dc,Rect::new(px(28,sc),px(ey,sc),px(width-56,sc),px(40,sc)),&st.error,st.font,RED);
            EndPaint(hwnd,&ps);return 1;
        },
        WM_CTLCOLORDLG=>return st.brush as isize,
        WM_CTLCOLOREDIT|WM_CTLCOLORSTATIC|WM_CTLCOLORBTN=>{let dc=w as HDC;SetBkColor(dc,rgb(FIELD));SetTextColor(dc,rgb(WHITE));return st.brush as isize;},
        WM_DRAWITEM if l!=0=>{
            let d=&*(l as *const DRAWITEMSTRUCT);if d.CtlType!=ODT_BUTTON{return 0;}
            let base=if d.CtlID as i32==IDOK{ACCENT}else{RAISED};
            draw_canvas_button(d,base,if base==ACCENT{ACCENT_HOVER}else{BORDER},if base==ACCENT{BG}else{WHITE});return 1;
        },
        WM_LBUTTONDOWN=>{
            let sc=scale(hwnd);let (width,_)=st.mode.geometry();let change=matches!(st.mode,PasswordMode::Change);
            let x=(l as i16)as i32;let y=((l>>16)as i16)as i32;
            let entry_width=if change{width-52}else{width-124};
            let target=st.mode.fields().iter().enumerate().find_map(|(i,&(_,ey))|{
                let r=scaled_rect(Rect::new(if change{26}else{28},ey,entry_width,if change{36}else{38}),sc,0);
                if rect_contains(r,x,y){st.entries.get(i).copied()}else{None}
            });
            if let Some(h)=target{focus_edit_padding(hwnd,h,l);return 1;}
        },
        WM_COMMAND=>{
            let id=(w&0xffff)as i32;
            if id==404{st.visible=!st.visible;for &h in &st.entries{set_password_visibility(h,st.visible);}set_text(GetDlgItem(hwnd,404),if st.visible{"ẨN"}else{"HIỆN"});return 1;}
            if id==IDCANCEL{clear_password_entries(st);EndDialog(hwnd,0);return 1;}
            if id==IDOK{
                let mut values=Vec::new();
                for &h in &st.entries{
                    let raw=Zeroizing::new(get_text(h));
                    match String::from_utf16(&raw){Ok(p)=>values.push(Zeroizing::new(p.into_bytes())),Err(_)=>{st.error="Mật khẩu Unicode không hợp lệ.".into();InvalidateRect(hwnd,null(),0);return 1;}}
                }
                let n=values.len();
                let new_idx=if matches!(st.mode,PasswordMode::Change){1}else{0};
                let valid_len=std::str::from_utf8(&values[new_idx]).map(|s|s.chars().count()).unwrap_or(0);
                let failure=if matches!(st.mode,PasswordMode::Recover|PasswordMode::ConfirmCode)&&password_store::BackupCode::parse(&values[0]).is_none(){Some(("Mã gồm 32 ký tự 0–9 và A–F.",0))}
                    else if values[0].is_empty(){Some((if n==3{"Hãy nhập mật khẩu hiện tại."}else{"Hãy nhập mật khẩu."},0))}
                    else if n>1&&valid_len<8{Some((if n==3{"Mật khẩu mới phải có ít nhất 8 ký tự."}else{"Mật khẩu phải có ít nhất 8 ký tự."},new_idx))}
                    else if n>1&&values[new_idx].as_slice()!=values[n-1].as_slice(){Some((if n==3{"Hai mật khẩu mới không khớp."}else{"Hai mật khẩu không khớp."},n-1))}
                    else if n==3&&values[0].as_slice()==values[1].as_slice(){Some(("Mật khẩu mới phải khác mật khẩu hiện tại.",1))}
                    else{None};
                if let Some((message,index))=failure{st.error=message.into();SetFocus(st.entries[index]);InvalidateRect(hwnd,null(),0);return 1;}
                clear_password_entries(st);st.result=Some(values);EndDialog(hwnd,1);return 1;
            }
        },
        WM_CLOSE=>{clear_password_entries(st);EndDialog(hwnd,0);return 1;},
        _=>{}
    }0
}
unsafe extern "system" fn password_dialog_proc(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->isize{password_dialog_proc_inner(hwnd,msg,w,l)}
unsafe fn password_dialog(owner:HWND,mode:PasswordMode)->Option<Vec<Zeroizing<Vec<u8>>>>{
    if MODAL.with(|m|m.replace(true)){return None;}
    struct Reset;impl Drop for Reset{fn drop(&mut self){MODAL.with(|m|m.set(false));}}let _reset=Reset;
    let mut st=PasswordState{mode,entries:vec![],font:null_mut(),brush:null_mut(),visible:false,error:String::new(),result:None};
    let style=WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_MODALFRAME as u32|DS_CENTER as u32|WS_CLIPCHILDREN;
    let mut words=vec![style as u16,(style>>16)as u16,0,0,0,0,0,250,150,0,0];words.extend(wide("FileLock"));
    let aligned:Vec<u32>=words.chunks(2).map(|p|p[0]as u32|((p.get(1).copied().unwrap_or(0)as u32)<<16)).collect();
    let r=DialogBoxIndirectParamW(GetModuleHandleW(null()),aligned.as_ptr().cast(),owner,Some(password_dialog_proc),(&mut st as *mut PasswordState)as isize);
    if !st.font.is_null(){DeleteObject(st.font);}if !st.brush.is_null(){DeleteObject(st.brush);}
    if r==1{st.result.take()}else{None}
}

// Modern Windows Shell browser. Both file and directory actions start
// at This PC rather than remembering an unrelated previous dialog.
#[derive(Clone,Copy)]
enum PickKind{Folder,Archive,Chrome,Combined}
unsafe fn pick_native(owner:HWND,kind:PickKind)->windows::core::Result<Option<PathBuf>>{
    use windows::{core::{w,Error,HRESULT},Win32::{
        Foundation::HWND as NativeHwnd,
        System::Com::{CoCreateInstance,CLSCTX_INPROC_SERVER},
        UI::Shell::{IFileOpenDialog,IShellItem,FileOpenDialog,FOLDERID_ComputerFolder,SHGetKnownFolderItem,KNOWN_FOLDER_FLAG,SIGDN_FILESYSPATH,
            FOS_FORCEFILESYSTEM,FOS_PATHMUSTEXIST,FOS_FILEMUSTEXIST,FOS_PICKFOLDERS,FOS_NOCHANGEDIR,FOS_DONTADDTORECENT,
            Common::COMDLG_FILTERSPEC}
    }};
    let dialog:IFileOpenDialog=CoCreateInstance(&FileOpenDialog,None,CLSCTX_INPROC_SERVER)?;
    let options=dialog.GetOptions()?|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST|FOS_NOCHANGEDIR|FOS_DONTADDTORECENT;
    match kind{
        PickKind::Folder=>{
            dialog.SetOptions(options|FOS_PICKFOLDERS)?;
            dialog.SetTitle(w!("FileLock — Chọn thư mục"))?;
            dialog.SetOkButtonLabel(w!("Chọn thư mục"))?;
        }
        PickKind::Archive|PickKind::Combined=>{
            dialog.SetOptions(options|FOS_FILEMUSTEXIST)?;
            dialog.SetFileTypes(&[COMDLG_FILTERSPEC{pszName:w!("FileLock (*.lock)"),pszSpec:w!("*.lock")}])?;
            dialog.SetTitle(if matches!(kind,PickKind::Combined){w!("FileLock — Chọn thư mục hoặc tệp .lock")}else{w!("FileLock — Chọn tệp .lock")})?;
            dialog.SetOkButtonLabel(w!("Chọn tệp .lock"))?;
        }
        PickKind::Chrome=>{
            dialog.SetOptions(options|FOS_FILEMUSTEXIST)?;
            dialog.SetFileTypes(&[COMDLG_FILTERSPEC{pszName:w!("Google Chrome (chrome.exe)"),pszSpec:w!("chrome.exe")}])?;
            dialog.SetTitle(w!("FileLock — Chọn ứng dụng Chrome"))?;
        }
    }
    let computer:IShellItem=SHGetKnownFolderItem(&FOLDERID_ComputerFolder,KNOWN_FOLDER_FLAG(0),None)?;
    dialog.SetFolder(&computer)?;
    if matches!(kind,PickKind::Combined){return combined_picker(owner,&dialog);}
    if let Err(e)=dialog.Show(Some(NativeHwnd(owner))){
        if e.code()==HRESULT(0x800704c7u32 as i32){return Ok(None);}
        return Err(e);
    }
    let item=dialog.GetResult()?;
    let raw=item.GetDisplayName(SIGDN_FILESYSPATH)?;
    if raw.0.is_null(){return Err(Error::from_hresult(HRESULT(0x80004005u32 as i32)));}
    let path=PathBuf::from(OsString::from_wide(raw.as_wide()));
    CoTaskMemFree(raw.0.cast());
    let valid=path.is_absolute()&&match kind{
        PickKind::Folder=>path.is_dir(),
        PickKind::Archive|PickKind::Combined=>path.is_file()&&path.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")),
        PickKind::Chrome=>path.is_file()&&path.file_name().is_some_and(|x|x.eq_ignore_ascii_case("chrome.exe"))
    };
    if !valid{return Err(Error::from_hresult(HRESULT(0x80070057u32 as i32)));}
    Ok(Some(path))
}
// The folder picker uses IFileDialogCustomize.AddPushButton and the
// IFileDialogEvents/IFileDialogControlEvents callback pair. Reproduce it
// using typed COM interfaces rather than handwritten vtable pointers.
mod combined_browse {
    // Import only the raw Win32 functions/types needed here. Shell COM
    // enums must come from windows, not the raw windows-sys aliases.
    use super::{HWND,OsString,OsStringExt,PathBuf,RefCell,CoTaskMemFree,MessageBoxW,GetActiveWindow,MB_OK,MB_ICONWARNING,wide};
    use std::rc::Rc;
    use windows_core::{implement,Interface,Ref,Result,Error,HRESULT,w,BOOL};
    use windows::Win32::UI::Shell::{
        IFileOpenDialog,IFileDialog,IFileDialogCustomize,IShellItem,
        IFileDialogEvents,IFileDialogEvents_Impl,IFileDialogControlEvents,IFileDialogControlEvents_Impl,
        SIGDN_FILESYSPATH,FDE_SHAREVIOLATION_RESPONSE,FDESVR_DEFAULT,FDE_OVERWRITE_RESPONSE,FDEOR_DEFAULT
    };
    const FOLDER_BUTTON:u32=1001;
    fn invalid()->Error{Error::from_hresult(HRESULT(0x80070057u32 as i32))}
    unsafe fn item_path(item:&IShellItem)->Result<PathBuf>{
        let raw=item.GetDisplayName(SIGDN_FILESYSPATH)?;
        if raw.0.is_null(){return Err(invalid());}
        let p=PathBuf::from(OsString::from_wide(raw.as_wide()));
        CoTaskMemFree(raw.0.cast());Ok(p)
    }
    fn validate(p:PathBuf,dir:bool)->Result<PathBuf>{
        use std::os::windows::fs::MetadataExt;
        let meta=std::fs::symlink_metadata(&p).map_err(|_|invalid())?;
        let extension=p.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"));
        if !p.is_absolute()||p.file_name().is_none()||meta.file_attributes()&0x400!=0||
            if dir{!meta.is_dir()||extension}else{!meta.is_file()||!extension||p.with_extension("").extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))}{
            return Err(invalid());
        }Ok(p)
    }
    #[implement(IFileDialogEvents,IFileDialogControlEvents)]
    struct Events{dialog:IFileOpenDialog,chosen:Rc<RefCell<Option<PathBuf>>>}
    impl IFileDialogEvents_Impl for Events_Impl{
        fn OnFileOk(&self,pfd:Ref<'_,IFileDialog>)->Result<()>{
            let valid=unsafe{pfd.as_ref().ok_or_else(invalid).and_then(|d|d.GetResult()).and_then(|item|item_path(&item)).and_then(|p|validate(p,false))};
            match valid{Ok(_)=>Ok(()),Err(_)=>{unsafe{MessageBoxW(GetActiveWindow(),wide("Hãy chọn một tệp .lock hợp lệ.").as_ptr(),wide("FileLock").as_ptr(),MB_OK|MB_ICONWARNING);}Err(Error::from_hresult(HRESULT(1)))}}
        }
        fn OnFolderChanging(&self,_:Ref<'_,IFileDialog>,_:Ref<'_,IShellItem>)->Result<()>{Ok(())}
        fn OnFolderChange(&self,_:Ref<'_,IFileDialog>)->Result<()>{Ok(())}
        fn OnSelectionChange(&self,_:Ref<'_,IFileDialog>)->Result<()>{Ok(())}
        fn OnShareViolation(&self,_:Ref<'_,IFileDialog>,_:Ref<'_,IShellItem>)->Result<FDE_SHAREVIOLATION_RESPONSE>{Ok(FDESVR_DEFAULT)}
        fn OnTypeChange(&self,_:Ref<'_,IFileDialog>)->Result<()>{Ok(())}
        fn OnOverwrite(&self,_:Ref<'_,IFileDialog>,_:Ref<'_,IShellItem>)->Result<FDE_OVERWRITE_RESPONSE>{Ok(FDEOR_DEFAULT)}
    }
    impl IFileDialogControlEvents_Impl for Events_Impl{
        fn OnItemSelected(&self,_:Ref<'_,IFileDialogCustomize>,_:u32,_:u32)->Result<()>{Ok(())}
        fn OnCheckButtonToggled(&self,_:Ref<'_,IFileDialogCustomize>,_:u32,_:BOOL)->Result<()>{Ok(())}
        fn OnControlActivating(&self,_:Ref<'_,IFileDialogCustomize>,_:u32)->Result<()>{Ok(())}
        fn OnButtonClicked(&self,_:Ref<'_,IFileDialogCustomize>,id:u32)->Result<()>{
            if id!=FOLDER_BUTTON{return Ok(());}
            let chosen=unsafe{
                self.dialog.GetCurrentSelection().and_then(|i|item_path(&i)).ok().filter(|p|p.is_dir())
                    .map(Ok).unwrap_or_else(||self.dialog.GetFolder().and_then(|i|item_path(&i)))
                    .and_then(|p|validate(p,true))
            };
            match chosen{
                Ok(p)=>{
                    *self.chosen.borrow_mut()=Some(p);
                    if let Err(e)=unsafe{self.dialog.Close(HRESULT(0))}{self.chosen.borrow_mut().take();return Err(e);}
                },
                Err(_)=>unsafe{MessageBoxW(GetActiveWindow(),wide("Hãy chọn một thư mục hợp lệ trên ổ đĩa.").as_ptr(),wide("FileLock").as_ptr(),MB_OK|MB_ICONWARNING);}
            }
            Ok(())
        }
    }
    pub(super) unsafe fn pick(owner:HWND,dialog:&IFileOpenDialog)->Result<Option<PathBuf>>{
        let customize:IFileDialogCustomize=dialog.cast()?;
        customize.AddPushButton(FOLDER_BUTTON,w!("Chọn thư mục"))?;
        let selected=Rc::new(RefCell::new(None));
        let events:IFileDialogEvents=Events{dialog:dialog.clone(),chosen:selected.clone()}.into();
        let cookie=dialog.Advise(&events)?;
        let result=dialog.Show(Some(windows::Win32::Foundation::HWND(owner)));
        // Always unadvise; the event object contains a cloned dialog.
        let detached=dialog.Unadvise(cookie);
        detached?;
        if let Err(e)=result{if e.code()==HRESULT(0x800704c7u32 as i32){return Ok(None);}return Err(e);}
        if let Some(p)=selected.borrow_mut().take(){return Ok(Some(p));}
        Ok(Some(validate(item_path(&dialog.GetResult()?)?,false)?))
    }
}
unsafe fn combined_picker(owner:HWND,dialog:&windows::Win32::UI::Shell::IFileOpenDialog)->windows::core::Result<Option<PathBuf>>{
    combined_browse::pick(owner,dialog)
}
fn app_mut<T>(f:impl FnOnce(&mut App)->T)->Option<T>{APP.with(|a|{let mut b=a.try_borrow_mut().ok()?;b.as_mut().map(f)})}
unsafe fn command(hwnd:HWND,id:i32){
    if !app_mut(|a|!a.busy&&!MODAL.with(|m|m.get())&&a.button(id).map_or(true,|b|b.enabled)).unwrap_or(false){return;}
    if [BROWSE,BROWSE_ARCHIVE,BROWSE_PROFILE,BROWSE_CHROME].contains(&id){if app_mut(|a|a.busy).unwrap_or(true){return;}let kind=match id{BROWSE=>PickKind::Combined,BROWSE_PROFILE=>PickKind::Folder,BROWSE_ARCHIVE=>PickKind::Archive,_=>PickKind::Chrome};let picked=match pick_native(hwnd,kind){Ok(v)=>v,Err(e)=>{app_mut(|a|a.log(&format!("Không mở được hộp thoại hoặc đường dẫn không hợp lệ: {e}")));return;}};if let Some(path)=picked{app_mut(|a|{let field=match id{BROWSE|BROWSE_ARCHIVE=>ID_FOLDER,BROWSE_PROFILE=>ID_PROFILE,_=>ID_CHROME};let wide:Vec<u16>=std::os::windows::ffi::OsStrExt::encode_wide(path.as_os_str()).chain(Some(0)).collect();SetWindowTextW(a.control(field),wide.as_ptr());if field==ID_FOLDER{set_text(a.control(ID_PW),"");SendMessageW(a.control(ID_PW),EM_EMPTYUNDOBUFFER,0,0);a.show_pw=false;set_password_visibility(a.control(ID_PW),false);a.button_text(SHOW,"HIỆN");}a.refresh();if field==ID_FOLDER{a.reattach_protection();}});}return;}
    app_mut(|a|match id{AUTO=>{if !a.busy&&FINALIZE{AUTO_CHECKED.with(|c|c.set(!c.get()));invalidate_canvas(hwnd);}},REFRESH=>{a.refresh();a.reattach_protection();},CLEAR=>{a.logs.clear();set_text(a.control(ID_LOG),"");InvalidateRect(hwnd,null(),0);},SHOW=>{a.show_pw=!a.show_pw;set_password_visibility(a.control(ID_PW),a.show_pw);a.button_text(SHOW,if a.show_pw{"ẨN"}else{"HIỆN"});},RECOVER_PASSWORD=>a.recover_password(),CHANGE=>a.change_password(),FORGET=>a.forget_password(),LAUNCH=>a.launch_chrome(),CACHE=>a.clean_cache(),LOCK|UNLOCK|VERIFY=>a.operation(id),ACK_UNLOCK=>a.acknowledge_unlock_journal(),OPEN=>{let selected=a.path(ID_FOLDER);let p=if selected.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock"))&&!selected.is_dir(){selected.with_extension("")}else{selected};if p.is_dir()&&p.is_absolute(){let path:Vec<u16>=std::os::windows::ffi::OsStrExt::encode_wide(p.as_os_str()).chain(Some(0)).collect();let ret=ShellExecuteW(hwnd,wide("open").as_ptr(),path.as_ptr(),null(),null(),SW_SHOWNORMAL);if ret as usize<=32{a.log("Không mở được thư mục.");}else{a.log("Đã gửi yêu cầu mở thư mục.");}}else{a.log("Hãy chọn thư mục hiện có.");}},_=>{}});
}
unsafe extern "system" fn wndproc(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->LRESULT{
    if custom()&&[WM_NCHITTEST,WM_NCMOUSEMOVE,WM_NCMOUSELEAVE,WM_NCLBUTTONDOWN,WM_NCLBUTTONUP].contains(&msg){let mut out=0;if DwmDefWindowProc(hwnd,msg,w,l,&mut out)!=0{return out;}}
    match msg{
        WM_NCCALCSIZE if custom()&&w!=0=>{let p=l as *mut NCCALCSIZE_PARAMS;if p.is_null(){return DefWindowProcW(hwnd,msg,w,l);}let old_top=(*p).rgrc[0].top;let result=DefWindowProcW(hwnd,msg,w,l);if IsZoomed(hwnd)==0{let dpi=GetDpiForWindow(hwnd).max(96);(*p).rgrc[0].top=old_top+GetSystemMetricsForDpi(SM_CYSIZEFRAME,dpi)+GetSystemMetricsForDpi(SM_CXPADDEDBORDER,dpi);}return result;},
        WM_NCHITTEST if custom()=>{let base=DefWindowProcW(hwnd,msg,w,l);if base!=HTCLIENT as isize{return base;}let mut p=POINT{x:(l as i16) as i32,y:((l>>16)as i16)as i32};ScreenToClient(hwnd,&mut p);let mut r:RECT=std::mem::zeroed();GetClientRect(hwnd,&mut r);let s=scale(hwnd);if p.y>=0&&p.y<px(34,s)&&p.x<r.right-px(160,s){return HTCAPTION as isize;}return base;},
        WM_GETMINMAXINFO=>{let p=l as *mut MINMAXINFO;if !p.is_null(){let s=scale(hwnd);let dpi=GetDpiForWindow(hwnd).max(96);let mut r=RECT{left:0,top:0,right:px(940,s),bottom:px(650,s)};AdjustWindowRectExForDpi(&mut r,WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,0,0,dpi);(*p).ptMinTrackSize.x=r.right-r.left;(*p).ptMinTrackSize.y=r.bottom-r.top;}return 0;},
        WM_ENTERSIZEMOVE=>{app_mut(|a|a.moving=true);return 0;},
        WM_EXITSIZEMOVE=>{app_mut(|a|{a.moving=false;a.last_motion=Instant::now();a.layout();});return 0;},
        WM_SIZE=>{if w!=SIZE_MINIMIZED as usize{app_mut(|a|{a.last_motion=Instant::now();a.layout();});}return 0;},
        WM_DPICHANGED=>{let r=&*(l as *const RECT);SetWindowPos(hwnd,null_mut(),r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_NOZORDER|SWP_NOACTIVATE);app_mut(|a|{let f=font(14,false,scale(hwnd));for (id,h) in &a.controls{SendMessageW(*h,WM_SETFONT,f as usize,1);if [ID_FOLDER,ID_PW,ID_PROFILE,ID_CHROME].contains(id){init_flat_edit(*h,*id==ID_PW);}if *id==ID_PW{set_password_visibility(*h,a.show_pw);}}let old=a.font;a.font=f;DeleteObject(old);let old_log=a.log_font;a.log_font=log_font(scale(hwnd));if !a.log_font.is_null(){SendMessageW(a.control(ID_LOG),WM_SETFONT,a.log_font as usize,1);}if !old_log.is_null(){DeleteObject(old_log);}for (_,font) in std::mem::take(&mut a.label_fonts){DeleteObject(font);}a.scene=None;a.frame=None;a.layout();});return 0;},
        WM_VSCROLL|WM_MOUSEWHEEL=>{app_mut(|a|{a.last_motion=Instant::now();let s=scale(hwnd);if msg==WM_MOUSEWHEEL{let delta=((w>>16)as i16 as i32)+a.wheel_remainder;let ticks=delta/120;a.wheel_remainder=delta%120;a.scroll=a.scroll.saturating_sub(ticks*px(60,s));}else{match w as u16 as i32{SB_LINEUP=>a.scroll-=px(40,s),SB_LINEDOWN=>a.scroll+=px(40,s),SB_PAGEUP=>a.scroll-=px(350,s),SB_PAGEDOWN=>a.scroll+=px(350,s),SB_TOP=>a.scroll=0,SB_BOTTOM=>a.scroll=i32::MAX,SB_THUMBTRACK|SB_THUMBPOSITION=>{let mut si:SCROLLINFO=std::mem::zeroed();si.cbSize=std::mem::size_of::<SCROLLINFO>() as u32;si.fMask=SIF_TRACKPOS;if GetScrollInfo(hwnd,SB_VERT,&mut si)!=0{a.scroll=si.nTrackPos;}},_=>{}}}a.layout();});return 0;},
        WM_ERASEBKGND=>return 1,
        WM_PAINT=>{let mut ps:PAINTSTRUCT=std::mem::zeroed();let dc=BeginPaint(hwnd,&mut ps);if app_mut(|a|a.paint(dc)).is_none(){draw_ready_frame(hwnd,dc);}EndPaint(hwnd,&ps);return 0;},
        WM_CTLCOLOREDIT|WM_CTLCOLORSTATIC|WM_CTLCOLORBTN=>return control_colors(w as HDC,l as HWND),
        WM_CONTEXTMENU=>{if w as HWND==hwnd&&app_mut(|a|{
            if l==-1{return a.canvas_focus==Some(REFRESH)&&a.button_enabled(REFRESH);}
            let mut p=POINT{x:(l as i16)as i32,y:((l>>16)as i16)as i32};
            ScreenToClient(hwnd,&mut p)!=0&&a.button_at(p.x,p.y)==Some(REFRESH)
        }).unwrap_or(false){
            let enabled=app_mut(|a|!a.busy&&a.path(ID_FOLDER).is_absolute()).unwrap_or(false);
            let menu=CreatePopupMenu();if !menu.is_null(){
                let state=MF_STRING|if enabled{0}else{MF_GRAYED};AppendMenuW(menu,state,VERIFY as usize,wide("KIỂM TRA .lock").as_ptr());
                let conflict=app_mut(|a|a.status=="● CẦN KIỂM TRA"&&!a.busy).unwrap_or(false);
                if conflict{AppendMenuW(menu,MF_STRING,LOCK as usize,wide("Tiếp tục giao dịch khóa").as_ptr());AppendMenuW(menu,MF_STRING,UNLOCK as usize,wide("Khôi phục / mở khóa giao dịch").as_ptr());AppendMenuW(menu,MF_STRING,ACK_UNLOCK as usize,wide("Lưu journal mở khóa đã gián đoạn").as_ptr());}
                let mut pt=POINT{x:(l as i16)as i32,y:((l>>16)as i16)as i32};if l==-1{GetCursorPos(&mut pt);}
                let id=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,hwnd,null());
                DestroyMenu(menu);if [VERIFY,LOCK,UNLOCK,ACK_UNLOCK].contains(&(id as i32)){command(hwnd,id as i32);}
            }return 0;
        }},
        WM_MOUSEMOVE=>{
            app_mut(|a|{let next=a.hover_at_cursor();a.set_hover(next);});return 0;
        },
        WM_SETCURSOR if (l as u16)as u32==HTCLIENT=>{
            if app_mut(|a|a.hover_at_cursor().is_some()).unwrap_or(false){SetCursor(LoadCursorW(null_mut(),IDC_HAND));return 1;}
        },
        WM_CAPTURECHANGED|WM_CANCELMODE=>{app_mut(|a|{a.canvas_pressed=None;invalidate_canvas(hwnd);});},
        WM_SETFOCUS|WM_KILLFOCUS=>{invalidate_canvas(hwnd);},
        WM_LBUTTONUP=>{
            let x=(l as i16)as i32;let y=((l>>16)as i16)as i32;
            let action=app_mut(|a|{
                let pressed=a.canvas_pressed.take();
                let hit=a.button_at(x,y);
                invalidate_canvas(hwnd);
                if !a.busy&&!MODAL.with(|m|m.get())&&pressed.is_some()&&pressed==hit{pressed}else{None}
            }).flatten();
            if GetCapture()==hwnd{ReleaseCapture();}
            if let Some(id)=action{command(hwnd,id);}
            return 0;
        },
        WM_LBUTTONDOWN=>{
            let x=(l as i16)as i32;let y=((l>>16)as i16)as i32;
            let action=app_mut(|a|{if a.busy||MODAL.with(|m|m.get()){return None;}let id=a.button_at(x,y)?;a.canvas_focus=Some(id);a.canvas_pressed=Some(id);invalidate_canvas(hwnd);Some(id)}).flatten();
            if action.is_some(){SetFocus(hwnd);SetCapture(hwnd);return 0;}
            let target=app_mut(|a|{let s=scale(hwnd);let top=if custom(){px(34,s)}else{0};let mut r:RECT=std::mem::zeroed();GetClientRect(hwnd,&mut r);
                let layout=Layout::new((r.right as f32/s).round()as i32);
                if y<top{return None;}
                main_edit_boxes(layout).into_iter().find_map(|(id,r)|if rect_contains(scaled_rect(r,s,top-a.scroll),x,y){Some(a.control(id))}else{None})
            }).flatten();
            if let Some(h)=target{focus_edit_padding(hwnd,h,l);return 0;}
        },
        WM_COMMAND=>{let id=(w&0xffff)as i32;let notification=(w>>16)&0xffff;if [ID_FOLDER,ID_PW,ID_PROFILE,ID_CHROME].contains(&id)&&(notification==EN_SETFOCUS as usize||notification==EN_KILLFOCUS as usize){if notification==EN_SETFOCUS as usize{app_mut(|a|{a.canvas_focus=None;a.canvas_pressed=None;});}InvalidateRect(hwnd,null(),0);return 0;}if id==ID_PW&&notification==EN_CHANGE as usize{app_mut(|a|a.recovered_at=None);return 0;}if id==ID_FOLDER&&notification==EN_CHANGE as usize{app_mut(|a|if !a.busy{set_text(a.control(ID_PW),"");SendMessageW(a.control(ID_PW),EM_EMPTYUNDOBUFFER,0,0);a.show_pw=false;set_password_visibility(a.control(ID_PW),false);a.button_text(SHOW,"HIỆN");a.saved_label="Đang kiểm tra…".into();a.saved_color=SOFT;a.path_dirty=Some(Instant::now());for id in [OPEN,LOCK,UNLOCK,CHANGE,FORGET]{a.set_button_enabled(id,false);}InvalidateRect(hwnd,null(),0);});}else if notification==BN_CLICKED as usize{command(hwnd,id);}return 0;},
        WM_TIMER if w==TIMER=>{app_mut(|a|a.tick());return 0;},
        WM_CLOSE=>{if MODAL.with(|m|m.get()){return 0;}if app_mut(|a|a.busy).unwrap_or(true){themed_message(hwnd,wide("Đang xử lý dữ liệu, hãy chờ thao tác kết thúc.").as_ptr(),wide("FileLock").as_ptr(),MB_OK|MB_ICONINFORMATION);return 0;}if let Some(Err(e))=app_mut(|a|a.save_ui()){if themed_message(hwnd,wide(&format!("Không lưu được cấu hình: {e}\nVẫn thoát?")).as_ptr(),wide("FileLock").as_ptr(),MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING)!=IDYES{return 0;}}DestroyWindow(hwnd);return 0;},
        WM_DESTROY=>{KillTimer(hwnd,TIMER);APP.with(|x|{if let Ok(mut b)=x.try_borrow_mut(){if let Some(mut a)=b.take(){DeleteObject(a.font);if !a.log_font.is_null(){DeleteObject(a.log_font);}for f in a.label_fonts.values(){DeleteObject(*f);}}}});PostQuitMessage(0);return 0;},
        _=>{}
    }DefWindowProcW(hwnd,msg,w,l)
}
pub fn run(){unsafe{
    let _paint_resources=PaintResources;
    let _=SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);let co=CoInitializeEx(null_mut(),COINIT_APARTMENTTHREADED as u32);CUSTOM.with(|c|c.set(std::env::args().any(|x|x=="--custom-frame")));
    let inst=GetModuleHandleW(null());let class=wide("FileLockRustNative");let icon=LoadIconW(inst,101usize as *const u16);let icon=if icon.is_null(){LoadIconW(null_mut(),IDI_APPLICATION)}else{icon};let mut wc:WNDCLASSW=std::mem::zeroed();wc.lpfnWndProc=Some(wndproc);wc.hInstance=inst;wc.hIcon=icon;wc.hCursor=LoadCursorW(null_mut(),IDC_ARROW);wc.lpszClassName=class.as_ptr();if RegisterClassW(&wc)==0{return;}
    let log_class=wide("FileLockLogBar");let mut log_wc:WNDCLASSW=std::mem::zeroed();log_wc.hInstance=inst;log_wc.hCursor=LoadCursorW(null_mut(),IDC_ARROW);log_wc.lpfnWndProc=Some(log_bar_proc);log_wc.lpszClassName=log_class.as_ptr();if RegisterClassW(&log_wc)==0{return;}
    let hwnd=CreateWindowExW(0,class.as_ptr(),wide("FileLock").as_ptr(),WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,CW_USEDEFAULT,CW_USEDEFAULT,1080,990,null_mut(),null_mut(),inst,null());if hwnd.is_null(){return;}
    // Keep native system transitions; do not toggle DWM animations or alpha.
    let dark=1i32;let hr=DwmSetWindowAttribute(hwnd,20,(&dark as *const i32).cast(),4);if hr<0{DwmSetWindowAttribute(hwnd,19,(&dark as *const i32).cast(),4);}let caption=rgb(BACK.0);DwmSetWindowAttribute(hwnd,35,(&caption as *const u32).cast(),4);
    if custom(){let margins=windows_sys::Win32::UI::Controls::MARGINS{cxLeftWidth:0,cxRightWidth:0,cyTopHeight:px(34,scale(hwnd)),cyBottomHeight:0};if DwmExtendFrameIntoClientArea(hwnd,&margins)<0{CUSTOM.with(|c|c.set(false));}SetWindowPos(hwnd,null_mut(),0,0,0,0,SWP_FRAMECHANGED|SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE);}
    let dpi=GetDpiForWindow(hwnd).max(96);let sc=dpi as f32/96.;let mut bounds=RECT{left:0,top:0,right:px(1060,sc),bottom:px(930,sc)};AdjustWindowRectExForDpi(&mut bounds,WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,0,0,dpi);SetWindowPos(hwnd,null_mut(),0,0,bounds.right-bounds.left,bounds.bottom-bounds.top,SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE);
    let mut a=App::new(hwnd,icon);a.layout();APP.with(|x|*x.borrow_mut()=Some(a));
    // Prepare the complete dark frame before the native show transition.
    let dc=GetDC(hwnd);if !dc.is_null(){app_mut(|a|{a.paint(dc);a.first_frame_ready=READY_FRAME.with(|c|!c.get().0.is_null());});ReleaseDC(hwnd,dc);}
    ShowWindow(hwnd,SW_SHOWNORMAL);RedrawWindow(hwnd,null(),null_mut(),RDW_INVALIDATE|RDW_ALLCHILDREN|RDW_UPDATENOW|RDW_NOERASE);SetTimer(hwnd,TIMER,20,None);let mut msg:MSG=std::mem::zeroed();loop{let n=GetMessageW(&mut msg,null_mut(),0,0);if n<=0{break;}if msg.message==WM_MOUSEWHEEL&&app_mut(|a|msg.hwnd!=a.control(ID_LOG)&&msg.hwnd!=a.control(LOG_BAR)&&(msg.hwnd==hwnd||IsChild(hwnd,msg.hwnd)!=0)).unwrap_or(false){SendMessageW(hwnd,WM_MOUSEWHEEL,msg.wParam,msg.lParam);continue;}
        let main_input=msg.hwnd==hwnd||IsChild(hwnd,msg.hwnd)!=0;
        if main_input&&msg.message==WM_KEYDOWN&&!MODAL.with(|m|m.get()){
            if msg.wParam==VK_TAB as usize&&(GetKeyState(VK_CONTROL as i32) as u16&0x8000)==0{
                let reverse=(GetKeyState(VK_SHIFT as i32)as u16&0x8000)!=0;
                if let Some(target)=app_mut(|a|a.tab_target(reverse)).flatten(){SetFocus(target);}
                continue;
            }
            if msg.wParam==VK_RETURN as usize||msg.wParam==VK_SPACE as usize{
                let action=app_mut(|a|{
                    if a.busy{return None;}
                    if msg.hwnd==hwnd{a.canvas_focus.filter(|id|a.button(*id).is_some_and(|b|b.enabled&&b.visible))}
                    else if msg.wParam==VK_RETURN as usize&&msg.hwnd==a.control(ID_PW)&&a.button_enabled(UNLOCK){Some(UNLOCK)}else{None}
                }).flatten();
                if let Some(id)=action{if (msg.lParam as usize&(1usize<<30))==0{command(hwnd,id);}continue;}
            }
        }
        if IsDialogMessageW(hwnd,&msg)==0{TranslateMessage(&msg);DispatchMessageW(&msg);}}if co>=0{CoUninitialize();}
}}

#[cfg(test)]
mod paint_regression_tests{
    use super::*;
    #[test]fn actual_main_window_has_only_native_editors_and_logbar(){
        unsafe{
            let _resources=PaintResources;
            let inst=GetModuleHandleW(null());
            let name=wide("FileLockCanvasRegressionParent");
            let log_name=wide("FileLockLogBar");
            let mut wc:WNDCLASSW=std::mem::zeroed();
            wc.hInstance=inst;wc.lpfnWndProc=Some(wndproc);wc.lpszClassName=name.as_ptr();
            assert_ne!(RegisterClassW(&wc),0);
            let mut log_wc:WNDCLASSW=std::mem::zeroed();
            log_wc.hInstance=inst;log_wc.lpfnWndProc=Some(log_bar_proc);log_wc.lpszClassName=log_name.as_ptr();
            let registered_log=RegisterClassW(&log_wc)!=0;
            let hwnd=CreateWindowExW(0,name.as_ptr(),wide("FileLock canvas regression").as_ptr(),WS_POPUP|WS_CLIPCHILDREN,0,0,1060,930,null_mut(),null_mut(),inst,null());
            assert!(!hwnd.is_null());
            // No ShowWindow, no real user input or saved paths, no lock/unlock
            // invocation. Drop the window even if an assertion fails.
            struct HiddenWindow(HWND);
            impl Drop for HiddenWindow{fn drop(&mut self){unsafe{DestroyWindow(self.0);}}}
            let guard=HiddenWindow(hwnd);
            let mut a=App::new_with_restore(hwnd,null_mut(),false);a.layout();
            APP.with(|slot|{assert!(slot.borrow().is_none());*slot.borrow_mut()=Some(a);});
            let mut ids=Vec::new();
            let mut h=GetWindow(hwnd,GW_CHILD);
            while !h.is_null(){
                let id=GetDlgCtrlID(h);
                let mut class=[0u16;64];let n=GetClassNameW(h,class.as_mut_ptr(),class.len()as i32);
                assert!(n>0);let class=String::from_utf16_lossy(&class[..n as usize]);
                assert!(class.eq_ignore_ascii_case("Edit")||class=="FileLockLogBar","unexpected child {id}: {class}");
                ids.push(id);h=GetWindow(h,GW_HWNDNEXT);
            }
            ids.sort_unstable();assert_eq!(ids,vec![ID_FOLDER,ID_PW,ID_PROFILE,ID_CHROME,ID_LOG,LOG_BAR]);
            app_mut(|a|{
                assert_eq!(a.buttons.len(),15);
                let forgot=a.button(RECOVER_PASSWORD).unwrap().rect;
                let show=a.button(SHOW).unwrap().rect;
                assert!(forgot.y>=show.y+show.h && forgot.y+forgot.h<=a.button(UNLOCK).unwrap().rect.y);
                for b in &a.buttons{assert!(GetDlgItem(hwnd,b.id).is_null());}
                assert!(!a.button_enabled(LOCK));assert!(!a.button_enabled(UNLOCK));
                assert!(a.button_enabled(SHOW));assert!(a.button_enabled(CLEAR));
            }).unwrap();
            let r=app_mut(|a|a.button(SHOW).unwrap().rect).unwrap();
            let point=|x:i32,y:i32|((x as u16 as u32)|((y as u16 as u32)<<16))as isize;
            let inside=point(r.x+r.w/2,r.y+r.h/2);
            let outside=point(1,1);
            // Dispatch actual parent messages only to a harmless password
            // visibility toggle. Releasing outside/canceling must not act.
            SendMessageW(hwnd,WM_LBUTTONDOWN,0,inside);
            SendMessageW(hwnd,WM_LBUTTONUP,0,outside);
            assert!(!app_mut(|a|a.show_pw).unwrap());
            SendMessageW(hwnd,WM_LBUTTONDOWN,0,inside);
            SendMessageW(hwnd,WM_CANCELMODE,0,0);
            SendMessageW(hwnd,WM_LBUTTONUP,0,inside);
            assert!(!app_mut(|a|a.show_pw).unwrap());
            SendMessageW(hwnd,WM_LBUTTONDOWN,0,inside);
            SendMessageW(hwnd,WM_LBUTTONUP,0,inside);
            app_mut(|a|{assert!(a.show_pw);assert_eq!(a.button(SHOW).unwrap().text,"ẨN");a.set_button_enabled(SHOW,false);}).unwrap();
            SendMessageW(hwnd,WM_LBUTTONDOWN,0,inside);
            SendMessageW(hwnd,WM_LBUTTONUP,0,inside);
            assert!(app_mut(|a|a.show_pw).unwrap());
            drop(guard);
            UnregisterClassW(name.as_ptr(),inst);
            if registered_log{UnregisterClassW(log_name.as_ptr(),inst);}
        }
    }
    #[test]fn main_canvas_button_hit_requires_enabled_visible_bounds(){
        let mut b=MainCanvasButton::new(LOCK,"LOCK",true);
        b.rect=Rect::new(10,20,100,30);
        assert!(!b.hit(10,20));b.visible=true;
        assert!(b.hit(10,20));assert!(b.hit(109,49));
        assert!(!b.hit(110,49));assert!(!b.hit(109,50));
        b.enabled=false;assert!(!b.hit(10,20));
    }
    #[test]fn recovery_follows_show_in_keyboard_order(){
        assert_eq!(next_canvas_tab(&MAIN_TAB_ORDER,Some(SHOW),false),Some(RECOVER_PASSWORD));
    }
    #[test]fn canvas_tab_order_wraps_and_skips_omitted_disabled_items(){
        let order=[ID_FOLDER,BROWSE,UNLOCK];
        assert_eq!(next_canvas_tab(&order,None,false),Some(ID_FOLDER));
        assert_eq!(next_canvas_tab(&order,None,true),Some(UNLOCK));
        assert_eq!(next_canvas_tab(&order,Some(BROWSE),false),Some(UNLOCK));
        assert_eq!(next_canvas_tab(&order,Some(UNLOCK),false),Some(ID_FOLDER));
        assert_eq!(next_canvas_tab(&order,Some(ID_FOLDER),true),Some(UNLOCK));
        assert_eq!(next_canvas_tab(&[],None,false),None);
    }
    #[test]fn canvas_button_matches_gradient_states(){
        assert_eq!(canvas_button_colors(GREEN,GREEN_HOVER,BG,false,false),(blend(GREEN,WHITE,0.07),blend(GREEN,BG,0.15),BG));
        assert_eq!(canvas_button_colors(GREEN,GREEN_HOVER,BG,false,true),(blend(GREEN_HOVER,WHITE,0.07),blend(GREEN_HOVER,BG,0.15),BG));
        let disabled=canvas_button_colors(GREEN,GREEN_HOVER,BG,true,true);
        assert_eq!(disabled,canvas_button_colors(GREEN,GREEN_HOVER,BG,true,false));
        assert_eq!(disabled.2,MUTED);
    }
    #[test]fn canvas_button_focus_preserves_literal_caption(){
        let t:Vec<u16>="MỞ & XEM".encode_utf16().collect();
        assert_eq!(canvas_button_text(&t,false),t);
        assert_eq!(String::from_utf16(&canvas_button_text(&t,true)).unwrap(),"MỞ & XEM");
        assert!(canvas_button_text(&[],true).is_empty());
        let lock:Vec<u16>="🔒  KHÓA THƯ MỤC".encode_utf16().collect();assert_eq!(String::from_utf16(lock_caption(&lock).unwrap()).unwrap(),"KHÓA THƯ MỤC");assert!(lock_caption(&t).is_none());
    }
    #[test]fn colors_do_not_depend_on_app_borrow(){
        unsafe{
            let _resources=PaintResources;
            let dc=CreateCompatibleDC(null_mut());assert!(!dc.is_null());
            APP.with(|a|{let _held=a.borrow_mut();
                for msg in [WM_CTLCOLOREDIT,WM_CTLCOLORSTATIC]{
                    let brush=wndproc(null_mut(),msg,dc as usize,0)as HBRUSH;
                    assert!(!brush.is_null());
                    assert_eq!(GetBkColor(dc),rgb(FIELD));
                    let mut lb:LOGBRUSH=std::mem::zeroed();
                    assert!(GetObjectW(brush,std::mem::size_of::<LOGBRUSH>()as i32,(&mut lb as *mut LOGBRUSH).cast())>0);
                    assert_eq!(lb.lbColor,rgb(FIELD));
                }
            });
            DeleteDC(dc);
        }
    }
}
