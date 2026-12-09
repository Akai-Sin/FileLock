//! Direct2D draws the background and cards into a Win32 buffered paint DC.
//! Native GDI is a fallback and draws text/icons; this prototype does not
//! implement DirectComposition/Windows.UI.Composition yet.
use filelock::layout::*;
use windows::Win32::{Foundation::RECT, Graphics::{Direct2D::{*, Common::*}, Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM, Gdi::HDC}};
use windows::core::Result;
use windows_sys::Win32::Graphics::Gdi as g;

fn color(c:u32)->D2D1_COLOR_F {D2D1_COLOR_F{r:((c>>16)&255) as f32/255.,g:((c>>8)&255) as f32/255.,b:(c&255) as f32/255.,a:1.}}
pub fn blend(a:u32,b:u32,t:f32)->u32 { let mut c=0;for s in [0,8,16]{let x=((a>>s)&255) as f32;let y=((b>>s)&255) as f32;c|=((x+(y-x)*t).round() as u32)<<s;}c }
pub fn rgb(c:u32)->u32 {((c>>16)&255)|(c&0xff00)|((c&255)<<16)}
fn rect(r:Rect)->D2D_RECT_F {D2D_RECT_F{left:r.x as f32,top:r.y as f32,right:(r.x+r.w) as f32,bottom:(r.y+r.h) as f32}}
pub struct Renderer {target:Option<ID2D1DCRenderTarget>}
impl Renderer {
    pub fn new()->Self {Self{target:None}}
    unsafe fn init()->Result<ID2D1DCRenderTarget> {
        let f:ID2D1Factory=D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED,None)?;
        let p=D2D1_RENDER_TARGET_PROPERTIES{r#type:D2D1_RENDER_TARGET_TYPE_DEFAULT,pixelFormat:D2D1_PIXEL_FORMAT{format:DXGI_FORMAT_B8G8R8A8_UNORM,alphaMode:D2D1_ALPHA_MODE_IGNORE},dpiX:96.,dpiY:96.,usage:D2D1_RENDER_TARGET_USAGE_NONE,minLevel:D2D1_FEATURE_LEVEL_DEFAULT};
        f.CreateDCRenderTarget(&p)
    }
    pub unsafe fn background(&mut self, dc:g::HDC, width:i32,height:i32, layout:Layout, scale:f32, top:i32, scroll:i32, force_gdi:bool) {
        let mut items=vec![(Rect::new(0,top-scroll,width,(HEIGHT as f32*scale).round() as i32),BACK.0,BACK.1)];
        for (r,a,b) in layout.panels(){items.push((Rect::new((r.x as f32*scale).round() as i32,top+(r.y as f32*scale).round() as i32-scroll,(r.w as f32*scale).round() as i32,(r.h as f32*scale).round() as i32),a,b));}
        if !force_gdi {
            if self.target.is_none(){self.target=Self::init().ok();}
            if let Some(t)=&self.target {
                let area=RECT{left:0,top:0,right:width,bottom:height};
                if t.BindDC(HDC(dc),&area).is_ok(){
                    if let Ok(brush)=t.CreateSolidColorBrush(&color(BACK.0),None){
                        t.BeginDraw();brush.SetColor(&color(BACK.1));t.FillRectangle(&rect(Rect::new(0,0,width,height)),&brush);
                        for (i,(r,a,b)) in items.iter().enumerate(){
                            // Bounded gradient bands: reuse one brush, no per-band allocations.
                            let steps=64.min(r.h.max(1));
                            for j in 0..steps {let y=r.y+r.h*j/steps;let y2=r.y+r.h*(j+1)/steps;brush.SetColor(&color(blend(*a,*b,j as f32/(steps-1).max(1) as f32)));t.FillRectangle(&rect(Rect::new(r.x,y,r.w,y2-y)),&brush);}
                            if i>0 {brush.SetColor(&color(BORDER));t.DrawRectangle(&rect(*r),&brush,1.,None);let n=64.min(r.w.max(1));for k in 0..n{let x=r.x+r.w*k/n;let x2=r.x+r.w*(k+1)/n;brush.SetColor(&color(blend(0x426C9B,0x215B58,k as f32/(n-1).max(1)as f32)));t.FillRectangle(&rect(Rect::new(x,r.y,x2-x,2)),&brush);}}
                        }
                        if t.EndDraw(None,None).is_ok(){return;}
                    }
                }
            }
            self.target=None;
        }
        fill(dc,Rect::new(0,0,width,height),BACK.1);for (i,(r,a,b)) in items.iter().enumerate(){let steps=64.min(r.h.max(1));for j in 0..steps {let y=r.y+r.h*j/steps;let y2=r.y+r.h*(j+1)/steps;fill(dc,Rect::new(r.x,y,r.w,y2-y),blend(*a,*b,j as f32/(steps-1).max(1) as f32));}if i>0{fill(dc,Rect::new(r.x,r.y,r.w,1),BORDER);fill(dc,Rect::new(r.x,r.y+r.h-1,r.w,1),BORDER);fill(dc,Rect::new(r.x,r.y,1,r.h),BORDER);fill(dc,Rect::new(r.x+r.w-1,r.y,1,r.h),BORDER);horizontal_gradient(dc,Rect::new(r.x,r.y,r.w,2),0x426C9B,0x215B58);}}
    }
}
pub unsafe fn fill(dc:g::HDC,r:Rect,c:u32){let b=g::CreateSolidBrush(rgb(c));if !b.is_null(){let r=windows_sys::Win32::Foundation::RECT{left:r.x,top:r.y,right:r.x+r.w,bottom:r.y+r.h};g::FillRect(dc,&r,b);g::DeleteObject(b);}}


/// Native rounded button with a one-pixel outline. The corner color is
/// stable across hover/pressed/disabled states, avoiding leftover pixels.
pub unsafe fn rounded_button(dc:g::HDC,r:Rect,body:u32,edge:u32,radius:i32){
    fill(dc,r,0x192B40);
    let brush=g::CreateSolidBrush(rgb(body));let pen=g::CreatePen(g::PS_SOLID,1,rgb(edge));
    if brush.is_null()||pen.is_null(){
        if !brush.is_null(){g::DeleteObject(brush);}if !pen.is_null(){g::DeleteObject(pen);}fill(dc,r,body);return;
    }
    let old_b=g::SelectObject(dc,brush);let old_p=g::SelectObject(dc,pen);
    g::RoundRect(dc,r.x,r.y,r.x+r.w,r.y+r.h,radius.max(2),radius.max(2));
    g::SelectObject(dc,old_p);g::SelectObject(dc,old_b);g::DeleteObject(pen);g::DeleteObject(brush);
}
/// Draw a short brand word with a left-to-right blue gradient without
/// allocating a new bitmap for every frame. Use the actual glyph widths.
pub unsafe fn gradient_title(dc:g::HDC,x:i32,y:i32,font:g::HFONT,text:&str,first:u32,last:u32){
    let old=g::SelectObject(dc,font);
    let old_mode=g::SetBkMode(dc,g::TRANSPARENT as i32);
    let letters:Vec<u16>=text.encode_utf16().collect();
    let mut width=0;let total=letters.len().saturating_sub(1).max(1);
    for (i,ch) in letters.iter().enumerate(){
        let t=i as f32/total as f32;let color=if t<=0.5{blend(first,0xC9EEFF,t*2.)}else{blend(0xC9EEFF,last,(t-0.5)*2.)};
        g::SetTextColor(dc,rgb(color));
        g::TextOutW(dc,x+width,y,ch,1);
        let mut size=windows_sys::Win32::Foundation::SIZE{cx:0,cy:0};
        if g::GetTextExtentPoint32W(dc,ch,1,&mut size)!=0{width+=size.cx;}
    }
    g::SetBkMode(dc,old_mode);g::SelectObject(dc,old);
}

pub unsafe fn horizontal_gradient(dc:g::HDC,r:Rect,a:u32,b:u32){
    let n=r.w.max(1).min(128);
    for i in 0..n{let x=r.x+r.w*i/n;let x2=r.x+r.w*(i+1)/n;fill(dc,Rect::new(x,r.y,x2-x,r.h),blend(a,b,i as f32/(n-1).max(1)as f32));}
}
