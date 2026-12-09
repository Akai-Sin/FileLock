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
    if r.w<=0||r.h<=0{return;}
    let vertex=|x:i32,y:i32,c:u32|g::TRIVERTEX{x,y,Red:(((c>>16)&255)<<8)as u16,Green:(((c>>8)&255)<<8)as u16,Blue:((c&255)<<8)as u16,Alpha:0};
    let v=[vertex(r.x,r.y,a),vertex(r.x+r.w,r.y+r.h,b)];
    let mesh=g::GRADIENT_RECT{UpperLeft:0,LowerRight:1};
    if g::GdiGradientFill(dc,v.as_ptr(),2,(&mesh as *const g::GRADIENT_RECT).cast(),1,g::GRADIENT_FILL_RECT_H)==0{
        fill(dc,r,blend(a,b,0.5));
    }
}

// Original Python random.Random(1728) sequence: position, tint, level,
// speed. Keep this as data so Rust does not substitute another RNG.
const PARTICLES:[(f32,f32,u32,u8,f32);75]=[
(0.3754560,0.4485728,GREEN,2,0.0065003),(0.2668105,0.2495157,GREEN,4,0.0051311),(0.6837301,0.7080015,GREEN,3,0.0077222),
(0.0320891,0.7127202,ACCENT,3,0.0096028),(0.8431253,0.7825966,GREEN,2,0.0067157),(0.2824158,0.8912189,GREEN,2,0.0086709),
(0.0375982,0.1694739,GREEN,3,0.0052238),(0.9213130,0.0177858,GREEN,3,0.0073806),(0.1524994,0.9016513,ACCENT,3,0.0063031),
(0.8932770,0.4955648,GREEN,3,0.0067404),(0.8985086,0.9326924,GREEN,4,0.0089535),(0.2161406,0.8114116,ACCENT,3,0.0058111),
(0.3123392,0.9581788,ACCENT,4,0.0059822),(0.0358106,0.3047380,ACCENT,3,0.0080233),(0.8408687,0.5049052,GREEN,2,0.0078354),
(0.8182499,0.7582488,ACCENT,3,0.0077548),(0.0981973,0.6254300,ACCENT,3,0.0095960),(0.9683253,0.4259712,ACCENT,4,0.0083478),
(0.5492014,0.2968008,GREEN,4,0.0085290),(0.4834453,0.5061934,ACCENT,4,0.0090177),(0.6395707,0.9765733,GREEN,2,0.0073274),
(0.6160823,0.9076640,GREEN,4,0.0066193),(0.4165428,0.9464832,GREEN,4,0.0051557),(0.8327488,0.5700285,GREEN,3,0.0084248),
(0.6268549,0.8737846,ACCENT,3,0.0098926),(0.4852771,0.2098120,GREEN,3,0.0083969),(0.4424858,0.2323004,GREEN,4,0.0098170),
(0.2755835,0.7775689,ACCENT,4,0.0088169),(0.3079589,0.8480653,ACCENT,2,0.0086750),(0.3646944,0.4988233,ACCENT,2,0.0056396),
(0.6566579,0.7740693,ACCENT,3,0.0095454),(0.0449097,0.1423298,GREEN,3,0.0079792),(0.3907450,0.8462343,ACCENT,4,0.0095644),
(0.5066951,0.8693635,ACCENT,4,0.0057895),(0.7951239,0.3209498,ACCENT,2,0.0059169),(0.7015281,0.9718857,GREEN,3,0.0095604),
(0.8543997,0.7917997,ACCENT,4,0.0067163),(0.1790789,0.1893723,GREEN,4,0.0098730),(0.1015464,0.1793192,ACCENT,3,0.0089658),
(0.1942290,0.8944249,ACCENT,2,0.0058964),(0.6752767,0.9173272,ACCENT,3,0.0071521),(0.8600255,0.1407425,ACCENT,2,0.0060997),
(0.3149477,0.4315057,ACCENT,2,0.0050345),(0.4310381,0.1247862,ACCENT,3,0.0086713),(0.9480618,0.8828808,GREEN,3,0.0078047),
(0.1539586,0.2686990,GREEN,3,0.0068062),(0.1374061,0.4038340,GREEN,2,0.0069656),(0.6299398,0.2113860,ACCENT,3,0.0059299),
(0.0231062,0.9435677,ACCENT,2,0.0060868),(0.6024605,0.5365935,ACCENT,2,0.0092567),(0.1799178,0.2348943,GREEN,2,0.0099013),
(0.8546723,0.6901723,GREEN,4,0.0071742),(0.2981645,0.0793574,ACCENT,3,0.0074698),(0.5110695,0.5088723,ACCENT,4,0.0086677),
(0.8951035,0.2529096,ACCENT,3,0.0089650),(0.8698204,0.2548784,ACCENT,2,0.0093042),(0.2683597,0.7434827,GREEN,4,0.0099562),
(0.6829451,0.2631409,GREEN,2,0.0084494),(0.9665127,0.5357702,GREEN,3,0.0060459),(0.3555578,0.5737511,GREEN,3,0.0087466),
(0.1161160,0.9459663,GREEN,3,0.0064018),(0.9104743,0.6199969,ACCENT,2,0.0054036),(0.4642920,0.3925696,ACCENT,3,0.0084096),
(0.2439912,0.8347826,GREEN,4,0.0075745),(0.0296296,0.7407893,ACCENT,3,0.0069165),(0.9966722,0.6392074,ACCENT,3,0.0092321),
(0.9326206,0.6630037,GREEN,4,0.0094403),(0.0450539,0.9874344,ACCENT,4,0.0090819),(0.1766359,0.9538828,ACCENT,4,0.0091194),
(0.8590322,0.2003191,ACCENT,3,0.0081069),(0.0065767,0.2645702,GREEN,3,0.0053864),(0.3071683,0.1887555,GREEN,3,0.0099337),
(0.0332702,0.6596565,ACCENT,2,0.0053614),(0.4765058,0.6108724,ACCENT,3,0.0081649),(0.7156800,0.6854872,GREEN,4,0.0087285)
];
pub struct Particles{time:f32,last:std::time::Instant,masks:Vec<[u8;289]>}
impl Particles{
    pub fn new()->Self{
        let mut masks=Vec::with_capacity(48);
        for level in 2..=4{for fy in 0..4{for fx in 0..4{
            let mut m=[0u8;289];for y in 0..17{for x in 0..17{let dx=x as f32-8.-fx as f32/4.;let dy=y as f32-8.-fy as f32/4.;let d=dx*dx+dy*dy;
                m[y*17+x]=(255.*(0.52*(-d/3.2).exp()+0.10*(-d/12.2).exp())*level as f32/4.).round()as u8;}}
            masks.push(m);
        }}}
        Self{time:0.,last:std::time::Instant::now(),masks}
    }
    pub fn paint(&mut self,p:&mut[u32],w:i32,h:i32,s:f32,top:i32,moving:bool){
        let now=std::time::Instant::now();let delta=(now-self.last).as_secs_f32().min(0.05);self.last=now;if moving{self.time+=delta;}
        let n=(17.*s).round().max(1.)as i32;
        for &(u,v,tint,level,speed) in &PARTICLES{
            let x=u*w as f32;let y=(v-self.time*speed).rem_euclid(1.)*HEIGHT as f32*s;
            let ix=x.floor()as i32;let iy=y.floor()as i32;let fx=((x-x.floor())*4.)as usize;let fy=((y-y.floor())*4.)as usize;
            let mask=&self.masks[(level as usize-2)*16+fy*4+fx];
            let ox=ix-(8.*s).round()as i32;let oy=top+iy-(8.*s).round()as i32;
            for dy in 0..n{let py=oy+dy;if py<0||py>=h{continue;}for dx in 0..n{let xx=ox+dx;if xx<0||xx>=w{continue;}let a=mask[((dy*17/n)*17+dx*17/n)as usize];if a!=0{let i=(py*w+xx)as usize;p[i]=alpha(p[i],tint,a);}}}
        }
    }
}
fn alpha(back:u32,front:u32,a:u8)->u32{
    let a=a as u32;let mut out=0;for shift in [0,8,16]{out|=((((front>>shift)&255)*a+((back>>shift)&255)*(255-a)+127)/255)<<shift;}out
}
pub fn header_rgba()->Option<Vec<u8>>{
    let decoder=png::Decoder::new(std::io::Cursor::new(include_bytes!("../assets/FileLock_header.png")));
    let mut reader=decoder.read_info().ok()?;let mut data=vec![0;reader.output_buffer_size()];let info=reader.next_frame(&mut data).ok()?;
    if info.width!=56||info.height!=56||info.color_type!=png::ColorType::Rgba||info.bit_depth!=png::BitDepth::Eight{return None;}
    data.truncate(info.buffer_size());Some(data)
}
pub fn overlay_rgba(p:&mut[u32],w:i32,h:i32,x:i32,y:i32,dw:i32,dh:i32,rgba:&[u8],sw:i32,sh:i32){
    if dw<=0||dh<=0||sw<=0||sh<=0||rgba.len()!=(sw*sh*4)as usize{return;}
    for dy in 0..dh{let yy=y+dy;if yy<0||yy>=h{continue;}for dx in 0..dw{let xx=x+dx;if xx<0||xx>=w{continue;}
        let i=(((dy*sh/dh)*sw+dx*sw/dw)*4)as usize;let tint=(rgba[i]as u32)<<16|(rgba[i+1]as u32)<<8|rgba[i+2]as u32;
        let j=(yy*w+xx)as usize;p[j]=alpha(p[j],tint,rgba[i+3]);}}
}
#[cfg(test)] mod visual_tests{use super::*;#[test]fn header_and_alpha(){assert_eq!(header_rgba().unwrap().len(),56*56*4);assert_eq!(alpha(0x123456,0xffffff,0),0x123456);assert_eq!(alpha(0,0x123456,255),0x123456);assert_eq!(Particles::new().masks.len(),48);}}
