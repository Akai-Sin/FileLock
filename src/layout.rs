//! Logical 96-DPI layout derived from App.layout in FileLock.py.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect { pub x:i32, pub y:i32, pub w:i32, pub h:i32 }
impl Rect { pub const fn new(x:i32,y:i32,w:i32,h:i32)->Self{Self{x,y,w,h}} }
pub const BACK:(u32,u32)=(0x101F30,0x080F1C);
pub const FIELD:u32=0x0D1726;
pub const BORDER:u32=0x25354D;
pub const WHITE:u32=0xF1F6FF;
pub const MUTED:u32=0x9DAEC4;
pub const ACCENT:u32=0x68A7FF;
pub const GREEN:u32=0x30D6A1;
pub const ORANGE:u32=0xFFC56D;
pub const SOFT:u32=0x7288A5;
pub const RED:u32=0xFF788A;
pub const BG:u32=0x0A101E;
pub const PANEL:u32=0x111C2D;
pub const ACCENT_HOVER:u32=0x8DBEFF;
pub const GREEN_HOVER:u32=0x5BE6BC;
pub const ORANGE_HOVER:u32=0xFFDA97;
/// Unicode-safe truncation: preserve the end of a long selected path.
pub fn tail_text(s:&str,limit:usize)->String{let count=s.chars().count();if count<=limit{return s.to_owned();}if limit==0{return String::new();}format!("…{}",s.chars().skip(count-limit+1).collect::<String>())}
pub fn head_text(s:&str,limit:usize)->String{if s.chars().count()<=limit{return s.to_owned();}if limit==0{return String::new();}format!("{}…",s.chars().take(limit-1).collect::<String>())}
pub const RAISED:u32=0x17263C;
pub const HEIGHT:i32=930;
#[derive(Clone,Copy)]
pub struct Layout { pub width:i32, pub left:i32, pub right:i32, pub lw:i32, pub rw:i32 }
impl Layout {
    pub fn new(width:i32)->Self { let width=width.max(940);let lw=(width-70)*11/21;Self{width,left:26,right:26+lw+18,lw,rw:width-70-lw} }
    pub fn panels(self)->[(Rect,u32,u32);5] { [(Rect::new(self.left,101,self.lw,182),0x1C3046,0x192B40),(Rect::new(self.left,298,self.lw,611),0x1B2E43,0x131F31),(Rect::new(self.right,101,self.rw,149),0x1C3046,0x192C41),(Rect::new(self.right,265,self.rw,256),0x1B2F45,0x182A3F),(Rect::new(self.right,536,self.rw,373),0x1A2D43,0x15253A)] }
}
#[cfg(test)] mod tests { use super::*; #[test] fn reference_width(){let l=Layout::new(1060);assert_eq!((l.lw,l.rw,l.right),(518,472,562));} #[test] fn no_overlap(){for w in [940,1060,1920,2560]{let l=Layout::new(w);assert_eq!(l.left+l.lw+18,l.right);assert_eq!(l.right+l.rw,w-26);}} }

#[cfg(test)] mod text_tests{use super::*;#[test]fn unicode_path_and_log_truncation(){assert_eq!(tail_text("C:/日本語/đường",6),"…đường");assert_eq!(head_text("Tiếng Việt",6),"Tiếng…");assert_eq!(head_text("a",0),"");assert_eq!(tail_text("a",0),"");assert_eq!(tail_text("abc",3),"abc");}}
