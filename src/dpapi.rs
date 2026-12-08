//! Same current-user, UI-forbidden DPAPI format as FileLock.py. No database
//! writes or automatic migration are performed by these primitives.
use std::{io, ptr::{null,null_mut}};
use zeroize::{Zeroize,Zeroizing};
use windows_sys::Win32::{Foundation::LocalFree,Security::Cryptography::{CryptProtectData,CryptUnprotectData,CRYPT_INTEGER_BLOB,CRYPTPROTECT_UI_FORBIDDEN}};
fn transform(data:&[u8],decrypt:bool)->io::Result<Zeroizing<Vec<u8>>>{
    if data.is_empty()||data.len()>1024*1024{return Err(io::Error::new(io::ErrorKind::InvalidInput,"DPAPI input size invalid"));}
    let mut input=Zeroizing::new(data.to_vec());
    let src=CRYPT_INTEGER_BLOB{cbData:input.len() as u32,pbData:input.as_mut_ptr()};
    let mut out=CRYPT_INTEGER_BLOB{cbData:0,pbData:null_mut()};
    unsafe{
        let ok=if decrypt{CryptUnprotectData(&src,null_mut(),null(),null_mut(),null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)}else{CryptProtectData(&src,null(),null(),null_mut(),null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)};
        if ok==0{return Err(io::Error::last_os_error());}
        struct Buffer(*mut u8,usize);
        impl Drop for Buffer{fn drop(&mut self){if !self.0.is_null(){unsafe{std::slice::from_raw_parts_mut(self.0,self.1).zeroize();LocalFree(self.0.cast());}}}}
        let b=Buffer(out.pbData,out.cbData as usize);if b.0.is_null()||b.1==0||b.1>2*1024*1024{return Err(io::Error::new(io::ErrorKind::InvalidData,"DPAPI output invalid"));}
        Ok(Zeroizing::new(std::slice::from_raw_parts(b.0,b.1).to_vec()))
    }
}
pub fn protect(data:&[u8])->io::Result<Zeroizing<Vec<u8>>>{transform(data,false)}
pub fn unprotect(data:&[u8])->io::Result<Zeroizing<Vec<u8>>>{transform(data,true)}
#[cfg(test)]mod tests{use super::*;#[test]fn roundtrip(){let p="Mật khẩu 日本語".as_bytes();let e=protect(p).unwrap();assert_ne!(e.as_slice(),p);assert_eq!(unprotect(&e).unwrap().as_slice(),p);}#[test]fn tamper(){let mut e=protect(b"test-password").unwrap();let n=e.len();e[n-1]^=1;assert!(unprotect(&e).is_err());}#[test]fn empty_rejected(){assert!(protect(b"").is_err());}}
