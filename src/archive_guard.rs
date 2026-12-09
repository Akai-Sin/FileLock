//! Session-only archive protection. A read handle without write/delete sharing
//! guards verified FileLock archives while the application stays open. This
//! is NOT persistent NTFS ACL protection and does not resist privileged tools.
use crate::{crypto,win_fs};
use std::{fs::File,io::{self,Read},path::Path};
pub struct ArchiveGuard{_file:File,_parents:Vec<File>}
impl ArchiveGuard{
    // Only the finalizer may transfer its already authenticated pinned file.
    pub(crate) fn from_finalized(file:File,parents:Vec<File>)->Self{Self{_file:file,_parents:parents}}
    pub fn hold_verified(path:&Path,password:&[u8])->io::Result<(Self,crypto::Verified)>{
        if !path.is_absolute()||!path.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(io::Error::new(io::ErrorKind::InvalidInput,"Yêu cầu tệp .lock tuyệt đối"));}
        let _parents=win_fs::pin_parents(path.parent().ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"Thiếu thư mục cha"))?)?;
        let mut f=win_fs::pin(path,false)?;
        let verified=crypto::authenticate(&mut f,password)?;
        Ok((Self{_file:f,_parents},verified))
    }
    /// Reattach a session guard to an archive previously protected by this
    /// application. No password is needed: this only holds a read handle,
    /// never decrypts, validates plaintext, or alters ACLs.
    pub fn hold_protected(path:&Path)->io::Result<Option<Self>>{
        if !path.is_absolute()||!path.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Ok(None);}
        let parents=win_fs::pin_parents(path.parent().ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"Thiếu thư mục cha"))?)?;
        let mut f=win_fs::pin(path,false)?;
        if !crate::archive_acl::recorded_protection(&f)?{return Ok(None);}
        let mut magic=[0u8;10];f.read_exact(&mut magic)?;
        if &magic!=crypto::MAGIC||f.metadata()?.len()<crypto::MIN_ARCHIVE as u64{return Ok(None);}
        Ok(Some(Self{_file:f,_parents:parents}))
    }
    pub fn hold(path:&Path)->io::Result<Self>{
        if !path.is_absolute()||!path.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(io::Error::new(io::ErrorKind::InvalidInput,"Yêu cầu tệp .lock tuyệt đối"));}
        let _parents=win_fs::pin_parents(path.parent().ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"Thiếu thư mục cha"))?)?;
        let mut f=win_fs::pin(path,false)?;let mut magic=[0u8;10];f.read_exact(&mut magic)?;if &magic!=crypto::MAGIC||f.metadata()?.len()<crypto::MIN_ARCHIVE as u64{return Err(io::Error::new(io::ErrorKind::InvalidData,"Không phải bản mã FileLock"));}Ok(Self{_file:f,_parents})
    }
}
#[cfg(test)]mod tests{use super::*;use std::{fs,io::Cursor};
    fn fixture()->Vec<u8>{
        let mut out=Vec::new();crypto::encode_tar(&mut Cursor::new(include_bytes!("../tests/fixtures/python-v1.tar")),&mut out,"Fixture-mật-khẩu-2026".as_bytes()).unwrap();out
    }
    #[test]fn authenticated_guard_rejects_wrong_password_and_tampering(){
        let mut r=[0;16];openssl::rand::rand_bytes(&mut r).unwrap();
        let p=std::env::temp_dir().join(format!("filelock-verified-{}.lock",r.iter().map(|x|format!("{x:02x}")).collect::<String>()));
        let bytes=fixture();fs::write(&p,&bytes).unwrap();
        assert!(ArchiveGuard::hold_verified(&p,b"wrong password").is_err());
        {let (_guard,v)=ArchiveGuard::hold_verified(&p,"Fixture-mật-khẩu-2026".as_bytes()).unwrap();assert_eq!(v.plaintext_bytes,10240);assert!(fs::remove_file(&p).is_err());}
        let mut broken=bytes.to_vec();let last=broken.len()-1;broken[last]^=1;fs::write(&p,broken).unwrap();
        assert!(ArchiveGuard::hold_verified(&p,"Fixture-mật-khẩu-2026".as_bytes()).is_err());fs::remove_file(p).unwrap();
    }
    #[test]fn deny_delete_and_write_until_drop(){let mut r=[0;16];openssl::rand::rand_bytes(&mut r).unwrap();let p=std::env::temp_dir().join(format!("filelock-guard-{}.lock",r.iter().map(|x|format!("{x:02x}")).collect::<String>()));fs::write(&p,fixture()).unwrap();{let _guard=ArchiveGuard::hold(&p).unwrap();assert!(fs::remove_file(&p).is_err());assert!(fs::OpenOptions::new().write(true).open(&p).is_err());assert!(fs::File::open(&p).is_ok());}fs::remove_file(p).unwrap();}
}
