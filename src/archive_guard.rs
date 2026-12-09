//! Session-only archive protection. A read handle without write/delete sharing
//! guards verified FileLock archives while the application stays open. This
//! is NOT persistent NTFS ACL protection and does not resist privileged tools.
use crate::{crypto,win_fs};
use std::{fs::File,io::{self,Read},path::Path};
pub struct ArchiveGuard{_file:File}
impl ArchiveGuard{
    pub fn hold(path:&Path)->io::Result<Self>{
        if !path.is_absolute()||!path.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(io::Error::new(io::ErrorKind::InvalidInput,"Yêu cầu tệp .lock tuyệt đối"));}
        let _parents=win_fs::pin_parents(path.parent().ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"Thiếu thư mục cha"))?)?;
        let mut f=win_fs::pin(path,false)?;let mut magic=[0u8;10];f.read_exact(&mut magic)?;if &magic!=crypto::MAGIC||f.metadata()?.len()<(crypto::HEADER+16)as u64{return Err(io::Error::new(io::ErrorKind::InvalidData,"Không phải bản mã FileLock"));}Ok(Self{_file:f})
    }
}
#[cfg(test)]mod tests{use super::*;use std::fs;
    #[test]fn deny_delete_and_write_until_drop(){let mut r=[0;16];openssl::rand::rand_bytes(&mut r).unwrap();let p=std::env::temp_dir().join(format!("filelock-guard-{}.lock",r.iter().map(|x|format!("{x:02x}")).collect::<String>()));fs::write(&p,include_bytes!("../tests/fixtures/python-v1.lock")).unwrap();{let _guard=ArchiveGuard::hold(&p).unwrap();assert!(fs::remove_file(&p).is_err());assert!(fs::OpenOptions::new().write(true).open(&p).is_err());assert!(fs::File::open(&p).is_ok());}fs::remove_file(p).unwrap();}
}
