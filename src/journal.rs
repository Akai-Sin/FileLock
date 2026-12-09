//! Durable, no-overwrite operation marker. It is diagnostic, not authority for
//! deleting or moving user files. A failed or interrupted operation leaves the
//! marker and every remaining data copy in place. Never interpret untrusted
//! journal paths as commands; manual inspection is required at this stage.
use crate::win_fs;
use std::{fs::{self,File,OpenOptions},io::{self,Write},os::windows::fs::OpenOptionsExt,path::{Path,PathBuf}};
pub struct Journal{file:File,path:PathBuf}
fn marker(folder:&Path)->io::Result<PathBuf>{
    if !folder.is_absolute()||folder.file_name().is_none(){return Err(io::Error::new(io::ErrorKind::InvalidInput,"Đường dẫn journal không hợp lệ"));}
    let mut name=folder.as_os_str().to_os_string();name.push(".lock-journal");Ok(PathBuf::from(name))
}
pub fn check(folder:&Path)->io::Result<()> {
    let path=marker(folder)?;match fs::symlink_metadata(&path){Ok(_)=>Err(io::Error::new(io::ErrorKind::AlreadyExists,format!("Có journal thao tác trước: {}. Kiểm tra mọi bản dữ liệu trước khi xử lý thủ công; không tự xóa.",path.display()))),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e)}
}
impl Journal{
    pub fn begin(folder:&Path,archive:&Path,stage:&Path,action:&str)->io::Result<Self>{
        let path=marker(folder)?;check(folder)?;
        let mut file=OpenOptions::new().read(true).write(true).create_new(true).access_mode(0xc0010000).share_mode(0).custom_flags(0x00200000).open(&path)?;
        // Use a diagnostic-only representation with escaped path characters.
        // Contains no password, keys, decrypted data or executable commands.
        writeln!(file,"FileLock-Rust journal\naction={action}\nfolder={:?}\narchive={:?}\nstage={:?}",folder.as_os_str(),archive.as_os_str(),stage.as_os_str())?;
        file.sync_all()?;Ok(Self{file,path})
    }
    pub fn complete(self)->io::Result<()> {
        // Remove the exact marker through its held handle, not by pathname.
        win_fs::delete_marker(&self.file).map_err(|e|io::Error::new(e.kind(),format!("Thao tác dữ liệu đã hoàn tất nhưng không dọn được journal {}: {e}",self.path.display())))?;
        Ok(())
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn interrupted_marker_blocks_next_operation(){let mut b=[0;16];openssl::rand::rand_bytes(&mut b).unwrap();let p=std::env::temp_dir().join(format!("filelock-journal-{}",b.iter().map(|x|format!("{x:02x}")).collect::<String>()));fs::create_dir(&p).unwrap();let f=p.join("folder");let a=p.join("folder.lock");let stage=p.join("stage");let j=Journal::begin(&f,&a,&stage,"restore-copy").unwrap();assert!(Journal::begin(&f,&a,&stage,"restore-copy").is_err());drop(j);assert!(check(&f).is_err());let m=marker(&f).unwrap();let s=fs::read_to_string(&m).unwrap();assert!(s.contains("restore-copy"));assert!(s.contains("folder.lock"));fs::remove_file(&m).unwrap();Journal::begin(&f,&a,&stage,"restore-copy").unwrap().complete().unwrap();assert!(!m.exists());fs::remove_dir_all(p).unwrap();}
}
