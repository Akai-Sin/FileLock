//! Durable, no-overwrite operation marker. It is diagnostic, not authority for
//! deleting or moving user files. A failed or interrupted operation leaves the
//! marker and every remaining data copy in place. Never interpret untrusted
//! journal paths as commands. Only a completed, matching final pair may
//! clear a marker; all incomplete states still require manual inspection.
use crate::win_fs;
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write},os::windows::fs::OpenOptionsExt,path::{Path,PathBuf}};
pub struct Journal{file:File,path:PathBuf,action:String,stage_record:String}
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
        file.sync_all()?;Ok(Self{file,path,action:action.to_owned(),stage_record:format!("stage={:?}",stage.as_os_str())})
    }
    // Open only the marker derived from the caller-selected archive/folder.
    // Never use a path recorded in the marker to access the filesystem.
    pub(crate) fn open_completed_candidate(folder:&Path,archive:&Path)->io::Result<Option<Self>>{
        let path=marker(folder)?;
        match fs::symlink_metadata(&path){
            Err(e)if e.kind()==io::ErrorKind::NotFound=>return Ok(None),
            Err(e)=>return Err(e),Ok(m)=>win_fs::check(&m,false)?
        }
        let mut file=OpenOptions::new().read(true).access_mode(0x80010000).share_mode(0).custom_flags(0x00200000).open(&path)?;
        win_fs::inspect_file(&file)?;
        if file.metadata()?.len()>256*1024{return Err(io::Error::new(io::ErrorKind::InvalidData,"Journal quá lớn"));}
        let mut body=String::new();(&mut file).take(256*1024+1).read_to_string(&mut body)?;
        let mut lines=body.lines();
        let expected_folder=format!("folder={:?}",folder.as_os_str());
        let expected_archive=format!("archive={:?}",archive.as_os_str());
        let header=lines.next();
        let action=match lines.next(){Some("action=backup-copy")=>"backup-copy",Some("action=restore-copy")=>"restore-copy",Some("action=finalize-lock")=>"finalize-lock",Some("action=finalize-unlock")=>"finalize-unlock",_=>""};
        let folder_line=lines.next();let archive_line=lines.next();let stage_line=lines.next();
        if header!=Some("FileLock-Rust journal")||action.is_empty()||
            folder_line!=Some(expected_folder.as_str())||archive_line!=Some(expected_archive.as_str())||
            !stage_line.is_some_and(|x|x.starts_with("stage="))||lines.next().is_some(){
            return Err(io::Error::new(io::ErrorKind::InvalidData,"Journal không khớp đường dẫn đã chọn; giữ nguyên"));
        }
        Ok(Some(Self{file,path,action:action.to_owned(),stage_record:stage_line.unwrap().to_owned()}))
    }
    pub(crate) fn action(&self)->&str{&self.action}
    // Compare against a path derived independently from the selected archive.
    // Never parse or follow a path supplied by journal contents.
    pub(crate) fn matches_stage(&self,stage:&Path)->bool{self.stage_record==format!("stage={:?}",stage.as_os_str())}
    pub(crate) fn archive_interrupted_backup(self,history:&Path)->io::Result<()> {
        if self.action!="backup-copy"{return Err(io::Error::new(io::ErrorKind::InvalidData,"Journal không phải sao lưu đang dở"));}
        win_fs::rename_held(&self.file,history)
    }
    pub(crate) fn archive_interrupted_restore(self,history:&Path)->io::Result<()> {
        if !matches!(self.action.as_str(),"restore-copy"|"finalize-lock"){return Err(io::Error::new(io::ErrorKind::InvalidData,"Journal không phù hợp để thử lại khôi phục"));}
        // Rename only this exclusive marker, preserving its diagnostic contents.
        // No stage path from the marker is interpreted.
        win_fs::rename_held(&self.file,history)
    }
    // Explicit acknowledgement only, after the caller checks that the
    // restored directory exists and both archive and recovery are absent.
    // Preserve the marker as history, not proof that the contents are intact.
    pub(crate) fn archive_orphaned_unlock(self,archive:&Path,history:&Path)->io::Result<()> {
        if self.action!="finalize-unlock"||!self.matches_stage(archive){
            return Err(io::Error::new(io::ErrorKind::InvalidData,"Journal không phải bước hoàn tất mở khóa hợp lệ"));
        }
        win_fs::rename_held(&self.file,history)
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
