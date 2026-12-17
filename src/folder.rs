//! Streaming encrypted backup, verified restoration and explicit finalization.
//! Backup and restore-copy themselves retain every original data copy.
//! All published plaintext is extracted into a newly created
//! user+SYSTEM DACL-protected directory, after a full authentication pass.
use crate::{archive_path::safe_member,crypto::{self,MAX_STREAM},journal::{self,Journal},win_fs};
use openssl::hash::{Hasher,MessageDigest};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::{self,Read,Write},path::{Path,PathBuf},sync::{mpsc,Arc},time::{SystemTime,UNIX_EPOCH}};
use zeroize::{Zeroize,Zeroizing};
fn invalid(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
fn crypt(e:openssl::error::ErrorStack)->io::Error{io::Error::other(e)}
const MAX_ENTRIES:usize=1_000_000;
// Full transactions hold each verified object until removal/publication.
// Bound memory and kernel handles rather than releasing them prematurely.
const MAX_FINALIZE_HANDLES:usize=65_536;
fn check_finalize_count(count:usize)->io::Result<()>{
    if count>MAX_FINALIZE_HANDLES{return Err(invalid("Vượt giới hạn 65.536 mục cho một giao dịch khóa/mở khóa; giữ nguyên dữ liệu."));}
    Ok(())
}
fn check_absolute(p:&Path)->io::Result<()> {
    use std::path::Component;
    if !p.is_absolute()||p.file_name().is_none()||p.components().any(|c|matches!(c,Component::ParentDir)){return Err(invalid("Đường dẫn tuyệt đối không hợp lệ"));}
    #[cfg(windows)] {use std::path::Prefix; if !matches!(p.components().next(),Some(Component::Prefix(v)) if matches!(v.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_))){return Err(invalid("Chỉ hỗ trợ ổ đĩa cục bộ"));}}
    for c in p.components(){if let Component::Normal(n)=c{let n=n.to_str().ok_or_else(||invalid("Tên không phải Unicode"))?;if safe_member(n)?.len()!=1{return Err(invalid("Tên đường dẫn không hợp lệ"));}}}Ok(())
}
fn available(p:&Path)->io::Result<()> {match fs::symlink_metadata(p){Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e),Ok(_)=>Err(io::Error::new(io::ErrorKind::AlreadyExists,"Đích đã tồn tại; không ghi đè"))}}
fn present(path:&Path)->io::Result<bool>{match fs::symlink_metadata(path){Ok(_)=>Ok(true),Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e)}}
fn recovery_path(folder:&Path)->PathBuf{let mut name=folder.as_os_str().to_os_string();name.push(".lock-recovery");PathBuf::from(name)}
fn reject_legacy_recovery(folder:&Path)->io::Result<()>{available(&recovery_path(folder)).map_err(|e|io::Error::new(e.kind(),format!("Có .lock-recovery hoặc không xác minh được trạng thái: {e}. Giữ mọi bản dữ liệu.")))}
fn random_name(parent:&Path,prefix:&str)->io::Result<PathBuf>{let mut b=[0;16];openssl::rand::rand_bytes(&mut b).map_err(crypt)?;Ok(parent.join(format!("{prefix}{}",b.iter().map(|x|format!("{x:02x}")).collect::<String>()))) }
thread_local!{static HASH_BUFFER:std::cell::RefCell<Zeroizing<Vec<u8>>>=std::cell::RefCell::new(Zeroizing::new(vec![0;256*1024]));}
fn hash_reader(r:&mut impl Read)->io::Result<[u8;32]>{
    HASH_BUFFER.with(|cell|{
        let mut b=cell.borrow_mut();let mut h=Hasher::new(MessageDigest::sha256()).map_err(crypt)?;
        loop{let n=match r.read(&mut b[..]){Ok(n)=>n,Err(e)=>{b[..].zeroize();return Err(e)}};if n==0{break;}
            let result=h.update(&b[..n]).map_err(crypt);b[..n].zeroize();result?;
        }let mut a=[0;32];a.copy_from_slice(h.finish().map_err(crypt)?.as_ref());Ok(a)
    })
}
#[derive(Debug,PartialEq,Eq)] struct Entry{dir:bool,size:u64,modified:SystemTime,digest:Option<[u8;32]>}
fn scan(root:&Path)->io::Result<BTreeMap<String,Entry>>{scan_root(root,None,true)}
fn same_metadata(a:&BTreeMap<String,Entry>,b:&BTreeMap<String,Entry>)->bool{
    a.len()==b.len()&&a.iter().zip(b.iter()).all(|((an,ae),(bn,be))|an==bn&&ae.dir==be.dir&&ae.size==be.size&&ae.modified==be.modified)
}
fn io_workers()->usize{std::thread::available_parallelism().map(|n|n.get()).unwrap_or(2).clamp(1,8)}
// FlushFileBuffers and small-file creation spend much of their time waiting
// on I/O. Allow more in-flight requests than CPU-bound hash workers, while
// keeping memory, outstanding handles and disk concurrency strictly bounded.
pub fn restore_writer_count()->usize{io_workers().saturating_mul(4).clamp(4,16)}
// Flush workers are I/O-bound. Separate file creation from the durability
// barrier so a slow flush does not starve the decrypt/TAR writer pipeline.
fn restore_flush_count()->usize{io_workers().saturating_mul(8).clamp(8,32)}
const MAX_DEFERRED_RESTORE_HANDLES:usize=8192;
// Bounded fresh scan waves, with original ancestor directory handles retained
// until each file has been inspected. No cached digest or path-only validation.
type ScanJob=(String,PathBuf,Vec<Arc<File>>);
#[derive(Clone,Copy)]
struct ScanMode{hash:bool,exclusive:bool}
fn scan_root(root:&Path,existing:Option<&File>,hash_contents:bool)->io::Result<BTreeMap<String,Entry>>{
    scan_with_mode(root,existing,ScanMode{hash:hash_contents,exclusive:false})
}
fn scan_with_mode(root:&Path,existing:Option<&File>,mode:ScanMode)->io::Result<BTreeMap<String,Entry>>{
    fn inspect(p:&Path,mode:ScanMode)->io::Result<Entry>{
        let mut held=(if mode.exclusive{win_fs::pin_exclusive_read(p)}else{win_fs::pin(p,false)}).map_err(|e|crate::conflicts::source_error(p,e))?;
        let m=held.metadata()?;let modified=m.modified()?;let size=m.len();
        let digest=if mode.hash{Some(hash_reader(&mut held)?)}else{None};let after=held.metadata()?;
        if after.modified()?!=modified||after.len()!=size{return Err(invalid("Nguồn thay đổi trong lúc đọc"));}
        Ok(Entry{dir:false,size,modified,digest})
    }
    fn flush(jobs:&mut Vec<ScanJob>,out:&mut BTreeMap<String,Entry>,sum:&mut u64,mode:ScanMode)->io::Result<()>{
        if jobs.is_empty(){return Ok(());}
        // Dynamic work distribution avoids one worker receiving every large
        // file while the others finish tiny files and sit idle.
        let workers=io_workers().min(jobs.len());
        let next=std::sync::atomic::AtomicUsize::new(0);
        let results=std::thread::scope(|scope|->io::Result<Vec<(String,Entry)>>{
            let mut tasks=Vec::new();let jobs=&jobs[..];let next=&next;
            for _ in 0..workers{tasks.push(scope.spawn(move||->io::Result<Vec<(String,Entry)>>{
                let mut rows=Vec::new();
                loop{let i=next.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                    let Some((name,p,_pins))=jobs.get(i)else{break;};
                    rows.push((name.clone(),inspect(p,mode)?));
                }Ok(rows)
            }));}
            let mut rows=Vec::new();for task in tasks{rows.extend(task.join().map_err(|_|invalid("Worker kiểm tra bị gián đoạn"))??);}Ok(rows)
        })?;
        for (name,e) in results{*sum=sum.checked_add(e.size).filter(|n|*n<=MAX_STREAM).ok_or_else(||invalid("Vượt giới hạn 1 TiB"))?;out.insert(name,e);}
        jobs.clear();Ok(())
    }
    fn walk(p:&Path,name:String,dir:bool,out:&mut BTreeMap<String,Entry>,sum:&mut u64,count:&mut usize,existing:Option<&File>,pins:&mut Vec<Arc<File>>,jobs:&mut Vec<ScanJob>,mode:ScanMode)->io::Result<()>{
        if *count>=MAX_ENTRIES||name.matches('/').count()>128{return Err(invalid("Quá nhiều tệp"));}*count+=1;
        if !dir{jobs.push((name,p.to_owned(),pins.clone()));if jobs.len()>=256{flush(jobs,out,sum,mode)?;}return Ok(());}
        let held=Arc::new(match existing{Some(f)=>f.try_clone()?,None=>win_fs::pin(p,true)?});let modified=held.metadata()?.modified()?;
        out.insert(name.clone(),Entry{dir:true,size:0,modified,digest:None});pins.push(held);
        let mut children=fs::read_dir(p)?.collect::<Result<Vec<_>,_>>()?;children.sort_by_key(|e|e.file_name());
        for c in children{let part=c.file_name().into_string().map_err(|_|invalid("Tên không phải Unicode"))?;if safe_member(&part)?.len()!=1{return Err(invalid("Tên tệp không hợp lệ"));}let full=if name.is_empty(){part}else{format!("{name}/{part}")};let path=c.path();let m=fs::symlink_metadata(&path)?;walk(&path,full,m.is_dir(),out,sum,count,None,pins,jobs,mode)?;}
        pins.pop();Ok(())
    }
    let mut out=BTreeMap::new();let mut sum=0;let mut count=0;let mut jobs=Vec::new();let mut pins=Vec::new();
    walk(root,String::new(),true,&mut out,&mut sum,&mut count,existing,&mut pins,&mut jobs,mode)?;flush(&mut jobs,&mut out,&mut sum,mode)?;
    let mut names=std::collections::BTreeSet::new();for n in out.keys(){if !names.insert(n.to_lowercase()){return Err(invalid("Trùng tên không phân biệt hoa thường"));}}Ok(out)
}
struct HashingReader<R>{r:R,h:Hasher}
impl<R:Read> Read for HashingReader<R>{fn read(&mut self,b:&mut[u8])->io::Result<usize>{let n=self.r.read(b)?;self.h.update(&b[..n]).map_err(crypt)?;Ok(n)}}
// TAR's generic copy loop may request small reads. Reuse a bounded
// zeroizing buffer across files so the underlying file is read in larger
// chunks without altering the authenticated TAR bytes or snapshot checks.
struct SourceReadAhead<'a,R>{inner:R,buf:&'a mut [u8],pos:usize,end:usize}
impl<'a,R:Read> SourceReadAhead<'a,R>{
    fn new(inner:R,buf:&'a mut [u8])->Self{Self{inner,buf,pos:0,end:0}}
}
impl<R:Read> Read for SourceReadAhead<'_,R>{
    fn read(&mut self,out:&mut [u8])->io::Result<usize>{
        if out.is_empty(){return Ok(0);}
        if self.pos==self.end{
            self.pos=0;self.end=0;
            if out.len()>=self.buf.len(){return self.inner.read(out);}
            self.end=match self.inner.read(self.buf){
                Ok(n)=>n,
                Err(e)=>{self.buf.zeroize();return Err(e);}
            };
        }
        let n=out.len().min(self.end-self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos+n]);
        self.buf[self.pos..self.pos+n].zeroize();self.pos+=n;Ok(n)
    }
}
impl<R> Drop for SourceReadAhead<'_,R>{
    fn drop(&mut self){self.buf[self.pos..self.end].zeroize();}
}
fn write_tar<W:Write>(root:&Path,entries:&mut BTreeMap<String,Entry>,out:W)->io::Result<()> {
    let mut tar=tar::Builder::new(out);
    let mut source_buf=Zeroizing::new(vec![0u8;1024*1024]);
    // Reuse pinned parent chains for adjacent entries in the same directory.
    let mut pinned_parent:Option<(PathBuf,Vec<File>)>=None;
    for (name,e) in entries{
        let parts=safe_member(name)?;let path=parts.iter().fold(root.to_path_buf(),|p,c|p.join(c));let parent=path.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?;
        if pinned_parent.as_ref().is_none_or(|(p,_)|p!=parent){let pins=win_fs::pin_parents(parent)?;pinned_parent=Some((parent.to_owned(),pins));}
        let mut f=win_fs::pin(&path,e.dir).map_err(|err|crate::conflicts::source_error(&path,err))?;let m=f.metadata()?;if m.modified()?!=e.modified||(!e.dir&&m.len()!=e.size){return Err(invalid("Nguồn đã thay đổi"));}
        // PAX path preserves Unicode/long names; GNU header supports sizes >8 GiB.
        let duration=e.modified.duration_since(UNIX_EPOCH).map_err(|_|invalid("Thời gian trước 1970 chưa hỗ trợ tạo bản mã hóa"))?;
        let time=format!("{}.{:09}",duration.as_secs(),duration.subsec_nanos());
        let tar_name=if name.is_empty(){"."}else{name.as_str()};tar.append_pax_extensions([("path",tar_name.as_bytes()),("mtime",time.as_bytes())])?;
        let mut header=tar::Header::new_gnu();header.set_entry_type(if e.dir{tar::EntryType::Directory}else{tar::EntryType::Regular});header.set_mode(if e.dir{0o700}else{0o600});header.set_uid(0);header.set_gid(0);header.set_size(e.size);header.set_mtime(e.modified.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs());
        if e.dir{tar.append_data(&mut header,"entry",io::empty())?;}else{
            let mut r=HashingReader{r:SourceReadAhead::new((&mut f).take(e.size),&mut source_buf[..]),h:Hasher::new(MessageDigest::sha256()).map_err(crypt)?};tar.append_data(&mut header,"entry",&mut r)?;
            if r.r.inner.limit()!=0||r.r.pos!=r.r.end{return Err(invalid("Nguồn bị cắt ngắn"));}
            let mut digest=[0u8;32];digest.copy_from_slice(r.h.finish().map_err(crypt)?.as_ref());drop(r);
            let after=f.metadata()?;if after.len()!=e.size||after.modified()?!=e.modified||e.digest.is_some_and(|d|d!=digest){return Err(invalid("Nội dung nguồn thay đổi"));}
            // Normal full lock obtains the hash from the exact bytes entering
            // the TAR; the finalizer independently rereads the pinned source
            // before any deletion. No unverified digest can authorize removal.
            e.digest=Some(digest);
        }
    }tar.finish()
}
/// Creates sibling `folder.lock`, keeping the complete source untouched.
pub fn backup(folder:&Path,password:&[u8])->io::Result<PathBuf>{
    backup_inner(folder,password,false,false,None).map(|v|v.path)
}
/// Full lock preflight: enforce the handle budget before creating a journal
/// or archive. The finalizer independently checks the actual remaining tree.
pub fn backup_for_lock(folder:&Path,password:&[u8])->io::Result<PathBuf>{
    backup_inner(folder,password,true,false,None).map(|v|v.path)
}
pub fn backup_interactive(folder:&Path,password:&[u8],finalize:bool,ask:&mut dyn FnMut(crate::conflicts::Prompt)->bool,report:&mut dyn FnMut(&str))->io::Result<PathBuf>{
    backup_inner(folder,password,finalize,false,Some((ask,report))).map(|v|v.path)
}
/// Opaque transaction: reuse the derived key only within this operation.
pub struct PreparedLock{path:PathBuf,session:crypto::ArchiveSession,expected:crypto::Verified,manifest:Extracted}
impl PreparedLock{
    pub fn path(&self)->&Path{&self.path}
    pub fn finish(self)->io::Result<crate::archive_guard::ArchiveGuard>{self.finish_interactive(&mut |_|{})}
    pub fn finish_interactive(self,report:&mut dyn FnMut(&str))->io::Result<crate::archive_guard::ArchiveGuard>{
        finalize_lock_inner(&self.path,&[],Some((self.session,self.expected,self.manifest)),report)
    }
}
pub fn prepare_lock_interactive(folder:&Path,password:&[u8],ask:&mut dyn FnMut(crate::conflicts::Prompt)->bool,report:&mut dyn FnMut(&str))->io::Result<PreparedLock>{
    backup_inner(folder,password,true,true,Some((ask,report)))
}
fn backup_inner(folder:&Path,password:&[u8],finalize:bool,defer_verify:bool,mut interaction:Option<(&mut dyn FnMut(crate::conflicts::Prompt)->bool,&mut dyn FnMut(&str))>)->io::Result<PreparedLock>{
    check_absolute(folder)?;
    if folder.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(invalid("Đổi tên thư mục để không kết thúc bằng .lock; hậu tố này dành cho archive."));}let parent=folder.parent().ok_or_else(||invalid("Không hỗ trợ thư mục gốc"))?;let _parents=win_fs::pin_parents(parent)?;let _root=win_fs::pin(folder,true)?;win_fs::guard_user_data(folder)?;
    let mut name=folder.file_name().ok_or_else(||invalid("Thiếu tên thư mục"))?.to_os_string();name.push(".lock");let dest=parent.join(name);available(&dest)?;reject_legacy_recovery(folder)?;
    if let Some((ask,report))=interaction.as_mut(){crate::conflicts::prepare(folder,*ask,*report)?;report("Đang quét thư mục nguồn…");}
    let started=std::time::Instant::now();
    // Detect even shared readers before creating a journal or a temporary archive.
    // A retry always starts from a fresh tree, including files opened meanwhile.
    let mode=ScanMode{hash:!defer_verify,exclusive:finalize&&interaction.is_some()};
    let mut retries=0;
    let mut before=loop{
        match scan_with_mode(folder,None,mode){
            Ok(v)=>break v,
            Err(e)=>{
                let path=e.get_ref().and_then(|e|e.downcast_ref::<crate::conflicts::SourceConflict>()).map(|e|e.path.clone());
                match (path,interaction.as_mut()){
                    (Some(p),Some((ask,report))) if retries<8=>{
                        retries+=1;
                        report("Phát hiện xung đột truy cập. Đang kiểm tra tiến trình…");
                        crate::conflicts::resolve(folder,&p,*ask,*report)?;
                        crate::conflicts::wait_for_apps(folder,*ask)?;
                        report("Đang kiểm tra lại thư mục…");
                    },
                    _=>return Err(e)
                }
            }
        }
    };
    if finalize{check_finalize_count(before.len())?;}
    let mut bytes=0u64;
    for e in before.values(){
        bytes=bytes.checked_add(e.size).filter(|n|*n<=MAX_STREAM).ok_or_else(||invalid("Dung lượng vượt 1 TiB của định dạng Rust"))?;
    }
    if let Some((_,report))=interaction.as_mut(){report(&format!("Đã quét {} mục bên trong thư mục nguồn ({:.2} MiB) trong {:.2} giây.",before.len().saturating_sub(1),bytes as f64/1048576.,started.elapsed().as_secs_f64()));}
    // If no published archive exists, preserve an old backup marker and
    // partial encrypted stage, then start a fresh backup from the full source.
    if let Some(old)=Journal::open_completed_candidate(folder,&dest)?{
        available(&dest)?;
        old.archive_interrupted_backup(&random_name(parent,".lock-journal-history-")?)?;
    }let tmp=random_name(parent,".lock-backup-")?;let marker=Journal::begin(folder,&dest,&tmp,"backup-copy")?;
    let result=(||{
        let mut opt=OpenOptions::new();opt.create_new(true).read(true).write(true);
        #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;opt.access_mode(0xc0010000).share_mode(1).custom_flags(0x00200000);}
        let mut output=opt.open(&tmp)?;
        if let Some((_,report))=interaction.as_mut(){report("Đang mã hóa dữ liệu và tính SHA-256…");}
        let started=std::time::Instant::now();
        // Overlap pinned source reads/TAR assembly with AES-GCM and archive
        // writes. The producer must succeed before the result can be published.
        let (expected,mut session)=encode_folder_pipeline(folder,&mut before,&mut output,password)?;
        output.sync_all()?;
        if let Some((_,report))=interaction.as_mut(){report(&format!("Đã mã hóa, ghi và đồng bộ tệp tạm trong {:.2} giây.",started.elapsed().as_secs_f64()));}
        let started=std::time::Instant::now();
        // Copy-only operations keep the original full snapshot checks.
        // Full lock will verify every source digest again under deletion
        // handles; a metadata-only second scan detects changes early.
        if defer_verify{
            if !same_metadata(&before,&scan_root(folder,None,false)?){return Err(invalid("Thư mục thay đổi; giữ nguyên dữ liệu gốc"));}
        }else if scan(folder)?!=before{return Err(invalid("Thư mục thay đổi; giữ nguyên dữ liệu gốc"));}
        let mut manifest=Extracted::default();
        for (name,e) in &before{
            if e.dir{if !name.is_empty(){manifest.dirs.insert(name.to_lowercase(),name.clone());}}
            else{manifest.files.insert(name.clone(),e.digest.ok_or_else(||invalid("Thiếu SHA-256 nguồn"))?);}
        }
        // Full prepared lock authenticates once on the final held archive before any removal; standalone copies still verify before publication.
        if !defer_verify&&session.verify(&mut output)?!=expected{return Err(invalid("Bản mã hóa không khớp"));}
        if interaction.is_some(){crate::conflicts::recheck(folder)?;}
        win_fs::rename_held(&output,&dest)?;
        marker.complete()?;if let Some((_,report))=interaction.as_mut(){report(&format!("Đã kiểm tra lại nguồn và tạo tệp .lock trong {:.2} giây.",started.elapsed().as_secs_f64()));}Ok(PreparedLock{path:dest.clone(),session,expected,manifest})
    })();result.map_err(|e:io::Error|io::Error::new(e.kind(),format!("{e}; nếu tồn tại, bản mã tạm: {}. Dữ liệu nguồn không bị xóa.",tmp.display())))
}
// A bounded block pipe avoids a channel message per tiny TAR write.
// Plaintext is zeroized on all ownership/drop paths, and is never persisted.
struct TarPipeWriter{
    tx:mpsc::SyncSender<Zeroizing<Vec<u8>>>,
    pending:Zeroizing<Vec<u8>>,
}
impl TarPipeWriter{
    fn new(tx:mpsc::SyncSender<Zeroizing<Vec<u8>>>)->Self{
        Self{tx,pending:Zeroizing::new(Vec::with_capacity(crypto::BLOCK))}
    }
    fn emit(&mut self)->io::Result<()>{
        if self.pending.is_empty(){return Ok(());}
        let block=std::mem::replace(&mut self.pending,Zeroizing::new(Vec::with_capacity(crypto::BLOCK)));
        self.tx.send(block).map_err(|_|io::Error::new(io::ErrorKind::BrokenPipe,"Mã hóa đã dừng"))
    }
}
impl Write for TarPipeWriter{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        let n=bytes.len().min(crypto::BLOCK-self.pending.len());
        self.pending.extend_from_slice(&bytes[..n]);
        if self.pending.len()==crypto::BLOCK{self.emit()?;}
        Ok(n)
    }
    fn flush(&mut self)->io::Result<()>{self.emit()}
}
fn encode_folder_pipeline(folder:&Path,entries:&mut BTreeMap<String,Entry>,output:&mut File,password:&[u8])->io::Result<(crypto::Verified,crypto::ArchiveSession)>{
    let (tx,rx)=mpsc::sync_channel(2);
    std::thread::scope(|scope|{
        let producer=scope.spawn(move||->io::Result<()>{
            let mut writer=TarPipeWriter::new(tx);
            write_tar(folder,entries,&mut writer)?;
            writer.flush()
        });
        // No publication on a producer error, even if a partial stream
        // was encoded. Disconnect before joining on a consumer error.
        let encoded=crypto::encode_with_session(output,password,|sink|{
            while let Ok(block)=rx.recv(){sink.write_all(&block[..])?;}
            Ok(())
        });
        drop(rx);
        let produced=producer.join().map_err(|_|invalid("Worker đọc nguồn bị gián đoạn"))?;
        match encoded{Ok(value)=>{produced?;Ok(value)},Err(e)=>Err(e)}
    })
}
// Bounded in-memory pipe. No plaintext TAR file is written. Errors on the
// consumer side disconnect the writer and let the scoped thread finish.
struct Sender(mpsc::SyncSender<Zeroizing<Vec<u8>>>);
impl Write for Sender{fn write(&mut self,b:&[u8])->io::Result<usize>{if b.is_empty(){return Ok(0);}self.0.send(Zeroizing::new(b.to_vec())).map_err(|_|io::Error::new(io::ErrorKind::BrokenPipe,"Khôi phục dừng"))?;Ok(b.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
struct Receiver{rx:mpsc::Receiver<Zeroizing<Vec<u8>>>,b:Zeroizing<Vec<u8>>,pos:usize}
impl Read for Receiver{fn read(&mut self,out:&mut[u8])->io::Result<usize>{if out.is_empty(){return Ok(0);}if self.pos==self.b.len(){match self.rx.recv(){Ok(b)=>{self.b=b;self.pos=0;},Err(_)=>return Ok(0)}}let n=out.len().min(self.b.len()-self.pos);out[..n].copy_from_slice(&self.b[self.pos..self.pos+n]);self.pos+=n;Ok(n)}}
#[derive(Default)] struct Extracted {dirs:BTreeMap<String,String>,files:BTreeMap<String,[u8;32]>,file_keys:std::collections::BTreeSet<String>,root_time:Option<SystemTime>}
fn ensure_dir(stage:&Path,parts:&[&str],out:&mut Extracted,pins:&mut Vec<File>,write_disk:bool)->io::Result<PathBuf>{let mut p=stage.to_path_buf();for i in 0..parts.len(){p.push(parts[i]);let name=parts[..=i].join("/");let key=name.to_lowercase();if let Some(old)=out.dirs.get(&key){if old!=&name{return Err(invalid("Tên thư mục trùng hoa/thường"));}continue;}if out.dirs.len()+out.files.len()>=MAX_ENTRIES{return Err(invalid("Quá nhiều mục"));}if out.file_keys.contains(&key){return Err(invalid("Xung đột tên tệp và thư mục"));}if write_disk{fs::create_dir(&p)?;pins.push(win_fs::pin(&p,true)?);}out.dirs.insert(key,name);}Ok(p)}
// Parse a deliberately narrow TAR dialect: regular files, directories, local
// PAX path/size/timestamp metadata. The original writer uses PAX. Do not
// let a malformed extension allocate arbitrary memory or expand a sparse file.
const MAX_PAX:usize=128*1024;
#[derive(Default)] struct Pax {path:Option<String>,size:Option<u64>,mtime:Option<SystemTime>}
fn pax_time(s:&str)->io::Result<SystemTime>{
    let v=s.parse::<f64>().map_err(|_|invalid("PAX mtime không hợp lệ"))?;
    if !v.is_finite()||v.abs()>253_402_300_799.0{return Err(invalid("PAX mtime ngoài giới hạn"));}
    let d=std::time::Duration::try_from_secs_f64(v.abs()).map_err(|_|invalid("PAX mtime không hợp lệ"))?;
    (if v<0.0{UNIX_EPOCH.checked_sub(d)}else{UNIX_EPOCH.checked_add(d)}).ok_or_else(||invalid("PAX mtime không hợp lệ"))
}
fn parse_pax(b:&[u8])->io::Result<Pax>{
    let mut p=Pax::default();let mut at=0;let mut keys=std::collections::BTreeSet::new();
    while at<b.len(){let split=b[at..].iter().position(|c|*c==b' ').ok_or_else(||invalid("PAX thiếu độ dài"))?;
        if split==0||split>10{return Err(invalid("PAX độ dài không hợp lệ"));}
        let count=std::str::from_utf8(&b[at..at+split]).ok().and_then(|s|s.parse::<usize>().ok()).ok_or_else(||invalid("PAX độ dài không hợp lệ"))?;
        if count<=split+3||count>b.len()-at||b[at+count-1]!=b'\n'{return Err(invalid("PAX bản ghi không hợp lệ"));}
        let record=std::str::from_utf8(&b[at+split+1..at+count-1]).map_err(|_|invalid("PAX không phải Unicode"))?;
        let (k,v)=record.split_once('=').ok_or_else(||invalid("PAX thiếu giá trị"))?;if !keys.insert(k){return Err(invalid("PAX trường trùng"));}
        match k{"path"=>p.path=Some(v.to_owned()),"size"=>p.size=Some(v.parse().map_err(|_|invalid("PAX size không hợp lệ"))?),"mtime"=>p.mtime=Some(pax_time(v)?),"uid"|"gid"|"uname"|"gname"|"atime"|"ctime"=>{},_=>return Err(invalid("PAX metadata không được hỗ trợ"))};at+=count;
    }Ok(p)
}
fn padding<R:Read>(input:&mut R,size:u64)->io::Result<()> {let mut b=[0u8;512];let n=((512-size%512)%512)as usize;input.read_exact(&mut b[..n])?;if b[..n].iter().any(|x|*x!=0){return Err(invalid("TAR padding không hợp lệ"));}Ok(())}
// Persistent bounded writer pool overlaps authenticated TAR parsing with
// small-file writes and durable per-file flushes. Never spawn per file or
// accumulate an unbounded plaintext queue. The pool joins before directory
// pins are released, including on parser or worker failure.
type RestoreJob=(PathBuf,Zeroizing<Vec<u8>>,Option<SystemTime>);
fn write_restored_file(path:&Path)->io::Result<File>{
    let mut opts=OpenOptions::new();opts.create_new(true).read(true).write(true);
    #[cfg(windows)] {use std::os::windows::fs::OpenOptionsExt;opts.share_mode(1).custom_flags(0x00200000);}
    opts.open(path)
}
// Keep the exact written file handles until a successful durability barrier.
// Cap deferred handles to avoid exhausting system resources. If unavailable
// or the volume flush fails, synchronize every retained file individually.
// Large files may take seconds to flush. In per-file mode overlap that
// work with subsequent authenticated extraction. Only one disk flush worker
// and a queue of two files; never publish before joining successfully.
struct LargeFlush{
    sender:Option<mpsc::SyncSender<File>>,
    worker:Option<std::thread::JoinHandle<io::Result<()>>>,
}
impl LargeFlush{
    fn new()->Self{Self::new_with(|f|f.sync_all())}
    fn new_with(sync:fn(&File)->io::Result<()>)->Self{
        let (tx,rx)=mpsc::sync_channel::<File>(2);
        let worker=std::thread::spawn(move||->io::Result<()>{
            while let Ok(file)=rx.recv(){sync(&file)?;}
            Ok(())
        });
        Self{sender:Some(tx),worker:Some(worker)}
    }
    fn send(&self,file:File)->io::Result<()>{
        self.sender.as_ref().ok_or_else(||invalid("Hàng đợi flush tệp lớn đã đóng"))?.send(file).map_err(|_|invalid("Worker flush tệp lớn thất bại"))
    }
    fn join(&mut self)->io::Result<()>{
        self.sender.take();
        match self.worker.take(){Some(w)=>w.join().map_err(|_|invalid("Worker flush tệp lớn bị gián đoạn"))?,None=>Ok(())}
    }
}
impl Drop for LargeFlush{fn drop(&mut self){let _=self.join();}}
struct RestoreDurability{
    volume:Option<File>,
    pending:std::sync::Mutex<Vec<File>>,
    large:std::sync::Mutex<Option<LargeFlush>>,
}
impl RestoreDurability{
    fn new(volume:Option<File>)->Self{Self{volume,pending:std::sync::Mutex::new(Vec::new()),large:std::sync::Mutex::new(None)}}
    fn commit_sized(&self,file:File,size:u64)->io::Result<()>{
        if self.volume.is_none()&&size>=64*1024*1024{
            let mut large=self.large.lock().map_err(|_|invalid("Hàng đợi flush tệp lớn bị gián đoạn"))?;
            return large.get_or_insert_with(LargeFlush::new).send(file);
        }
        self.commit(file)
    }
    fn commit(&self,file:File)->io::Result<()>{
        // Defer in both modes: buffered writes can be coalesced by NTFS
        // before explicit flushes. Keep the exact handle; never reopen by
        // path for durability. Overflow is flushed synchronously.
        {
            let mut pending=self.pending.lock().map_err(|_|invalid("Hàng đợi flush bị gián đoạn"))?;
            if pending.len()<MAX_DEFERRED_RESTORE_HANDLES{pending.push(file);return Ok(());}
        }
        file.sync_all()
    }
    fn finish(&self)->io::Result<&'static str>{
        self.finish_with(|volume|volume.sync_all())
    }
    fn finish_with(&self,flush_volume:impl FnOnce(&File)->io::Result<()>)->io::Result<&'static str>{
        // Worker errors propagate before publication; Drop joins on all
        // early-error paths while the staging root is still held.
        if let Some(mut large)=self.large.lock().map_err(|_|invalid("Worker flush tệp lớn bị gián đoạn"))?.take(){large.join()?;}
        let mut pending=self.pending.lock().map_err(|_|invalid("Hàng đợi flush bị gián đoạn"))?;
        if let Some(volume)=&self.volume{
            if flush_volume(volume).is_ok(){pending.clear();return Ok("Volume NTFS");}
        }
        // Preserve all exact handles on fallback; a failure aborts publication.
        let files=std::mem::take(&mut *pending);drop(pending);
        let workers=restore_flush_count().min(files.len().max(1));
        let next=std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope|->io::Result<()>{
            let mut tasks=Vec::new();
            let files=&files;let next=&next;
            for _ in 0..workers{tasks.push(scope.spawn(move||->io::Result<()>{
                loop{
                    let index=next.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                    let Some(file)=files.get(index)else{break;};
                    file.sync_all()?;
                }Ok(())
            }));}
            let mut result=Ok(());
            for task in tasks{
                let r=task.join().map_err(|_|invalid("Worker flush bị gián đoạn")).and_then(|r|r);
                if result.is_ok(){result=r;}
            }result
        })?;
        Ok("Từng tệp")
    }
}
struct RestorePool{
    sender:Option<mpsc::SyncSender<RestoreJob>>,
    workers:Vec<std::thread::JoinHandle<io::Result<()>>>,
}
impl RestorePool{
    fn new(durability:Arc<RestoreDurability>)->Self{
        // At most 64 queued small files (16 MiB), plus up to eight per worker.
        // Group writes before the durability barrier to let the filesystem
        // coalesce dirty pages. Without a volume barrier every file is sync_all'ed.
        let (tx,rx)=mpsc::sync_channel::<RestoreJob>(64);
        let rx=Arc::new(std::sync::Mutex::new(rx));let mut workers=Vec::new();
        for _ in 0..restore_writer_count(){
            let rx=Arc::clone(&rx);let durability=Arc::clone(&durability);
            workers.push(std::thread::spawn(move||->io::Result<()>{
                loop{
                    let batch={
                        let queue=rx.lock().map_err(|_|invalid("Hàng đợi khôi phục bị gián đoạn"))?;
                        let Ok(first)=queue.recv() else{break;};
                        let mut batch=Vec::with_capacity(8);batch.push(first);
                        for _ in 1..8{match queue.try_recv(){Ok(job)=>batch.push(job),Err(_)=>break}}
                        batch
                    };
                    let mut written=Vec::with_capacity(batch.len());
                    for (path,data,mtime) in batch{
                        let mut f=write_restored_file(&path)?;f.write_all(&data)?;
                        if let Some(t)=mtime{f.set_modified(t)?;}
                        written.push(f);
                    }
                    for f in written{durability.commit(f)?;}
                }Ok(())
            }));
        }
        Self{sender:Some(tx),workers}
    }
    fn send(&self,job:RestoreJob)->io::Result<()>{
        self.sender.as_ref().ok_or_else(||invalid("Hàng đợi đã đóng"))?.send(job).map_err(|_|invalid("Worker khôi phục đã dừng"))
    }
    fn join(&mut self)->io::Result<()>{
        self.sender.take();let mut result=Ok(());
        for worker in self.workers.drain(..){
            let r=worker.join().map_err(|_|invalid("Worker khôi phục bị gián đoạn")).and_then(|r|r);
            if result.is_ok(){result=r;}
        }result
    }
}
impl Drop for RestorePool{fn drop(&mut self){let _=self.join();}}
fn extract<R:Read>(input:&mut R,stage:&Path,durability:Option<&Arc<RestoreDurability>>)->io::Result<Extracted>{
    let write_disk=durability.is_some();
    let mut out=Extracted::default();let mut pins=Vec::new();let mut seen=std::collections::BTreeSet::new();let mut sum=0u64;let mut pax:Option<Pax>=None;let mut directory_times=Vec::new();let mut pool=durability.map(|d|RestorePool::new(Arc::clone(d)));let mut read_buf=Zeroizing::new(vec![0u8;1024*1024]);
    loop{let mut raw=[0u8;512];input.read_exact(&mut raw)?;
        if raw.iter().all(|b|*b==0){if pax.is_some(){return Err(invalid("PAX thiếu mục dữ liệu"));}input.read_exact(&mut raw)?;if raw.iter().any(|b|*b!=0){return Err(invalid("TAR thiếu kết thúc"));}let mut tail=Zeroizing::new(vec![0u8;64*1024]);loop{let n=input.read(&mut tail)?;if n==0{break;}if tail[..n].iter().any(|b|*b!=0){return Err(invalid("Dữ liệu thừa sau TAR"));}}break;}
        let header=tar::Header::from_byte_slice(&raw);let sum_header=raw[..148].iter().chain(raw[156..].iter()).map(|x|*x as u32).sum::<u32>()+8*32;
        if header.cksum()?!=sum_header{return Err(invalid("TAR checksum sai"));}
        let kind=header.entry_type();let raw_size=header.entry_size()?;
        if kind.is_pax_local_extensions(){if pax.is_some()||raw_size==0||raw_size>MAX_PAX as u64{return Err(invalid("PAX vượt giới hạn hoặc bị lặp"));}let mut b=Zeroizing::new(vec![0u8;raw_size as usize]);input.read_exact(&mut b)?;pax=Some(parse_pax(&b)?);padding(input,raw_size)?;continue;}
        if !kind.is_file()&&!kind.is_dir(){return Err(invalid("Loại TAR không được hỗ trợ"));}
        let meta=pax.take().unwrap_or_default();let name=match meta.path{Some(n)=>n,None=>String::from_utf8(header.path_bytes().into_owned()).map_err(|_|invalid("Tên TAR không phải Unicode"))?};
        let name=if kind.is_dir(){name.strip_suffix('/').unwrap_or(&name)}else{&name};if name.is_empty(){return Err(invalid("Tên TAR rỗng"));}
        let parts=safe_member(name)?;if parts.len()>128{return Err(invalid("Cấu trúc thư mục quá sâu"));}let key=parts.join("/").to_lowercase();if seen.len()>=MAX_ENTRIES||!seen.insert(key){return Err(invalid("Trùng mục TAR hoặc quá nhiều mục"));}
        if meta.size.is_some_and(|n|raw_size!=0&&raw_size!=n){return Err(invalid("TAR/PAX size không khớp"));}let size=meta.size.unwrap_or(raw_size);let mtime=meta.mtime.or_else(||header.mtime().ok().and_then(|t|UNIX_EPOCH.checked_add(std::time::Duration::from_secs(t))));
        if kind.is_dir(){if size!=0{return Err(invalid("Kích thước thư mục TAR không hợp lệ"));}let path=ensure_dir(stage,&parts,&mut out,&mut pins,write_disk)?;if write_disk{if let Some(t)=mtime{directory_times.push((path,t));}}continue;}
        if parts.is_empty(){return Err(invalid("Tệp TAR không có tên"));}sum=sum.checked_add(size).filter(|n|*n<=MAX_STREAM).ok_or_else(||invalid("Vượt giới hạn 1 TiB"))?;
        let parent=ensure_dir(stage,&parts[..parts.len()-1],&mut out,&mut pins,write_disk)?;
        let name=parts.join("/");let file_key=name.to_lowercase();
        if out.dirs.contains_key(&file_key)||out.dirs.len()+out.files.len()>=MAX_ENTRIES||!out.file_keys.insert(file_key){return Err(invalid("Xung đột tên hoặc quá nhiều mục TAR"));}
        let mut r=HashingReader{r:(&mut *input).take(size),h:Hasher::new(MessageDigest::sha256()).map_err(crypt)?};
        let count=if write_disk{
            let path=parent.join(parts[parts.len()-1]);
            if size<=256*1024{
                let mut data=Zeroizing::new(vec![0u8;size as usize]);r.read_exact(&mut data[..])?;
                pool.as_ref().ok_or_else(||invalid("Thiếu worker khôi phục"))?.send((path,data,mtime))?;size
            }else{
                let mut f=write_restored_file(&path)?;let mut count=0u64;
                // Explicit large reusable buffer instead of generic io::copy
                // small-buffer dispatch for the TAR/pipe wrapper.
                while count<size{
                    let n=r.read(&mut read_buf[..])?;if n==0{return Err(invalid("TAR bị cắt ngắn"));}
                    f.write_all(&read_buf[..n])?;read_buf[..n].zeroize();count+=n as u64;
                }
                if let Some(t)=mtime{f.set_modified(t)?;}durability.ok_or_else(||invalid("Thiếu chế độ flush"))?.commit_sized(f,size)?;count
            }
        }else{
            // Read-only verification: no plaintext archive or staging files.
            let mut count=0u64;
            loop{let n=r.read(&mut read_buf[..])?;if n==0{break;}count+=n as u64;read_buf[..n].zeroize();}count
        };
        if count!=size{return Err(invalid("TAR bị cắt ngắn"));}
        let mut hash=[0;32];hash.copy_from_slice(r.h.finish().map_err(crypt)?.as_ref());drop(r);padding(input,size)?;
        out.files.insert(name,hash);
    }
    if let Some(mut pool)=pool.take(){pool.join()?;}
    // Preserve directory timestamps after their children. The root already has
    // a DELETE-access handle, so let the caller apply root time through it.
    directory_times.sort_by_key(|(p,_)|std::cmp::Reverse(p.components().count()));
    for (path,t) in directory_times{if path==stage{out.root_time=Some(t);}else{win_fs::set_dir_time(&path,t)?;}}
    Ok(out)
}
/// Restore a new sibling directory; retain the original ciphertext permanently.
pub fn restore_copy(archive:&Path,password:&[u8])->io::Result<PathBuf>{
    restore_to(archive,password,archive.with_extension(""),true,false,&mut |_|{}).map(|v|v.path)
}
/// Recover to a new randomly named sibling, even if the original source is
/// incomplete or its journal blocks normal restoration. Keep every old copy.
pub fn restore_recovery_copy(archive:&Path,password:&[u8])->io::Result<PathBuf>{
    restore_recovery_interactive(archive,password,&mut |_|{})
}
pub fn restore_recovery_interactive(archive:&Path,password:&[u8],report:&mut dyn FnMut(&str))->io::Result<PathBuf>{
    check_absolute(archive)?;
    let parent=archive.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?;
    let dest=random_name(parent,"FileLock-recovered-")?;
    restore_to(archive,password,dest,false,false,report).map(|v|v.path)
}
pub struct PreparedRestore{path:PathBuf,archive:PathBuf,session:crypto::ArchiveSession,expected:crypto::Verified,manifest:Extracted,input:File,parents:Vec<File>}
impl PreparedRestore{
    pub fn path(&self)->&Path{&self.path}
    pub fn finish(self)->io::Result<()>{self.finish_interactive(&mut |_|{})}
    pub fn finish_interactive(self,report:&mut dyn FnMut(&str))->io::Result<()>{finalize_unlock_inner(&self.archive,&[],Some((self.session,self.expected,self.manifest,self.input,self.parents)),report)}
}
pub fn prepare_restore(archive:&Path,password:&[u8])->io::Result<PreparedRestore>{prepare_restore_interactive(archive,password,&mut |_|{})}
pub fn prepare_restore_interactive(archive:&Path,password:&[u8],report:&mut dyn FnMut(&str))->io::Result<PreparedRestore>{
    restore_to(archive,password,archive.with_extension(""),true,true,report)
}
fn restore_to(archive:&Path,password:&[u8],dest:PathBuf,retry:bool,fast:bool,report:&mut dyn FnMut(&str))->io::Result<PreparedRestore>{
    check_absolute(archive)?;if !archive.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(invalid("Yêu cầu tệp .lock"));}let parent=archive.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?;let _parents=win_fs::pin_parents(parent)?;let mut input=win_fs::pin(archive,false)?;
    check_absolute(&dest)?;if dest.parent()!=Some(parent){return Err(invalid("Đích phục hồi phải cùng thư mục cha"));}
    available(&dest)?;if retry{reject_legacy_recovery(&dest)?;}win_fs::guard_user_data(&dest)?;win_fs::guard_user_data(archive)?;
    let started=std::time::Instant::now();report("Đang kiểm tra mật khẩu và tệp .lock…");
    let mut session=crypto::ArchiveSession::open(&mut input,password)?;
    // Native frames authenticate before emitting their plaintext. For a fresh
    // normal unlock, combine the redundant prepass and private extraction.
    // Legacy, copy-only and interrupted transactions retain full preverification.
    let stream=fast&&retry&&session.has_authenticated_frames()&&journal::check(&dest).is_ok();
    let expected=if stream{None}else{Some(session.verify(&mut input)?)};
    let checked=if stream{"Đã kiểm tra khóa giải mã"}else{"Đã xác thực toàn bộ tệp .lock"};
    report(&format!("{checked} trong {:.2} giây.",started.elapsed().as_secs_f64()));
    // An interrupted restore can be retried only from authenticated ciphertext
    // and with the final destination still absent. Preserve the old marker and
    // all previous staging data; never reuse untrusted journal paths.
    if stream{journal::check(&dest)?;}else if retry{
        if let Some(old)=Journal::open_completed_candidate(&dest,archive)?{
            available(&dest)?;
            let history=random_name(parent,".lock-journal-history-")?;
            old.archive_interrupted_restore(&history)?;
        }
    }else{journal::check(&dest)?;}
    let stage=random_name(parent,".lock-restore-")?;let marker=Journal::begin(&dest,archive,&stage,"restore-copy")?;
    let result=(||{
        let held=win_fs::private_dir(&stage)?;
        // Conservative diagnostic override: exercise the same fallback as an
        // ordinary user without volume access. It can only disable the fast
        // path, never bypass a durability check or obtain privileges.
        let force_file_flush=std::env::var_os("FILELOCK_FORCE_FILE_FLUSH").is_some_and(|v|v=="1");
        let durability=Arc::new(RestoreDurability::new(if stream&&!force_file_flush{win_fs::try_volume_flush_handle(&held)}else{None}));
        let started=std::time::Instant::now();report("Đang giải mã và ghi dữ liệu vào thư mục tạm…");
        let (tx,rx)=mpsc::sync_channel(2);
        let (extracted,verified)=std::thread::scope(|scope|->io::Result<(Extracted,crypto::Verified)>{
            let input_ref=&mut input;
            let session_ref=&mut session;
            let producer=scope.spawn(move ||session_ref.decrypt(input_ref,&mut Sender(tx)));
            let mut reader=Receiver{rx,b:Zeroizing::new(Vec::new()),pos:0};
            let parsed=extract(&mut reader,&stage,Some(&durability));drop(reader);
            let decrypted=producer.join().map_err(|_|invalid("Tiến trình giải mã bị gián đoạn"))?;let parsed=parsed?;
            let verified=decrypted?;
            if expected.as_ref().is_some_and(|v|v!=&verified){return Err(invalid("Bản mã đã thay đổi"));}
            // No publish until the authenticated terminal frame/EOF and every
            // durable write have succeeded. A failure preserves the ciphertext.
            Ok((parsed,verified))
        })?;
        report("Đang hoàn tất đồng bộ dữ liệu…");
        let mode=durability.finish()?;
        let sync=if mode=="Volume NTFS"{"ổ đĩa NTFS"}else{"từng tệp"};
        report(&format!("Đã giải mã và ghi {} tệp, {} thư mục con trong {:.2} giây (đồng bộ theo {sync}).",extracted.files.len(),extracted.dirs.len(),started.elapsed().as_secs_f64()));
        let started=std::time::Instant::now();report("Đang đọc lại và đối chiếu SHA-256…");
        let actual=scan_root(&stage,Some(&held),true)?;let files:BTreeMap<_,_>=actual.iter().filter_map(|(n,e)|e.digest.map(|d|(n.clone(),d))).collect();let dirs:std::collections::BTreeSet<_>=actual.iter().filter(|(n,e)|!n.is_empty()&&e.dir).map(|(n,_)|n.clone()).collect();
        if files!=extracted.files||dirs!=extracted.dirs.values().cloned().collect::<std::collections::BTreeSet<_>>(){return Err(invalid("Thư mục khôi phục không khớp"));}
        if let Some(t)=extracted.root_time{held.set_modified(t)?;}win_fs::rename_held(&held,&dest)?;
        // A successful volume barrier can also persist the final namespace
        // change. Failure here must retain the original archive and journal.
        if mode=="Volume NTFS"{if let Some(volume)=&durability.volume{volume.sync_all()?;}}
        marker.complete()?;
        report(&format!("Đã đối chiếu dữ liệu và đưa thư mục về đích trong {:.2} giây.",started.elapsed().as_secs_f64()));
        Ok(PreparedRestore{path:dest.clone(),archive:archive.to_owned(),session,expected:verified,manifest:extracted,input,parents:_parents})
    })();result.map_err(|e:io::Error|io::Error::new(e.kind(),format!("{e}; nếu tồn tại, vùng khôi phục riêng: {}. Giữ nguyên tệp .lock.",stage.display())))
}


/// Reconcile a completed non-destructive transaction whose final folder and
/// archive both exist. Never move/delete data or follow paths inside a journal.
/// Content and relative names are compared, not arbitrary NTFS metadata.
pub fn reconcile_completed(archive:&Path,password:&[u8])->io::Result<bool>{
    check_absolute(archive)?;
    if !archive.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(invalid("Yêu cầu tệp .lock"));}
    let dest=archive.with_extension("");check_absolute(&dest)?;
    let _parents=win_fs::pin_parents(archive.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?)?;
    let Some(marker)=Journal::open_completed_candidate(&dest,archive)? else{return Ok(false);};
    if !matches!(marker.action(),"backup-copy"|"restore-copy"){return Err(invalid("Journal finalizer: dùng nút khóa/mở khóa để tiếp tục; không xóa journal bằng đối chiếu thông thường"));}
    let _root=win_fs::pin(&dest,true)?;
    let mut input=win_fs::pin(archive,false)?;
    let mut session=crypto::ArchiveSession::open(&mut input,password)?;let expected=session.verify(&mut input)?;
    let before=scan(&dest)?;
    let (tx,rx)=mpsc::sync_channel(2);
    let manifest=std::thread::scope(|scope|->io::Result<Extracted>{
        let input_ref=&mut input;
        let session_ref=&mut session;
        let producer=scope.spawn(move||session_ref.decrypt(input_ref,&mut Sender(tx)));
        let mut reader=Receiver{rx,b:Zeroizing::new(Vec::new()),pos:0};
        let parsed=extract(&mut reader,&dest,None);drop(reader);
        let decoded=producer.join().map_err(|_|invalid("Tiến trình giải mã bị gián đoạn"))?;
        let parsed=parsed?;if decoded?!=expected{return Err(invalid("Bản mã đã thay đổi"));}Ok(parsed)
    })?;
    let after=scan(&dest)?;
    let files:BTreeMap<_,_>=after.iter().filter_map(|(n,e)|e.digest.map(|d|(n.clone(),d))).collect();
    let dirs:std::collections::BTreeSet<_>=after.iter().filter(|(n,e)|!n.is_empty()&&e.dir).map(|(n,_)|n.clone()).collect();
    if before!=after||files!=manifest.files||dirs!=manifest.dirs.into_values().collect::<std::collections::BTreeSet<_>>(){return Err(invalid("Hai bản dữ liệu không khớp; giữ nguyên journal và mọi dữ liệu"));}
    marker.complete()?;Ok(true)
}


/// Explicitly acknowledge an interrupted unlock after its archive disappeared.
/// This is NOT proof of a successful restore: without the archive, original
/// content cannot be compared. Retain the exact journal as diagnostic history;
/// never alter any data file or automatically acknowledge on startup.
pub fn archive_orphaned_unlock_journal(archive:&Path)->io::Result<PathBuf>{
    check_absolute(archive)?;
    if !archive.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(invalid("Yêu cầu tệp .lock"));}
    let source=archive.with_extension("");check_absolute(&source)?;
    let parent=archive.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?;
    let _parents=win_fs::pin_parents(parent)?;
    available(archive)?;reject_legacy_recovery(&source)?;
    win_fs::guard_user_data(&source)?;win_fs::guard_user_data(archive)?;
    let _root=win_fs::pin(&source,true)?;
    let marker=Journal::open_completed_candidate(&source,archive)?.ok_or_else(||invalid("Không có journal để lưu lịch sử"))?;
    let history=random_name(parent,".lock-journal-history-")?;
    available(archive)?;reject_legacy_recovery(&source)?;
    marker.archive_orphaned_unlock(archive,&history)?;
    Ok(history)
}

/// Finalization after a verified backup.
/// Never deletes the archive. A partial removal retains a diagnostic journal
/// and the authenticated archive. Does not claim secure erasure.
pub fn finalize_lock_verified(archive:&Path,password:&[u8])->io::Result<()>{
    finalize_lock_guarded(archive,password).map(drop)
}
/// Complete a lock and retain the exact already-authenticated archive handle.
/// No reopen, additional Argon2id call or interval without a session guard.
pub fn finalize_lock_guarded(archive:&Path,password:&[u8])->io::Result<crate::archive_guard::ArchiveGuard>{finalize_lock_inner(archive,password,None,&mut |_|{})}
pub fn resume_lock_interactive(archive:&Path,password:&[u8],report:&mut dyn FnMut(&str))->io::Result<crate::archive_guard::ArchiveGuard>{
    finalize_lock_inner(archive,password,None,report)
}
fn finalize_lock_inner(archive:&Path,password:&[u8],prepared:Option<(crypto::ArchiveSession,crypto::Verified,Extracted)>,report:&mut dyn FnMut(&str))->io::Result<crate::archive_guard::ArchiveGuard>{
    check_absolute(archive)?;
    if !archive.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(invalid("Yêu cầu tệp .lock"));}
    let source=archive.with_extension("");check_absolute(&source)?;
    let parent=archive.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?;
    let _parents=win_fs::pin_parents(parent)?;
    let existing=Journal::open_completed_candidate(&source,archive)?;
    if existing.as_ref().is_some_and(|j|!matches!(j.action(),"finalize-lock"|"backup-copy"|"restore-copy")){return Err(invalid("Journal không phải giao dịch có thể hoàn tất khóa"));}
    let resume=existing.as_ref().is_some_and(|j|j.action()=="finalize-lock");
    let recovery=recovery_path(&source);
    let recovery_exists=present(&recovery)?;
    let recovery_record=resume&&existing.as_ref().is_some_and(|j|j.matches_stage(&recovery));
    // A named recovery directory is never treated as disposable merely
    // because of its suffix. Require an explicit resume, matching marker,
    // absent original path and a fully authenticated archive. The marker
    // is not authority for deletion; every remaining object must match.
    let resume_recovery=recovery_exists&&prepared.is_none()&&recovery_record;
    if recovery_exists&&!resume_recovery{return Err(invalid("Không xác minh được giao dịch .lock-recovery; hãy khôi phục bản sao riêng, giữ mọi dữ liệu"));}
    if resume_recovery{available(&source)?;win_fs::check(&fs::symlink_metadata(&recovery)?,true)?;win_fs::guard_user_data(&recovery)?;}
    let stage_fresh=prepared.is_some()&&!resume;
    let mut input=win_fs::pin(archive,false)?;
    let started=std::time::Instant::now();
    let manifest=match prepared{
        // Source snapshot was hashed during TAR production, and the exact TAR
        // digest was saved in memory. Authenticate the published file on its
        // held handle, then compare all source entries before deletion.
        Some((mut session,expected,manifest))=>{if session.verify(&mut input)?!=expected{return Err(invalid("Bản mã đã thay đổi"));}manifest},
        None=>{let mut session=crypto::ArchiveSession::open(&mut input,password)?;let (manifest,_)=read_manifest(&mut input,&mut session,&source)?;manifest}
    };
    report(&format!("Đã xác thực tệp .lock trong {:.2} giây.",started.elapsed().as_secs_f64()));
    let started=std::time::Instant::now();
    win_fs::guard_user_data(&source)?;win_fs::guard_user_data(archive)?;
    // Normal lock: after authentication and durable ACL
    // protection, move the source to a named recovery sibling. No original
    // entry is removed until every entry is pinned and SHA-256 checked.
    let active_root=if resume_recovery{&recovery}else{&source};
    if present(active_root)?{crate::conflicts::ensure_idle(active_root)?;}
    let stage=if stage_fresh||resume_recovery{&recovery}else{&source};
    let marker=match existing{
        Some(j) if resume=>j,
        Some(j)=>{j.complete()?;Journal::begin(&source,archive,stage,"finalize-lock")?},
        None=>Journal::begin(&source,archive,stage,"finalize-lock")?
    };
    // Preserve the older explicit resume behavior for Rust transactions.
    let held=if stage_fresh{
        available(&recovery)?;
        let root=win_fs::pin_for_verified_removal(&source,true)?;
        crate::archive_acl::protect(archive,&input)?;
        win_fs::rename_held(&root,&recovery)?;
        match verified_tree(&recovery,&manifest,true,false,Some(&root)){
            Ok(v)=>{drop(root);v},
            Err(e)=>{
                // No deletion has taken place. Restore the original name only
                // through the same handle, without replacing another folder.
                if available(&source).is_ok(){let _=win_fs::rename_held(&root,&source);}
                return Err(io::Error::new(e.kind(),format!("{e}; giữ archive và nguồn hoặc .lock-recovery để kiểm tra")));
            }
        }
    }else if resume_recovery{
        // Recheck the original path before touching recovery. Hold and hash
        // the entire remaining tree before deleting even one file.
        available(&source)?;
        let held=verified_tree(&recovery,&manifest,true,true,None)?;
        crate::archive_acl::protect(archive,&input)?;
        available(&source)?;
        report("Đã xác thực toàn bộ dữ liệu còn lại trong .lock-recovery.");held
    }else{
        let held=match fs::symlink_metadata(&source){
            Err(e)if e.kind()==io::ErrorKind::NotFound&&resume=>Vec::new(),
            Err(e)=>return Err(e),
            // If the recorded stage was recovery but only the original name
            // remains (rollback or newly created folder), require a FULL match.
            Ok(_)=>verified_tree(&source,&manifest,true,resume&&!recovery_record,None)?
        };
        crate::archive_acl::protect(archive,&input)?;held
    };
    report(&format!("Đã kiểm tra nguồn và quyền truy cập trong {:.2} giây.",started.elapsed().as_secs_f64()));
    let started=std::time::Instant::now();
    // All source entries have been independently hashed under their exact
    // handles. Delete regular files in parallel; retain every directory
    // handle until file removal succeeds, then remove children before parents.
    // No path-based removal, and on error preserve the archive and journal.
    let (files,mut dirs):(Vec<_>,Vec<_>)=held.into_iter().partition(|(_,dir,_)|!*dir);
    let workers=io_workers().min(files.len().max(1));
    let queue=std::sync::Mutex::new(files.into_iter());
    let stop=std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope|->io::Result<()>{
        let mut tasks=Vec::new();
        for _ in 0..workers{
            let queue=&queue;let stop=&stop;
            tasks.push(scope.spawn(move||->io::Result<()>{
                loop{
                    if stop.load(std::sync::atomic::Ordering::Acquire){break;}
                    let item={queue.lock().map_err(|_|invalid("Hàng đợi xóa bị gián đoạn"))?.next()};
                    let Some((name,_,f))=item else{break;};
                    if let Err(e)=win_fs::remove_verified_entry(&f,false){
                        stop.store(true,std::sync::atomic::Ordering::Release);
                        return Err(io::Error::new(e.kind(),format!("Khóa chưa hoàn tất tại {name:?}: {e}; giữ nguyên archive và journal")));
                    }
                    drop(f);
                }Ok(())
            }));
        }
        let mut result=Ok(());
        for task in tasks{
            let r=task.join().map_err(|_|invalid("Worker xóa bị gián đoạn")).and_then(|r|r);
            if result.is_ok(){result=r;}
        }result
    })?;
    drop(queue);
    dirs.sort_by(|a,b|b.0.matches('/').count().cmp(&a.0.matches('/').count()).then_with(||b.0.len().cmp(&a.0.len())));
    for (name,_,f) in dirs{
        win_fs::remove_verified_entry(&f,true).map_err(|e|io::Error::new(e.kind(),format!("Khóa chưa hoàn tất tại {name:?}: {e}; giữ nguyên archive và journal")))?;
        drop(f);
    }
    available(stage).map_err(|_|invalid("Thư mục nguồn hoặc .lock-recovery vẫn tồn tại; giữ archive và journal"))?;
    if stage_fresh||resume_recovery{available(&source).map_err(|_|invalid("Có thư mục mới tại đường dẫn nguồn; giữ archive và journal"))?;}
    else{available(&recovery).map_err(|_|invalid("Có .lock-recovery mới; giữ archive và journal"))?;}
    marker.complete()?;
    report(&format!("Đã hoàn tất dọn dữ liệu nguồn trong {:.2} giây.",started.elapsed().as_secs_f64()));
    Ok(crate::archive_guard::ArchiveGuard::from_finalized(input,_parents))
}

fn verified_tree(source:&Path,manifest:&Extracted,remove:bool,allow_subset:bool,root:Option<&File>)->io::Result<Vec<(String,bool,File)>>{
    // Bound OS handles; fail closed for trees larger than this initial engine.
    // All files must remain exclusively open between hashing and deletion.
    let expected_dirs:std::collections::BTreeSet<_>=manifest.dirs.values().cloned().collect();
    if !allow_subset{check_finalize_count(manifest.files.len()+expected_dirs.len()+1)?;}
    let mut held:Vec<(String,bool,File)>=Vec::new();
    let mut seen=std::collections::BTreeSet::new();
    fn visit(path:&Path,name:String,held:&mut Vec<(String,bool,File)>,seen:&mut std::collections::BTreeSet<String>,dirs:&std::collections::BTreeSet<String>,files:&BTreeMap<String,[u8;32]>,remove:bool,existing:Option<&File>)->io::Result<()>{
        if held.len()>=MAX_FINALIZE_HANDLES||name.matches('/').count()>128||!seen.insert(name.clone()){return Err(invalid("Cây nguồn vượt giới hạn hoặc bị trùng"));}
        let dir=fs::symlink_metadata(path)?.is_dir();
        let f=if let Some(root)=existing{if !dir{return Err(invalid("Thư mục nguồn đã thay đổi"));}root.try_clone()?}else if remove{win_fs::pin_for_verified_removal(path,dir)?}else{win_fs::pin(path,dir)?};
        if dir{
            if !name.is_empty()&&!dirs.contains(&name){return Err(invalid("Có thư mục không nằm trong archive"));}
            held.push((name.clone(),true,f));
            for child in fs::read_dir(path)?{
                let c=child?;let part=c.file_name().into_string().map_err(|_|invalid("Tên không phải Unicode"))?;
                if safe_member(&part)?.len()!=1{return Err(invalid("Tên không an toàn"));}
                let child_name=if name.is_empty(){part}else{format!("{name}/{part}")};
                visit(&c.path(),child_name,held,seen,dirs,files,remove,None)?;
            }
        }else{
            if !files.contains_key(&name){return Err(invalid("Có tệp không nằm trong archive"));}
            held.push((name,false,f));
        }Ok(())
    }
    visit(source,String::new(),&mut held,&mut seen,&expected_dirs,&manifest.files,remove,root)?;
    if (!allow_subset&&held.len()!=manifest.files.len()+expected_dirs.len()+1)||!held.first().is_some_and(|(_,dir,_)|*dir){
        return Err(invalid("Thiếu mục nguồn so với archive"));
    }
    // Distribute individual pinned files dynamically instead of assigning
    // contiguous path ranges to workers (large files may cluster by folder).
    // All original handles remain live throughout hashing and removal.
    let workers=io_workers().min(held.len().max(1));
    let files=&manifest.files;
    let queue=std::sync::Mutex::new(held.iter_mut());
    std::thread::scope(|scope|->io::Result<()>{
        let mut tasks=Vec::new();
        for _ in 0..workers{
            let queue=&queue;
            tasks.push(scope.spawn(move||->io::Result<()>{
                loop{
                    let next={queue.lock().map_err(|_|invalid("Hàng đợi SHA-256 bị gián đoạn"))?.next()};
                    let Some((name,dir,f))=next else{break;};
                    if *dir{continue;}
                    let before=f.metadata()?;let hash=hash_reader(f)?;let after=f.metadata()?;
                    if before.len()!=after.len()||before.modified()?!=after.modified()?||files.get(name.as_str())!=Some(&hash){
                        return Err(invalid("Nội dung nguồn không khớp archive"));
                    }
                }Ok(())
            }));
        }
        let mut result=Ok(());
        for task in tasks{
            let r=task.join().map_err(|_|invalid("Worker SHA-256 bị gián đoạn")).and_then(|x|x);
            if result.is_ok(){result=r;}
        }result
    })?;
    drop(queue);
    Ok(held)
}


fn read_manifest(input:&mut File,session:&mut crypto::ArchiveSession,source:&Path)->io::Result<(Extracted,crypto::Verified)>{
    let (tx,rx)=mpsc::sync_channel(2);
    std::thread::scope(|scope|->io::Result<(Extracted,crypto::Verified)>{
        let producer=scope.spawn(move||session.decrypt(input,&mut Sender(tx)));
        let mut reader=Receiver{rx,b:Zeroizing::new(Vec::new()),pos:0};
        let parsed=extract(&mut reader,source,None);drop(reader);
        let decoded=producer.join().map_err(|_|invalid("Tiến trình giải mã bị gián đoạn"))?;
        Ok((parsed?,decoded?))
    })
}

/// Unlock finalization after a verified restore. Never deletes
/// source files. The selected archive is held exclusively until removed;
/// every restored entry is pinned and hashed before the deletion.
pub fn finalize_unlock_verified(archive:&Path,password:&[u8])->io::Result<()>{finalize_unlock_inner(archive,password,None,&mut |_|{})}
pub fn resume_unlock_interactive(archive:&Path,password:&[u8],report:&mut dyn FnMut(&str))->io::Result<()>{
    finalize_unlock_inner(archive,password,None,report)
}
fn finalize_unlock_inner(archive:&Path,password:&[u8],prepared:Option<(crypto::ArchiveSession,crypto::Verified,Extracted,File,Vec<File>)>,report:&mut dyn FnMut(&str))->io::Result<()>{
    finalize_unlock_inner_with(archive,password,prepared,report,|file|win_fs::remove_verified_entry(file,false))
}
fn finalize_unlock_inner_with(archive:&Path,password:&[u8],prepared:Option<(crypto::ArchiveSession,crypto::Verified,Extracted,File,Vec<File>)>,report:&mut dyn FnMut(&str),remove:impl FnOnce(&File)->io::Result<()>)->io::Result<()>{
    check_absolute(archive)?;
    if !archive.extension().is_some_and(|x|x.eq_ignore_ascii_case("lock")){return Err(invalid("Yêu cầu tệp .lock"));}
    let source=archive.with_extension("");check_absolute(&source)?;reject_legacy_recovery(&source)?;
    let _parents=win_fs::pin_parents(archive.parent().ok_or_else(||invalid("Thiếu thư mục cha"))?)?;
    let existing=Journal::open_completed_candidate(&source,archive)?;
    if existing.as_ref().is_some_and(|j|!matches!(j.action(),"finalize-unlock"|"backup-copy"|"restore-copy"|"finalize-lock")){return Err(invalid("Journal không phù hợp để hoàn tất mở khóa"));}
    // A prepared restore keeps the original read-only, no-write/no-delete
    // sharing handle and ancestor pins alive continuously. The two successful
    // authentication passes still refer to the same object; no third full pass
    // is needed until the ACL/deletion handle transition below.
    let (input,mut session,expected,manifest,_prepared_parents)=match prepared{
        Some((session,expected,manifest,input,parents))=>(input,session,expected,manifest,parents),
        None=>{let mut input=win_fs::pin_exclusive_read(archive)?;let mut session=crypto::ArchiveSession::open(&mut input,password)?;let (manifest,expected)=read_manifest(&mut input,&mut session,&source)?;(input,session,expected,manifest,Vec::new())}
    };
    win_fs::guard_user_data(&source)?;win_fs::guard_user_data(archive)?;
    let started=std::time::Instant::now();
    let _held=verified_tree(&source,&manifest,false,false,None)?;
    report(&format!("Đã xác minh thư mục đích trong {:.2} giây.",started.elapsed().as_secs_f64()));
    let started=std::time::Instant::now();
    let marker=match existing{
        Some(j) if j.action()=="finalize-unlock"=>j,
        Some(j)=>{j.complete()?;Journal::begin(&source,archive,archive,"finalize-unlock")?},
        None=>Journal::begin(&source,archive,archive,"finalize-unlock")?
    };
    let id=crate::archive_acl::identity(&input)?;
    // Roll back FileLock's own protection on any unsuccessful ACL/deletion
    // transition. Drop all archive handles before attempting the rollback.
    // The journal, restored tree and original ACL record remain available.
    let deletion=(||->io::Result<std::time::Instant>{
        crate::archive_acl::unprotect(archive,&input)?;
        drop(input);
        report(&format!("Đã chuẩn bị xóa tệp .lock trong {:.2} giây.",started.elapsed().as_secs_f64()));
        let started=std::time::Instant::now();
        // Reopen for exact-handle deletion and verify identity AND the entire
        // previously authenticated ciphertext digest (legacy: full authentication).
        // Never delete a replacement encountered in the gap.
        let mut input=win_fs::pin_for_verified_removal(archive,false)?;
        if crate::archive_acl::identity(&input)?!=id||!session.verify_unchanged(&mut input,&expected)?{
            return Err(invalid("Archive đã thay đổi sau khi bỏ bảo vệ; giữ journal"));
        }
        report(&format!("Đã kiểm tra lại bản mã trong {:.2} giây.",started.elapsed().as_secs_f64()));
        let started=std::time::Instant::now();
        // A newly appearing recovery directory must not lose its archive.
        reject_legacy_recovery(&source)?;
        remove(&input)?;
        drop(input);
        match fs::symlink_metadata(archive){
            Err(e)if e.kind()==io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e),
            Ok(_)=>return Err(invalid("Archive vẫn tồn tại; giữ journal và dữ liệu nguồn"))
        }
        Ok(started)
    })();
    let started=match deletion{
        Ok(started)=>started,
        Err(e)=>{
            let detail=match crate::archive_acl::restore_after_failed_unlock(archive,&id){
                Ok(true)=>"Đã khôi phục quyền chống xóa cho tệp .lock gốc.".to_owned(),
                Ok(false)=>"Không có bản lưu quyền truy cập để khôi phục.".to_owned(),
                Err(rollback)=>format!("CẢNH BÁO: không khôi phục được quyền chống xóa: {rollback}. Không tự xóa hoặc sửa tệp .lock.")
            };
            return Err(io::Error::new(e.kind(),format!("{e}. {detail} Giữ nhật ký giao dịch và thư mục đích.")));
        }
    };
    marker.complete()?;
    let _=crate::password_store::forget_acl(&id);
    report(&format!("Đã xóa tệp .lock và hoàn tất giao dịch trong {:.2} giây.",started.elapsed().as_secs_f64()));
    Ok(())
}


#[cfg(test)]
mod finalization_limits{
    use super::*;
    #[test]fn restore_pool_reports_write_failure_without_overwriting(){
        let dir=random_name(&std::env::temp_dir(),"filelock-pool-test-").unwrap();fs::create_dir(&dir).unwrap();
        let existing=dir.join("existing");fs::write(&existing,b"original").unwrap();
        let mut pool=RestorePool::new(Arc::new(RestoreDurability::new(None)));
        pool.send((existing.clone(),Zeroizing::new(b"replacement".to_vec()),None)).unwrap();
        assert!(pool.join().is_err());assert_eq!(fs::read(&existing).unwrap(),b"original");
        fs::remove_file(existing).unwrap();fs::remove_dir(dir).unwrap();
    }
    #[test]fn volume_flush_failure_falls_back_to_each_retained_file(){
        let dir=random_name(&std::env::temp_dir(),"filelock-flush-test-").unwrap();fs::create_dir(&dir).unwrap();
        let sentinel=dir.join("sentinel");
        let volume=File::create(&sentinel).unwrap();
        let durability=RestoreDurability::new(Some(volume));
        for i in 0..12{
            let path=dir.join(format!("file-{i}"));let mut file=write_restored_file(&path).unwrap();
            file.write_all(b"restore-data").unwrap();durability.commit(file).unwrap();
        }
        assert_eq!(durability.pending.lock().unwrap().len(),12);
        assert_eq!(durability.finish_with(|_|Err(io::Error::other("simulated volume flush failure"))).unwrap(),"Từng tệp");
        assert!(durability.pending.lock().unwrap().is_empty());
        drop(durability);
        for i in 0..12{assert_eq!(fs::read(dir.join(format!("file-{i}"))).unwrap(),b"restore-data");}
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]fn unprivileged_restore_defers_then_flushes_exact_handles(){
        let dir=random_name(&std::env::temp_dir(),"filelock-nonadmin-flush-").unwrap();fs::create_dir(&dir).unwrap();
        let durability=RestoreDurability::new(None);
        for i in 0..64{
            let path=dir.join(format!("file-{i}"));let mut file=write_restored_file(&path).unwrap();
            file.write_all(b"restore-data").unwrap();durability.commit(file).unwrap();
        }
        assert_eq!(durability.pending.lock().unwrap().len(),64);
        assert!(fs::remove_file(dir.join("file-0")).is_err());
        assert_eq!(durability.finish().unwrap(),"Từng tệp");
        assert!(durability.pending.lock().unwrap().is_empty());
        for i in 0..64{assert_eq!(fs::read(dir.join(format!("file-{i}"))).unwrap(),b"restore-data");}
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]fn source_read_ahead_preserves_exact_bytes_and_clears_buffer(){
        let data:Vec<u8>=(0..13777).map(|i|(i%251)as u8).collect();
        let mut buf=Zeroizing::new(vec![0u8;1024]);
        let mut output=Vec::new();
        {
            let mut r=SourceReadAhead::new(std::io::Cursor::new(&data).take(data.len()as u64),&mut buf[..]);
            let mut small=[0u8;513];
            loop{let n=r.read(&mut small).unwrap();if n==0{break;}output.extend_from_slice(&small[..n]);}
            assert_eq!(r.inner.limit(),0);assert_eq!(r.pos,r.end);
        }
        assert_eq!(data,output);assert!(buf.iter().all(|b|*b==0));
        {
            let mut r=SourceReadAhead::new(std::io::Cursor::new(&data),&mut buf[..]);
            let mut small=[0u8;7];r.read_exact(&mut small).unwrap();
        }
        assert!(buf.iter().all(|b|*b==0));
    }
    #[test]fn tar_pipe_preserves_bytes_across_block_boundary(){
        let (tx,rx)=mpsc::sync_channel(2);
        let input=vec![0x53;crypto::BLOCK+17];
        let mut writer=TarPipeWriter::new(tx);
        writer.write_all(&input[..513]).unwrap();
        writer.write_all(&input[513..]).unwrap();
        writer.flush().unwrap();drop(writer);
        let first=rx.recv().unwrap();let last=rx.recv().unwrap();
        assert_eq!(&first[..],&input[..crypto::BLOCK]);assert_eq!(&last[..],&input[crypto::BLOCK..]);
        assert!(rx.recv().is_err());
    }
    #[test]fn large_flush_worker_reports_failure_before_publication(){
        let dir=random_name(&std::env::temp_dir(),"filelock-large-flush-").unwrap();fs::create_dir(&dir).unwrap();
        let path=dir.join("file");let mut file=write_restored_file(&path).unwrap();
        file.write_all(b"keep").unwrap();
        let durability=RestoreDurability::new(None);
        *durability.large.lock().unwrap()=Some(LargeFlush::new_with(|_|Err(io::Error::other("injected large flush failure"))));
        durability.commit_sized(file,64*1024*1024).unwrap();
        assert!(durability.finish().is_err());drop(durability);
        assert_eq!(fs::read(&path).unwrap(),b"keep");fs::remove_dir_all(dir).unwrap();
    }
    #[test]fn failed_unlock_delete_restores_original_protection_and_allows_retry(){
        let dir=random_name(&std::env::temp_dir(),"filelock-unlock-rollback-").unwrap();fs::create_dir(&dir).unwrap();
        let src=dir.join("source");fs::create_dir(&src).unwrap();fs::write(src.join("keep"),b"original").unwrap();
        let pw=b"FileLock-test-password";
        let archive=backup(&src,pw).unwrap();
        let original=fs::read(&archive).unwrap();
        let held=win_fs::pin(&archive,false).unwrap();
        crate::archive_acl::protect(&archive,&held).unwrap();
        let protected=crate::archive_acl::recorded_protection(&held).unwrap();
        let id=crate::archive_acl::identity(&held).unwrap();
        drop(held);
        // Use a real protected NTFS archive on the Windows CI runner.
        // The injected failure happens after successful ACL removal and
        // exact-handle ciphertext verification, immediately before deletion.
        let mut injected=false;
        let mut progress=Vec::new();
        let result=finalize_unlock_inner_with(&archive,pw,None,&mut |s|progress.push(s.to_owned()),|_|{
            injected=true;
            Err(io::Error::other("injected archive delete failure"))
        });
        assert!(injected);
        let error=result.unwrap_err().to_string();
        assert!(error.contains("injected archive delete failure"));
        assert!(error.contains("Giữ nhật ký giao dịch"));
        assert!(!progress.iter().any(|s|s.starts_with("Đã xóa")||s.contains("khôi phục")));
        assert_eq!(fs::read(&archive).unwrap(),original);
        assert_eq!(fs::read(src.join("keep")).unwrap(),b"original");
        assert!(journal::check(&src).is_err());
        let held=win_fs::pin(&archive,false).unwrap();
        assert_eq!(crate::archive_acl::recorded_protection(&held).unwrap(),protected);drop(held);
        if protected{
            let other=dir.join("other.lock");fs::write(&other,b"replacement").unwrap();
            let before=fs::metadata(&other).unwrap().permissions().readonly();
            assert!(crate::archive_acl::restore_after_failed_unlock(&other,&id).is_err());
            assert_eq!(fs::metadata(&other).unwrap().permissions().readonly(),before);
            assert_eq!(fs::read(&other).unwrap(),b"replacement");
        }
        finalize_unlock_verified(&archive,pw).unwrap();
        assert!(!archive.exists());assert!(journal::check(&src).is_ok());
        assert_eq!(fs::read(src.join("keep")).unwrap(),b"original");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]fn handle_budget_boundaries(){
        assert!(check_finalize_count(8193).is_ok());
        assert!(check_finalize_count(MAX_FINALIZE_HANDLES).is_ok());
        assert!(check_finalize_count(MAX_FINALIZE_HANDLES+1).is_err());
    }
}
