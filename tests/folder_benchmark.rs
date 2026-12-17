#![cfg(windows)]
// Full real-filesystem lock/unlock timings. Only synthetic files are used.
// Report durations, not a hardware-dependent pass/fail threshold.
use filelock::{folder::{prepare_lock_interactive,prepare_restore_interactive},password_store};
use std::{fs,io::{Write,Read},path::PathBuf,time::Instant};
const PW:&[u8]=b"FileLock synthetic filesystem benchmark password";
struct Fixture(PathBuf);
impl Fixture{
    fn new()->Self{
        let mut r=[0u8;16];openssl::rand::rand_bytes(&mut r).unwrap();
        let root=std::env::temp_dir().join(format!("filelock-perf-{}",r.iter().map(|x|format!("{x:02x}")).collect::<String>()));
        fs::create_dir(&root).unwrap();Self(root)
    }
}
impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
#[test]
#[ignore = "explicit filesystem benchmark; synthetic files only"]
fn complete_folder_transaction(){
    let t=Fixture::new();let src=t.0.join("SyntheticProfile");fs::create_dir(&src).unwrap();
    let mut expected=Vec::new();let mut total=0u64;
    let scale=std::env::var("FILELOCK_BENCH_SCALE").ok().and_then(|v|v.parse::<usize>().ok()).unwrap_or(1).clamp(1,4);
    let large_mib=std::env::var("FILELOCK_BENCH_LARGE_MIB").ok().and_then(|v|v.parse::<usize>().ok()).unwrap_or(64).clamp(64,1280);
    println!("Fixture scale: {scale}x; large file: {large_mib} MiB");
    // Cache-style nested directories and 4096 small files with varied sizes.
    for d in 0..(64*scale){
        let sub=src.join(format!("Cache-{d:02}"));fs::create_dir(&sub).unwrap();
        for i in 0..64{
            let rel=PathBuf::from(format!("Cache-{d:02}/file-{i:02}"));
            let n=1024+((d*997+i*173)%63)*1024;
            let data=vec![(d+i)as u8;n];fs::write(src.join(&rel),&data).unwrap();
            expected.push((rel,openssl::sha::sha256(&data)));total+=n as u64;
        }
    }
    // Medium/large profile files; generate on disk in bounded chunks.
    let mut buf=vec![0u8;1024*1024];
    for i in 0..(4*scale){
        let rel=PathBuf::from(format!("large-{i}"));let mut f=fs::File::create(src.join(&rel)).unwrap();
        let mut h=openssl::sha::Sha256::new();
        for block in 0..large_mib{buf.fill((i*31+block)as u8);f.write_all(&buf).unwrap();h.update(&buf);total+=buf.len()as u64;}
        f.sync_all().unwrap();expected.push((rel,h.finish()));
    }
    fs::create_dir(src.join("empty-directory")).unwrap();
    println!("Filesystem fixture: {} files, {:.2} MiB; logical CPUs: {:?}; restore writers: {}",expected.len(),total as f64/1048576.,std::thread::available_parallelism(),filelock::folder::restore_writer_count());
    let start=Instant::now();
    let tx=prepare_lock_interactive(&src,PW,&mut |_|false,&mut |s|println!("Lock: {s}")).unwrap();
    let archive=tx.path().to_owned();let prepared=start.elapsed();
    password_store::remember(&src,PW).unwrap();
    let guard=tx.finish_interactive(&mut |s|println!("Lock: {s}")).unwrap();let lock=start.elapsed();
    assert!(!src.exists());assert!(archive.is_file());drop(guard);
    let mut magic=[0u8;10];fs::File::open(&archive).unwrap().read_exact(&mut magic).unwrap();assert_eq!(&magic,filelock::crypto::MAGIC);
    println!("LOCK total {:.3}s | prepare {:.3}s | save + finalize {:.3}s",lock.as_secs_f64(),prepared.as_secs_f64(),(lock-prepared).as_secs_f64());
    let force_file_flush=std::env::var_os("FILELOCK_FORCE_FILE_FLUSH").is_some_and(|v|v=="1");
    println!("Benchmark flush policy: {}",if force_file_flush{"forced per-file fallback"}else{"automatic"});
    let mut used_volume=false;let mut used_fallback=false;
    let start=Instant::now();let tx=prepare_restore_interactive(&archive,PW,&mut |s|{
        println!("Unlock: {s}");
        if s.contains("(đồng bộ theo ổ đĩa NTFS)"){used_volume=true;}
        if s.contains("(đồng bộ theo từng tệp)"){used_fallback=true;}
    }).unwrap();let prepared=start.elapsed();
    assert!(used_volume||used_fallback,"missing actual durability mode");
    if force_file_flush{assert!(used_fallback&&!used_volume,"forced fallback did not run");}
    password_store::remember(&src,PW).unwrap();tx.finish_interactive(&mut |s|println!("Unlock: {s}")).unwrap();let unlock=start.elapsed();
    println!("UNLOCK total {:.3}s | prepare {:.3}s | save + finalize {:.3}s",unlock.as_secs_f64(),prepared.as_secs_f64(),(unlock-prepared).as_secs_f64());
    assert!(!archive.exists());assert!(src.join("empty-directory").is_dir());
    for (rel,hash) in expected{
        let mut file=fs::File::open(src.join(&rel)).unwrap();let mut h=openssl::sha::Sha256::new();
        loop{let n=file.read(&mut buf).unwrap();if n==0{break;}h.update(&buf[..n]);}
        assert_eq!(h.finish(),hash,"restored file {rel:?}");
    }
    password_store::forget(&src).unwrap();
    println!("Verified every restored file against its original SHA-256. Fixture generation and independent post-check excluded from timed operations.");
}
