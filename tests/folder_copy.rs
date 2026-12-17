#![cfg(windows)]
mod support;
use filelock::{folder::{backup,restore_copy},crypto::{authenticate_file,encode_tar}};
use std::{fs,io::Cursor,path::{Path,PathBuf}};
const PW:&[u8]="Mật-khẩu-kiểm-thử-2026".as_bytes();
fn native_fixture()->Vec<u8>{
    let mut b=Vec::new();encode_tar(&mut Cursor::new(support::sample_tar()),&mut b,support::PASSWORD).unwrap();b
}
struct Fixture(PathBuf);
impl Fixture{fn new()->Self{let mut r=[0u8;16];openssl::rand::rand_bytes(&mut r).unwrap();let p=std::env::temp_dir().join(format!("filelock-test-{}",r.iter().map(|x|format!("{x:02x}")).collect::<String>()));fs::create_dir(&p).unwrap();Self(p)}fn path(&self)->&Path{&self.0}}
impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
#[test]
fn activity_tracks_completed_stages_and_rejects_wrong_password(){
    use filelock::folder::{prepare_lock_interactive,prepare_restore_interactive};
    let fixture=Fixture::new();
    let src=fixture.path().join("source");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("sample"),b"sample").unwrap();
    let mut log=Vec::new();
    let tx=prepare_lock_interactive(&src,PW,&mut |_|false,&mut |s|log.push(s.to_owned())).unwrap();
    let archive=tx.path().to_owned();
    assert!(log.iter().any(|s|s.starts_with("Đã quét 1 mục ")));
    assert!(!log.iter().any(|s|s.starts_with("Đã hoàn tất dọn")));
    drop(tx.finish_interactive(&mut |s|log.push(s.to_owned())).unwrap());
    assert!(log.last().unwrap().starts_with("Đã hoàn tất dọn"));
    assert!(!src.exists()&&archive.is_file());

    log.clear();
    assert!(prepare_restore_interactive(&archive,b"wrong-password",&mut |s|log.push(s.to_owned())).is_err());
    assert!(!log.iter().any(|s|s.starts_with("Đã ")));
    assert!(!src.exists()&&archive.is_file());

    log.clear();
    let tx=prepare_restore_interactive(&archive,PW,&mut |s|log.push(s.to_owned())).unwrap();
    assert_eq!(log.iter().filter(|s|s.contains("(đồng bộ theo ")).count(),1);
    assert!(!log.iter().any(|s|s.starts_with("Đã xóa")));
    tx.finish_interactive(&mut |s|log.push(s.to_owned())).unwrap();
    assert!(log.last().unwrap().starts_with("Đã xóa tệp .lock"));
    assert!(!archive.exists());
    assert_eq!(fs::read(src.join("sample")).unwrap(),b"sample");
}

#[test]fn backup_and_restore_unicode(){
    let t=Fixture::new();let src=t.path().join("Thư mục 日本語");fs::create_dir(&src).unwrap();fs::create_dir(src.join("rỗng")).unwrap();fs::create_dir(src.join("nhánh")).unwrap();fs::write(src.join("nhánh").join("dữ liệu.txt"),b"sample").unwrap();fs::write(src.join("large.bin"),vec![0xa5;4*1024*1024+27]).unwrap();
    let archive=backup(&src,PW).unwrap();assert!(src.is_dir());assert!(archive.is_file());assert!(!t.path().join("Thư mục 日本語.lock-journal").exists());authenticate_file(&archive,PW).unwrap();assert!(backup(&src,PW).is_err());assert!(restore_copy(&archive,PW).is_err());
    fs::rename(&src,t.path().join("original")).unwrap();assert!(restore_copy(&archive,b"wrong password").is_err());assert!(!src.exists());
    assert_eq!(restore_copy(&archive,PW).unwrap(),src);assert!(archive.exists());assert_eq!(fs::read(src.join("nhánh").join("dữ liệu.txt")).unwrap(),b"sample");assert_eq!(fs::read(src.join("large.bin")).unwrap(),vec![0xa5;4*1024*1024+27]);assert!(src.join("rỗng").is_dir());assert!(!t.path().join("Thư mục 日本語.lock-journal").exists());
}
#[test]fn restore_native_tar_fixture(){let t=Fixture::new();let p=t.path().join("fixture.lock");fs::write(&p,native_fixture()).unwrap();let dest=restore_copy(&p,support::PASSWORD).unwrap();assert!(dest.is_dir());assert!(p.is_file());assert_eq!(fs::read(dest.join("Tiếng Việt.txt")).unwrap().len(),19);assert_eq!(fs::read(dest.join("hello.txt")).unwrap().len(),46);}
#[test]fn refuses_hardlinks(){let t=Fixture::new();let src=t.path().join("folder");fs::create_dir(&src).unwrap();fs::write(src.join("a"),b"sample").unwrap();fs::hard_link(src.join("a"),src.join("b")).unwrap();assert!(backup(&src,PW).is_err());assert!(src.join("a").exists());assert!(!t.path().join("folder.lock").exists());}
#[test]fn refuses_ads(){let t=Fixture::new();let src=t.path().join("folder");fs::create_dir(&src).unwrap();fs::write(src.join("a"),b"sample").unwrap();let mut stream=src.join("a").into_os_string();stream.push(":extra");let stream=PathBuf::from(stream);fs::write(&stream,b"ads").unwrap();assert!(backup(&src,PW).is_err());assert_eq!(fs::read(&stream).unwrap(),b"ads");}
#[test]fn rejects_authenticated_traversal(){let t=Fixture::new();let archive=t.path().join("bad.lock");let mut bytes=Vec::new();{let mut builder=tar::Builder::new(&mut bytes);let mut h=tar::Header::new_gnu();h.set_size(3);h.set_mode(0o600);h.set_entry_type(tar::EntryType::Regular);builder.append_pax_extensions([("path",b"../escape.txt".as_slice())]).unwrap();builder.append_data(&mut h,"entry",&b"bad"[..]).unwrap();builder.finish().unwrap();}let mut out=fs::File::create(&archive).unwrap();encode_tar(&mut Cursor::new(bytes),&mut out,PW).unwrap();drop(out);assert!(restore_copy(&archive,PW).is_err());assert!(archive.is_file());assert!(!t.path().join("escape.txt").exists());assert!(!t.path().join("bad").exists());assert!(t.path().join("bad.lock-journal").is_file());}

#[test]fn rejects_oversize_pax_metadata(){let t=Fixture::new();let archive=t.path().join("oversize.lock");let mut h=tar::Header::new_ustar();h.set_path("pax").unwrap();h.set_mode(0o600);h.set_size(1024*1024*1024);h.set_entry_type(tar::EntryType::XHeader);h.set_cksum();let mut out=fs::File::create(&archive).unwrap();encode_tar(&mut Cursor::new(h.as_bytes()),&mut out,PW).unwrap();drop(out);assert!(restore_copy(&archive,PW).is_err());assert!(archive.exists());assert!(!t.path().join("oversize").exists());}


#[test]fn reconcile_completed_without_removing_data(){
    use filelock::folder::reconcile_completed;
    let t=Fixture::new();let src=t.path().join("reconcile");fs::create_dir(&src).unwrap();
    fs::create_dir(src.join("empty")).unwrap();fs::write(src.join("a.txt"),b"original").unwrap();
    let archive=backup(&src,PW).unwrap();let marker=t.path().join("reconcile.lock-journal");
    let body=format!("FileLock-Rust journal\naction=backup-copy\nfolder={:?}\narchive={:?}\nstage={:?}\n",src.as_os_str(),archive.as_os_str(),t.path().join("ignored").as_os_str());
    assert!(!reconcile_completed(&archive,PW).unwrap());
    fs::write(&marker,&body).unwrap();
    assert!(reconcile_completed(&archive,b"wrong password").is_err());assert!(marker.exists());
    fs::write(src.join("a.txt"),b"modified").unwrap();
    assert!(reconcile_completed(&archive,PW).is_err());assert!(marker.exists());assert!(archive.exists());
    fs::write(src.join("a.txt"),b"original").unwrap();
    assert!(reconcile_completed(&archive,PW).unwrap());assert!(!marker.exists());assert!(archive.exists());assert_eq!(fs::read(src.join("a.txt")).unwrap(),b"original");assert!(src.join("empty").is_dir());
    fs::write(&marker,"untrusted marker").unwrap();assert!(reconcile_completed(&archive,PW).is_err());assert!(marker.exists());
}


#[test]fn reconcile_native_restore_and_missing_source(){
    use filelock::folder::reconcile_completed;
    let t=Fixture::new();let archive=t.path().join("legacy.lock");
    fs::write(&archive,native_fixture()).unwrap();
    let dest=archive.with_extension("");let marker=t.path().join("legacy.lock-journal");
    let body=format!("FileLock-Rust journal\naction=restore-copy\nfolder={:?}\narchive={:?}\nstage={:?}\n",dest.as_os_str(),archive.as_os_str(),t.path().join("not-followed").as_os_str());
    let pw=support::PASSWORD;
    fs::write(&marker,&body).unwrap();
    assert!(reconcile_completed(&archive,pw).is_err());assert!(marker.exists());assert!(archive.exists());assert!(!dest.exists());
    fs::remove_file(&marker).unwrap();restore_copy(&archive,pw).unwrap();
    fs::write(&marker,&body).unwrap();assert!(reconcile_completed(&archive,pw).unwrap());
    assert!(archive.exists());assert!(dest.join("hello.txt").exists());assert!(!marker.exists());
}


#[test]fn retry_interrupted_restore_preserves_history_and_stage(){
    let t=Fixture::new();let archive=t.path().join("retry.lock");
    fs::write(&archive,native_fixture()).unwrap();
    let dest=archive.with_extension("");let marker=t.path().join("retry.lock-journal");
    let stage=t.path().join("old-stage");fs::create_dir(&stage).unwrap();fs::write(stage.join("partial"),b"keep").unwrap();
    let body=format!("FileLock-Rust journal\naction=restore-copy\nfolder={:?}\narchive={:?}\nstage={:?}\n",dest.as_os_str(),archive.as_os_str(),stage.as_os_str());
    fs::write(&marker,&body).unwrap();
    assert!(restore_copy(&archive,b"wrong password").is_err());assert_eq!(fs::read_to_string(&marker).unwrap(),body);
    let pw=support::PASSWORD;
    assert_eq!(restore_copy(&archive,pw).unwrap(),dest);
    assert!(!marker.exists());assert!(archive.exists());assert_eq!(fs::read(stage.join("partial")).unwrap(),b"keep");
    let histories:Vec<_>=fs::read_dir(t.path()).unwrap().filter_map(Result::ok).filter(|e|e.file_name().to_string_lossy().starts_with(".lock-journal-history-")).collect();
    assert_eq!(histories.len(),1);assert_eq!(fs::read_to_string(histories[0].path()).unwrap(),body);
}
#[test]fn retry_refuses_backup_or_forged_journal(){
    let t=Fixture::new();let archive=t.path().join("retry.lock");
    fs::write(&archive,native_fixture()).unwrap();
    let dest=archive.with_extension("");let marker=t.path().join("retry.lock-journal");
    let body=format!("FileLock-Rust journal\naction=backup-copy\nfolder={:?}\narchive={:?}\nstage={:?}\n",dest.as_os_str(),archive.as_os_str(),t.path().join("ignored").as_os_str());
    fs::write(&marker,&body).unwrap();
    let pw=support::PASSWORD;
    assert!(restore_copy(&archive,pw).is_err());assert!(marker.exists());assert!(!dest.exists());
    fs::write(&marker,"forged marker").unwrap();assert!(restore_copy(&archive,pw).is_err());assert!(marker.exists());assert!(archive.exists());
}


#[test]fn finalize_lock_requires_authenticated_identical_source(){
    use filelock::folder::finalize_lock_verified;
    let t=Fixture::new();let src=t.path().join("finalize");fs::create_dir(&src).unwrap();fs::create_dir(src.join("sub")).unwrap();fs::create_dir(src.join("empty")).unwrap();
    fs::write(src.join("a"),b"keep").unwrap();fs::write(src.join("sub").join("b"),b"content").unwrap();
    let archive=backup(&src,PW).unwrap();
    assert!(finalize_lock_verified(&archive,b"wrong password").is_err());assert!(src.join("a").exists());assert!(archive.exists());
    fs::write(src.join("a"),b"changed").unwrap();
    assert!(finalize_lock_verified(&archive,PW).is_err());assert_eq!(fs::read(src.join("a")).unwrap(),b"changed");
    fs::write(src.join("a"),b"keep").unwrap();fs::write(src.join("new"),b"not archived").unwrap();
    assert!(finalize_lock_verified(&archive,PW).is_err());assert!(src.join("new").exists());assert!(src.join("sub").join("b").exists());fs::remove_file(src.join("new")).unwrap();
    {let _open=fs::File::open(src.join("a")).unwrap();assert!(finalize_lock_verified(&archive,PW).is_err());assert!(src.join("a").exists());}
    finalize_lock_verified(&archive,PW).unwrap();assert!(!src.exists());assert!(archive.exists());assert!(!t.path().join("finalize.lock-journal").exists());
    assert_eq!(restore_copy(&archive,PW).unwrap(),src);
    assert_eq!(fs::read(src.join("a")).unwrap(),b"keep");assert_eq!(fs::read(src.join("sub").join("b")).unwrap(),b"content");assert!(src.join("empty").is_dir());
}


#[test]fn recovery_copy_preserves_partial_source_and_finalize_journal(){
    use filelock::folder::restore_recovery_copy;
    let t=Fixture::new();let archive=t.path().join("partial.lock");
    fs::write(&archive,native_fixture()).unwrap();
    let source=archive.with_extension("");fs::create_dir(&source).unwrap();fs::write(source.join("leftover"),b"keep").unwrap();
    let marker=t.path().join("partial.lock-journal");fs::write(&marker,"interrupted finalize-lock").unwrap();
    let pw=support::PASSWORD;
    assert!(restore_recovery_copy(&archive,b"wrong password").is_err());
    let dest=restore_recovery_copy(&archive,pw).unwrap();
    assert_ne!(dest,source);assert!(dest.file_name().unwrap().to_string_lossy().starts_with("FileLock-recovered-"));
    assert!(dest.join("hello.txt").is_file());assert_eq!(fs::read(source.join("leftover")).unwrap(),b"keep");
    assert_eq!(fs::read_to_string(marker).unwrap(),"interrupted finalize-lock");assert!(archive.exists());
}


#[test]fn finalize_unlock_only_removes_verified_archive(){
    use filelock::folder::{finalize_lock_verified,finalize_unlock_verified};
    let t=Fixture::new();let src=t.path().join("unlock");fs::create_dir(&src).unwrap();fs::write(src.join("file"),b"content").unwrap();
    let archive=backup(&src,PW).unwrap();
    finalize_lock_verified(&archive,PW).unwrap();restore_copy(&archive,PW).unwrap();
    assert!(finalize_unlock_verified(&archive,b"wrong password").is_err());assert!(archive.exists());
    fs::write(src.join("file"),b"changed").unwrap();assert!(finalize_unlock_verified(&archive,PW).is_err());assert!(archive.exists());
    fs::write(src.join("file"),b"content").unwrap();
    {let _open=fs::File::open(&archive).unwrap();assert!(finalize_unlock_verified(&archive,PW).is_err());assert!(archive.exists());}
    finalize_unlock_verified(&archive,PW).unwrap();assert!(!archive.exists());assert_eq!(fs::read(src.join("file")).unwrap(),b"content");assert!(!t.path().join("unlock.lock-journal").exists());
}


#[test]fn resume_partial_lock_only_removes_matching_remaining_files(){
    use filelock::folder::finalize_lock_verified;
    let t=Fixture::new();let src=t.path().join("resume-lock");fs::create_dir(&src).unwrap();
    fs::write(src.join("a"),b"first").unwrap();fs::write(src.join("b"),b"second").unwrap();
    let archive=backup(&src,PW).unwrap();let marker=t.path().join("resume-lock.lock-journal");
    let body=format!("FileLock-Rust journal\naction=finalize-lock\nfolder={:?}\narchive={:?}\nstage={:?}\n",src.as_os_str(),archive.as_os_str(),archive.as_os_str());
    fs::write(&marker,&body).unwrap();fs::remove_file(src.join("a")).unwrap();fs::write(src.join("new"),b"unarchived").unwrap();
    assert!(finalize_lock_verified(&archive,PW).is_err());assert!(src.join("b").exists());assert!(src.join("new").exists());assert!(marker.exists());
    fs::remove_file(src.join("new")).unwrap();
    assert!(finalize_lock_verified(&archive,b"wrong password").is_err());assert!(src.join("b").exists());
    finalize_lock_verified(&archive,PW).unwrap();assert!(!src.exists());assert!(!marker.exists());assert!(archive.exists());
    restore_copy(&archive,PW).unwrap();filelock::folder::finalize_unlock_verified(&archive,PW).unwrap();
    assert_eq!(fs::read(src.join("a")).unwrap(),b"first");assert_eq!(fs::read(src.join("b")).unwrap(),b"second");
}


#[test]fn interrupted_backup_retries_without_touching_old_stage(){
    let t=Fixture::new();let src=t.path().join("retry-backup");fs::create_dir(&src).unwrap();fs::write(src.join("a"),b"data").unwrap();
    let archive=t.path().join("retry-backup.lock");let stage=t.path().join("old-encrypted-stage");fs::write(&stage,b"partial archive").unwrap();
    let marker=t.path().join("retry-backup.lock-journal");let body=format!("FileLock-Rust journal\naction=backup-copy\nfolder={:?}\narchive={:?}\nstage={:?}\n",src.as_os_str(),archive.as_os_str(),stage.as_os_str());
    fs::write(&marker,&body).unwrap();
    assert_eq!(backup(&src,PW).unwrap(),archive);assert_eq!(fs::read(&stage).unwrap(),b"partial archive");assert!(src.join("a").exists());
    assert!(!marker.exists());
    assert!(fs::read_dir(t.path()).unwrap().filter_map(Result::ok).any(|e|e.file_name().to_string_lossy().starts_with(".lock-journal-history-")));
}


#[test]fn reserved_lock_suffix_folder_is_refused_before_writing(){
    let t=Fixture::new();let src=t.path().join("reserved.LOCK");fs::create_dir(&src).unwrap();fs::write(src.join("data"),b"keep").unwrap();
    assert!(backup(&src,PW).is_err());
    assert!(filelock::folder::backup_for_lock(&src,PW).is_err());
    assert_eq!(fs::read(src.join("data")).unwrap(),b"keep");
    assert!(!t.path().join("reserved.LOCK.lock").exists());
    assert!(!t.path().join("reserved.LOCK.lock-journal").exists());
}


#[test]fn rust_revision_one_restores_without_changing_archive(){
    let t=Fixture::new();let p=t.path().join("old.lock");let bytes=support::revision_one(&support::sample_tar());
    fs::write(&p,&bytes).unwrap();
    let dest=restore_copy(&p,support::PASSWORD).unwrap();
    assert_eq!(fs::read(&p).unwrap(),bytes.as_slice());
    assert_eq!(fs::read(dest.join("hello.txt")).unwrap().len(),46);
    assert_eq!(fs::read(dest.join("Tiếng Việt.txt")).unwrap().len(),19);
    assert!(!t.path().join("old.lock-journal").exists());
}


#[test]fn completed_lock_transfers_verified_guard_until_dropped(){
    use filelock::folder::{finalize_lock_guarded,finalize_unlock_verified};
    let t=Fixture::new();let src=t.path().join("guarded-finalize");
    fs::create_dir(&src).unwrap();fs::write(src.join("a"),b"safe").unwrap();
    let archive=backup(&src,PW).unwrap();
    let guard=finalize_lock_guarded(&archive,PW).unwrap();
    assert!(!src.exists());assert!(archive.exists());
    assert!(fs::remove_file(&archive).is_err());
    assert!(fs::OpenOptions::new().write(true).open(&archive).is_err());
    restore_copy(&archive,PW).unwrap();
    assert!(finalize_unlock_verified(&archive,PW).is_err());
    drop(guard);
    finalize_unlock_verified(&archive,PW).unwrap();
    assert!(!archive.exists());assert_eq!(fs::read(src.join("a")).unwrap(),b"safe");
}

#[test]fn prepared_transaction_roundtrip_with_small_file_batches(){
    use filelock::folder::{prepare_lock_interactive,prepare_restore};
    let t=Fixture::new();let src=t.path().join("prepared-batches");fs::create_dir(&src).unwrap();
    for i in 0..300{fs::write(src.join(format!("small-{i:03}")),vec![i as u8;1024+i]).unwrap();}
    fs::create_dir(src.join("empty")).unwrap();fs::write(src.join("large"),vec![42;1024*1024]).unwrap();
    let start=std::time::Instant::now();
    let tx=prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();
    let archive=tx.path().to_owned();let guard=tx.finish().unwrap();
    eprintln!("Prepared lock: {:?}",start.elapsed());
    assert!(!src.exists());assert!(archive.exists());drop(guard);
    let start=std::time::Instant::now();let tx=prepare_restore(&archive,PW).unwrap();
    assert_eq!(tx.path(),src.as_path());tx.finish().unwrap();
    eprintln!("Prepared unlock: {:?}",start.elapsed());
    assert!(!archive.exists());assert!(src.join("empty").is_dir());
    for i in 0..300{assert_eq!(fs::read(src.join(format!("small-{i:03}"))).unwrap(),vec![i as u8;1024+i]);}
    assert_eq!(fs::read(src.join("large")).unwrap(),vec![42;1024*1024]);
}
#[test]fn prepared_transactions_preserve_copies_on_changed_source(){
    use filelock::folder::{prepare_lock_interactive,prepare_restore,finalize_lock_verified};
    let t=Fixture::new();let src=t.path().join("prepared-changes");fs::create_dir(&src).unwrap();fs::write(src.join("a"),b"original").unwrap();
    let tx=prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();let archive=tx.path().to_owned();
    fs::write(src.join("a"),b"changed").unwrap();assert!(tx.finish().is_err());assert!(archive.exists());assert_eq!(fs::read(src.join("a")).unwrap(),b"changed");
    fs::write(src.join("a"),b"original").unwrap();finalize_lock_verified(&archive,PW).unwrap();
    let tx=prepare_restore(&archive,PW).unwrap();fs::write(src.join("a"),b"changed again").unwrap();
    assert!(tx.finish().is_err());assert!(archive.exists());assert_eq!(fs::read(src.join("a")).unwrap(),b"changed again");
}

#[test]fn new_folder_archive_uses_native_rust_format(){
    let t=Fixture::new();let src=t.path().join("native-format");fs::create_dir(&src).unwrap();
    fs::write(src.join("data"),b"original").unwrap();let archive=backup(&src,PW).unwrap();
    let bytes=fs::read(&archive).unwrap();assert_eq!(&bytes[..10],filelock::crypto::MAGIC);
    let verified=authenticate_file(&archive,PW).unwrap();assert!(verified.plaintext_bytes>0);
    let original=src.join("data");assert_eq!(fs::read(&original).unwrap(),b"original");
    let other=t.path().join("native-copy.lock");fs::write(&other,&bytes).unwrap();
    let restored=restore_copy(&other,PW).unwrap();assert_eq!(fs::read(restored.join("data")).unwrap(),b"original");
}
#[test]fn legacy_recovery_blocks_destructive_operations(){
    let t=Fixture::new();let src=t.path().join("recover");fs::create_dir(&src).unwrap();
    fs::write(src.join("data"),b"source").unwrap();
    let recovery=t.path().join("recover.lock-recovery");fs::create_dir(&recovery).unwrap();fs::write(recovery.join("keep"),b"recovery").unwrap();
    assert!(backup(&src,PW).is_err());assert_eq!(fs::read(src.join("data")).unwrap(),b"source");assert_eq!(fs::read(recovery.join("keep")).unwrap(),b"recovery");
    assert!(!t.path().join("recover.lock").exists());
}

#[test]fn prepared_lock_tampered_archive_keeps_original(){
    let t=Fixture::new();let src=t.path().join("damaged");fs::create_dir(&src).unwrap();
    fs::write(src.join("data"),b"keep").unwrap();
    let tx=filelock::folder::prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();
    let archive=tx.path().to_owned();let mut bytes=fs::read(&archive).unwrap();let last=bytes.len()-1;bytes[last]^=1;fs::write(&archive,&bytes).unwrap();
    assert!(tx.finish().is_err());assert_eq!(fs::read(src.join("data")).unwrap(),b"keep");
    assert_eq!(fs::read(&archive).unwrap(),bytes);assert!(!t.path().join("damaged.lock-recovery").exists());
}
#[test]fn prepared_restore_keeps_original_archive_pinned(){
    let t=Fixture::new();let src=t.path().join("held-restore");fs::create_dir(&src).unwrap();
    fs::write(src.join("data"),b"original").unwrap();
    let tx=filelock::folder::prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();let archive=tx.path().to_owned();drop(tx.finish().unwrap());
    assert!(!t.path().join("held-restore.lock-recovery").exists());
    let tx=filelock::folder::prepare_restore(&archive,PW).unwrap();
    assert!(fs::remove_file(&archive).is_err());assert!(fs::OpenOptions::new().write(true).open(&archive).is_err());
    tx.finish().unwrap();assert!(!archive.exists());assert_eq!(fs::read(src.join("data")).unwrap(),b"original");
}

#[test]fn fast_lock_detects_same_length_same_timestamp_source_change(){
    let t=Fixture::new();let src=t.path().join("same-metadata");fs::create_dir(&src).unwrap();
    let file=src.join("data");fs::write(&file,b"original").unwrap();let old=fs::metadata(&file).unwrap().modified().unwrap();
    let tx=filelock::folder::prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();
    let archive=tx.path().to_owned();
    fs::write(&file,b"modified").unwrap();
    fs::OpenOptions::new().write(true).open(&file).unwrap().set_modified(old).unwrap();
    assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(),old);
    assert!(tx.finish().is_err());assert!(archive.exists());
    assert_eq!(fs::read(&file).unwrap(),b"modified");
    assert!(!t.path().join("same-metadata.lock-recovery").exists());
}
#[test]fn fast_lock_detects_new_file_after_preparation(){
    let t=Fixture::new();let src=t.path().join("new-entry");fs::create_dir(&src).unwrap();
    fs::write(src.join("old"),b"existing").unwrap();
    let tx=filelock::folder::prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();
    let archive=tx.path().to_owned();
    fs::write(src.join("new"),b"keep this").unwrap();
    assert!(tx.finish().is_err());assert!(archive.exists());
    assert_eq!(fs::read(src.join("old")).unwrap(),b"existing");
    assert_eq!(fs::read(src.join("new")).unwrap(),b"keep this");
}

#[test]fn streaming_restore_rejects_bad_terminal_tag_without_publication(){
    let t=Fixture::new();let src=t.path().join("late-corruption");fs::create_dir(&src).unwrap();
    fs::write(src.join("first"),vec![0x5a;5*1024*1024]).unwrap();
    fs::write(src.join("second"),b"original").unwrap();
    let tx=filelock::folder::prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();
    let archive=tx.path().to_owned();
    // Non-destructive backup was published; remove the test source only.
    drop(tx);fs::remove_dir_all(&src).unwrap();
    let mut bytes=fs::read(&archive).unwrap();let last=bytes.len()-1;bytes[last]^=1;fs::write(&archive,&bytes).unwrap();
    assert!(filelock::folder::prepare_restore(&archive,PW).is_err());
    assert!(!src.exists());assert_eq!(fs::read(&archive).unwrap(),bytes);
    assert!(t.path().join("late-corruption.lock-journal").exists());
}
#[test]fn streaming_restore_wrong_password_does_not_create_staging_or_journal(){
    let t=Fixture::new();let src=t.path().join("wrong-password-stream");fs::create_dir(&src).unwrap();
    fs::write(src.join("data"),b"original").unwrap();let archive=backup(&src,PW).unwrap();
    fs::remove_dir_all(&src).unwrap();
    assert!(filelock::folder::prepare_restore(&archive,b"incorrect password").is_err());
    assert!(!src.exists());assert!(archive.is_file());
    assert!(!t.path().join("wrong-password-stream.lock-journal").exists());
    assert!(!fs::read_dir(t.path()).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".lock-restore-")));
}


// Deterministic interrupted states, equivalent to interruption after
// rename or partial deletion. Only synthetic files under a unique fixture.
fn recovery_transaction(t:&Fixture)->(PathBuf,PathBuf,PathBuf,PathBuf){
    let src=t.path().join("interrupted");fs::create_dir(&src).unwrap();
    fs::write(src.join("a"),b"first").unwrap();fs::write(src.join("b"),b"second").unwrap();
    let archive=backup(&src,PW).unwrap();let recovery=t.path().join("interrupted.lock-recovery");
    let marker=t.path().join("interrupted.lock-journal");
    let body=format!("FileLock-Rust journal\naction=finalize-lock\nfolder={:?}\narchive={:?}\nstage={:?}\n",src.as_os_str(),archive.as_os_str(),recovery.as_os_str());
    fs::write(&marker,body).unwrap();fs::rename(&src,&recovery).unwrap();
    (src,archive,recovery,marker)
}
#[test]fn interrupted_named_recovery_can_resume_and_restore_complete_archive(){
    let t=Fixture::new();let (src,archive,recovery,marker)=recovery_transaction(&t);
    fs::remove_file(recovery.join("a")).unwrap();
    assert!(filelock::folder::finalize_lock_verified(&archive,b"wrong password").is_err());
    assert_eq!(fs::read(recovery.join("b")).unwrap(),b"second");assert!(marker.exists());
    filelock::folder::finalize_lock_verified(&archive,PW).unwrap();
    assert!(!src.exists());assert!(!recovery.exists());assert!(!marker.exists());assert!(archive.exists());
    filelock::folder::prepare_restore(&archive,PW).unwrap().finish().unwrap();
    assert_eq!(fs::read(src.join("a")).unwrap(),b"first");assert_eq!(fs::read(src.join("b")).unwrap(),b"second");assert!(!archive.exists());
}
#[test]fn named_recovery_refuses_changed_files_and_sharing_failure(){
    let t=Fixture::new();let (_,archive,recovery,marker)=recovery_transaction(&t);
    fs::write(recovery.join("b"),b"changed").unwrap();
    assert!(filelock::folder::finalize_lock_verified(&archive,PW).is_err());
    assert_eq!(fs::read(recovery.join("a")).unwrap(),b"first");assert_eq!(fs::read(recovery.join("b")).unwrap(),b"changed");
    fs::write(recovery.join("b"),b"second").unwrap();
    {let _open=fs::File::open(recovery.join("b")).unwrap();assert!(filelock::folder::finalize_lock_verified(&archive,PW).is_err());}
    assert!(recovery.join("a").exists());assert!(recovery.join("b").exists());assert!(archive.exists());assert!(marker.exists());
}
#[test]fn named_recovery_with_recreated_original_never_deletes_either_tree(){
    let t=Fixture::new();let (src,archive,recovery,marker)=recovery_transaction(&t);
    fs::create_dir(&src).unwrap();fs::write(src.join("new"),b"new source").unwrap();
    assert!(filelock::folder::finalize_lock_verified(&archive,PW).is_err());
    let recovered=filelock::folder::restore_recovery_copy(&archive,PW).unwrap();
    assert_eq!(fs::read(recovered.join("a")).unwrap(),b"first");assert_eq!(fs::read(recovered.join("b")).unwrap(),b"second");
    assert_eq!(fs::read(src.join("new")).unwrap(),b"new source");assert!(recovery.join("a").exists());assert!(archive.exists());assert!(marker.exists());
}
#[test]fn named_recovery_without_valid_journal_allows_only_independent_copy(){
    let t=Fixture::new();let (src,archive,recovery,marker)=recovery_transaction(&t);
    fs::remove_file(&marker).unwrap();
    assert!(filelock::folder::finalize_lock_verified(&archive,PW).is_err());
    let recovered=filelock::folder::restore_recovery_copy(&archive,PW).unwrap();
    assert_eq!(fs::read(recovered.join("b")).unwrap(),b"second");assert!(!src.exists());assert!(recovery.join("a").exists());assert!(archive.exists());
    let forged=format!("FileLock-Rust journal\naction=finalize-lock\nfolder={:?}\narchive={:?}\nstage={:?}\n",src.as_os_str(),archive.as_os_str(),recovered.as_os_str());
    fs::write(&marker,&forged).unwrap();
    assert!(filelock::folder::finalize_lock_verified(&archive,PW).is_err());
    assert_eq!(fs::read_to_string(&marker).unwrap(),forged);assert!(recovery.join("b").exists());assert!(recovered.join("a").exists());
}
#[test]fn rolled_back_recovery_requires_full_original_match(){
    let t=Fixture::new();let (src,archive,recovery,marker)=recovery_transaction(&t);
    fs::rename(&recovery,&src).unwrap();fs::remove_file(src.join("a")).unwrap();
    assert!(filelock::folder::finalize_lock_verified(&archive,PW).is_err());
    assert_eq!(fs::read(src.join("b")).unwrap(),b"second");assert!(archive.exists());assert!(marker.exists());
}


#[test]fn orphaned_unlock_journal_is_preserved_as_history_without_touching_data(){
    use filelock::folder::archive_orphaned_unlock_journal;
    let t=Fixture::new();let src=t.path().join("orphan-unlock");fs::create_dir(&src).unwrap();
    let archive=t.path().join("orphan-unlock.lock");let marker=t.path().join("orphan-unlock.lock-journal");
    fs::write(src.join("keep"),b"restored data").unwrap();
    let body=format!("FileLock-Rust journal\naction=finalize-unlock\nfolder={:?}\narchive={:?}\nstage={:?}\n",src.as_os_str(),archive.as_os_str(),archive.as_os_str());
    fs::write(&marker,&body).unwrap();
    let history=archive_orphaned_unlock_journal(&archive).unwrap();
    assert_eq!(fs::read_to_string(&history).unwrap(),body);assert!(!marker.exists());
    assert_eq!(fs::read(src.join("keep")).unwrap(),b"restored data");assert!(!archive.exists());
    assert!(archive_orphaned_unlock_journal(&archive).is_err());
}
#[test]fn orphaned_unlock_journal_refuses_archive_recovery_or_wrong_marker(){
    use filelock::folder::archive_orphaned_unlock_journal;
    let t=Fixture::new();let src=t.path().join("orphan-unsafe");fs::create_dir(&src).unwrap();
    let archive=t.path().join("orphan-unsafe.lock");let marker=t.path().join("orphan-unsafe.lock-journal");
    let recovery=t.path().join("orphan-unsafe.lock-recovery");fs::write(src.join("keep"),b"data").unwrap();
    let body=format!("FileLock-Rust journal\naction=finalize-unlock\nfolder={:?}\narchive={:?}\nstage={:?}\n",src.as_os_str(),archive.as_os_str(),archive.as_os_str());
    fs::write(&marker,&body).unwrap();fs::write(&archive,b"existing archive").unwrap();
    assert!(archive_orphaned_unlock_journal(&archive).is_err());assert_eq!(fs::read(&archive).unwrap(),b"existing archive");fs::remove_file(&archive).unwrap();
    fs::create_dir(&recovery).unwrap();fs::write(recovery.join("keep"),b"recovery").unwrap();
    assert!(archive_orphaned_unlock_journal(&archive).is_err());assert_eq!(fs::read(recovery.join("keep")).unwrap(),b"recovery");fs::remove_dir_all(&recovery).unwrap();
    let wrong=body.replace("action=finalize-unlock","action=backup-copy");fs::write(&marker,&wrong).unwrap();
    assert!(archive_orphaned_unlock_journal(&archive).is_err());assert_eq!(fs::read_to_string(&marker).unwrap(),wrong);
    fs::write(&marker,&body).unwrap();fs::remove_dir_all(&src).unwrap();
    assert!(archive_orphaned_unlock_journal(&archive).is_err());assert!(marker.exists());
}


// Exercise actual abrupt process termination on Windows, not a manually
// constructed journal. The child uses only a unique synthetic fixture and
// blocks at a real transaction checkpoint until the parent kills it.
const CRASH_CHILD_ENV:&str="FILELOCK_TEST_CRASH_FIXTURE";
const CRASH_PHASE_ENV:&str="FILELOCK_TEST_CRASH_PHASE";

#[test]fn transaction_crash_child(){
    let Some(root)=std::env::var_os(CRASH_CHILD_ENV)else{return;};
    let root=PathBuf::from(root);
    let phase=std::env::var(CRASH_PHASE_ENV).unwrap();
    // Require a deliberately prepared, uniquely named fixture.
    assert!(root.is_absolute());
    assert!(root.file_name().unwrap().to_string_lossy().starts_with("filelock-test-"));
    assert_eq!(fs::read(root.join("test-only")).unwrap(),b"FileLock synthetic crash fixture");
    let source=root.join("source");
    let archive=root.join("source.lock");
    let checkpoint=if phase=="lock"{"Đã kiểm tra nguồn và quyền truy cập trong"}else if phase=="unlock"{"Đã chuẩn bị xóa tệp .lock trong"}else{panic!("unknown crash phase")};
    let mut report=|message:&str|{
        if message.starts_with(checkpoint){
            fs::write(root.join("checkpoint"),phase.as_bytes()).unwrap();
            // TerminateProcess from the parent bypasses Rust destructors.
            // Bound this wait even if the parent unexpectedly disappears.
            for _ in 0..1200{std::thread::sleep(std::time::Duration::from_millis(100));}
            panic!("crash test parent did not terminate child");
        }
    };
    if phase=="lock"{
        let tx=filelock::folder::prepare_lock_interactive(&source,PW,&mut |_|false,&mut |_|{}).unwrap();
        let _=tx.finish_interactive(&mut report).unwrap();
    }else{
        let tx=filelock::folder::prepare_restore(&archive,PW).unwrap();
        tx.finish_interactive(&mut report).unwrap();
    }
    panic!("transaction completed without crash checkpoint");
}

fn terminate_at_transaction_checkpoint(root:&Path,phase:&str){
    use std::{process::{Command,Stdio},time::{Duration,Instant}};
    fs::write(root.join("test-only"),b"FileLock synthetic crash fixture").unwrap();
    let mut child=Command::new(std::env::current_exe().unwrap())
        .args(["--exact","transaction_crash_child","--nocapture","--test-threads=1"])
        .env(CRASH_CHILD_ENV,root).env(CRASH_PHASE_ENV,phase)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let start=Instant::now();
    let checkpoint=root.join("checkpoint");
    loop{
        if fs::read(&checkpoint).ok().as_deref()==Some(phase.as_bytes()){break;}
        if let Some(status)=child.try_wait().unwrap(){panic!("crash child exited before checkpoint {phase}: {status}");}
        if start.elapsed()>Duration::from_secs(90){
            let _=child.kill();let _=child.wait();
            panic!("timed out waiting for crash checkpoint {phase}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let killed=child.kill();
    let status=child.wait().unwrap();
    killed.unwrap();
    assert!(!status.success());
    fs::remove_file(checkpoint).unwrap();
}

#[test]fn actual_process_termination_during_lock_can_resume(){
    let t=Fixture::new();let source=t.path().join("source");fs::create_dir(&source).unwrap();
    fs::write(source.join("a"),b"first").unwrap();fs::write(source.join("b"),b"second").unwrap();
    let archive=t.path().join("source.lock");let recovery=t.path().join("source.lock-recovery");let marker=t.path().join("source.lock-journal");
    terminate_at_transaction_checkpoint(t.path(),"lock");
    assert!(!source.exists());assert!(archive.is_file());assert!(marker.is_file());
    assert_eq!(fs::read(recovery.join("a")).unwrap(),b"first");assert_eq!(fs::read(recovery.join("b")).unwrap(),b"second");
    filelock::folder::finalize_lock_verified(&archive,PW).unwrap();
    assert!(!recovery.exists());assert!(!marker.exists());assert!(archive.exists());
    filelock::folder::prepare_restore(&archive,PW).unwrap().finish().unwrap();
    assert_eq!(fs::read(source.join("a")).unwrap(),b"first");assert_eq!(fs::read(source.join("b")).unwrap(),b"second");assert!(!archive.exists());
}

#[test]fn actual_process_termination_after_unlock_acl_removal_can_retry(){
    let t=Fixture::new();let source=t.path().join("source");fs::create_dir(&source).unwrap();
    fs::write(source.join("a"),b"original payload").unwrap();
    let tx=filelock::folder::prepare_lock_interactive(&source,PW,&mut |_|false,&mut |_|{}).unwrap();
    let archive=tx.path().to_owned();drop(tx.finish().unwrap());
    let marker=t.path().join("source.lock-journal");
    let original=fs::read(&archive).unwrap();
    terminate_at_transaction_checkpoint(t.path(),"unlock");
    assert_eq!(fs::read(&archive).unwrap(),original);
    assert_eq!(fs::read(source.join("a")).unwrap(),b"original payload");assert!(marker.is_file());
    // A forced kill cannot execute the best-effort ACL rollback. The
    // surviving archive and restored data must permit an explicit retry.
    filelock::folder::finalize_unlock_verified(&archive,PW).unwrap();
    assert!(!archive.exists());assert!(!marker.exists());
    assert_eq!(fs::read(source.join("a")).unwrap(),b"original payload");
}

#[test]
fn portable_sibling_round_trip(){
    use filelock::folder::{prepare_lock_interactive,prepare_restore};
    let exe=std::env::current_exe().unwrap();
    if std::env::var_os("FILELOCK_PORTABLE_TEST_CHILD").is_none(){
        // Reproduce Documents/FileLock.exe beside Documents/Tien Profile
        // in a disposable directory, never in the user's real Documents.
        let fixture=Fixture::new();
        let docs=fixture.path().join("Documents");
        fs::create_dir(&docs).unwrap();
        let app=docs.join("FileLock.exe");
        fs::copy(&exe,&app).unwrap();
        let result=std::process::Command::new(&app)
            .args(["--exact","portable_sibling_round_trip","--nocapture"])
            .env("FILELOCK_PORTABLE_TEST_CHILD","1").output().unwrap();
        assert!(result.status.success(),"{result:?}");
        assert_eq!(fs::read(docs.join("Tien Profile/sample.txt")).unwrap(),b"sample");
        assert!(app.is_file());
        return;
    }
    assert_eq!(exe.file_name().unwrap(),"FileLock.exe");
    let docs=exe.parent().unwrap();
    let src=docs.join("Tien Profile");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("sample.txt"),b"sample").unwrap();
    let tx=prepare_lock_interactive(&src,PW,&mut |_|false,&mut |_|{}).unwrap();
    let archive=tx.path().to_owned();
    assert_eq!(archive,docs.join("Tien Profile.lock"));
    drop(tx.finish().unwrap());
    assert!(!src.exists()&&archive.is_file()&&exe.is_file());
    prepare_restore(&archive,PW).unwrap().finish().unwrap();
    assert!(!archive.exists()&&exe.is_file());
    assert_eq!(fs::read(src.join("sample.txt")).unwrap(),b"sample");
}
