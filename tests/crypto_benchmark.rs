//! Optional production-parameter timing on synthetic data. No user files.
use filelock::crypto::{encode_tar,authenticate};
use std::{io::{self,Cursor,Read},time::Instant};

#[test]
#[ignore = "explicit performance run; uses the full 2 GiB KDF"]
fn production_crypto_timings(){
    let password=b"FileLock synthetic benchmark password";
    println!("FileLock production crypto benchmark (synthetic data)");
    println!("Logical processors: {:?}",std::thread::available_parallelism());
    for mib in [0usize,64,256]{
        let size=mib*1024*1024;
        let mut archive=Vec::new();
        archive.try_reserve_exact(size+8192).expect("reserve benchmark ciphertext");
        let mut source=io::repeat(0xa5).take(size as u64);
        let start=Instant::now();
        let encoded=encode_tar(&mut source,&mut archive,password).unwrap();
        let encrypt=start.elapsed().as_secs_f64();
        let start=Instant::now();
        let verified=authenticate(&mut Cursor::new(&archive),password).unwrap();
        let verify=start.elapsed().as_secs_f64();
        assert_eq!(encoded,verified);
        assert_eq!(verified.plaintext_bytes,size as u64);
        println!("{mib} MiB: encode {encrypt:.3}s, verify {verify:.3}s (includes Argon2id 2 GiB each)");
        if mib>0{
            println!("Effective rates: encode {:.2} MiB/s, verify {:.2} MiB/s",mib as f64/encrypt,mib as f64/verify);
        }
    }
    println!("Memory-backed synthetic stream; not a filesystem lock/unlock or peak RSS benchmark.");
}
