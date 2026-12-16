//! Synthetic test inputs only. Never linked into the Windows application.
pub const PASSWORD:&[u8]=b"FileLock-test-only-03";

pub fn sample_tar()->Vec<u8>{
    let mut tar=tar::Builder::new(Vec::new());
    for (name,size) in [("hello.txt",46usize),("Tiếng Việt.txt",19usize)]{
        let mut h=tar::Header::new_ustar();
        h.set_size(size as u64);
        h.set_mode(0o600);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mtime(1_700_000_000);
        tar.append_data(&mut h,name,&vec![0x41u8;size][..]).unwrap();
    }
    tar.into_inner().unwrap()
}

// Independent read-compatibility vector for early Rust builds. Fixed inputs
// are public test values and must never be used by the production encoder.
pub fn revision_one(tar:&[u8])->Vec<u8>{
    let mut header=b"FILELOCK\0\x01".to_vec();
    header.extend_from_slice(&[0x76;16]);
    header.extend_from_slice(&[0x39;12]);
    let mut key=[0u8;32];
    openssl::pkcs5::scrypt(PASSWORD,&header[10..26],131072,8,1,256*1024*1024,&mut key).unwrap();
    let mut tag=[0u8;16];
    let body=openssl::symm::encrypt_aead(openssl::symm::Cipher::aes_256_gcm(),&key,Some(&header[26..]),&header,tar,&mut tag).unwrap();
    header.extend_from_slice(&body);
    header.extend_from_slice(&tag);
    header
}
