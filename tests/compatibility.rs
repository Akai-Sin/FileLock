use filelock::crypto::{authenticate, encode_tar, HEADER, BLOCK};
use std::io::Cursor;
const PASS:&str="Fixture-mật-khẩu-2026";
const LEGACY:&[u8]=include_bytes!("fixtures/python-v1.lock");
const TAR:&[u8]=include_bytes!("fixtures/python-v1.tar");
#[test] fn reads_python_v1(){let v=authenticate(&mut Cursor::new(LEGACY),PASS.as_bytes()).unwrap();assert_eq!(v.plaintext_bytes,TAR.len() as u64);assert_eq!(v.tar_sha256,openssl::sha::sha256(TAR));}
#[test] fn wrong_password(){assert!(authenticate(&mut Cursor::new(LEGACY),b"wrong-password").is_err());}
#[test] fn altered_ciphertext(){let mut b=LEGACY.to_vec();b[HEADER+12]^=1;assert!(authenticate(&mut Cursor::new(b),PASS.as_bytes()).is_err());}
#[test] fn altered_tag(){let mut b=LEGACY.to_vec();let n=b.len();b[n-1]^=1;assert!(authenticate(&mut Cursor::new(b),PASS.as_bytes()).is_err());}
#[test] fn invalid_header(){let mut b=LEGACY.to_vec();b[0]^=1;assert!(authenticate(&mut Cursor::new(b),PASS.as_bytes()).is_err());}
#[test] fn truncated(){assert!(authenticate(&mut Cursor::new(&LEGACY[..HEADER]),PASS.as_bytes()).is_err());}
#[test] fn writer_roundtrip(){let mut out=vec![];let v=encode_tar(&mut Cursor::new(TAR),&mut out,PASS.as_bytes()).unwrap();assert_eq!(v,authenticate(&mut Cursor::new(out),PASS.as_bytes()).unwrap());}
#[test] fn multiple_blocks(){let input=vec![0xa5;BLOCK+37];let mut out=vec![];let v=encode_tar(&mut Cursor::new(&input),&mut out,PASS.as_bytes()).unwrap();assert_eq!(v.plaintext_bytes,input.len() as u64);assert_eq!(v,authenticate(&mut Cursor::new(out),PASS.as_bytes()).unwrap());}
#[test] fn short_new_password(){assert!(encode_tar(&mut Cursor::new(TAR),&mut vec![],b"short").is_err());}
