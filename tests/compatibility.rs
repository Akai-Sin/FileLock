use filelock::crypto::{authenticate,encode_tar,HEADER,BLOCK,MAGIC};
use std::io::Cursor;
const PASS:&[u8]="Fixture-mật-khẩu-2026".as_bytes();
fn encrypted(input:&[u8])->Vec<u8>{let mut out=vec![];encode_tar(&mut Cursor::new(input),&mut out,PASS).unwrap();out}
fn verify(b:&[u8])->bool{authenticate(&mut Cursor::new(b),PASS).is_ok()}
#[test]fn new_container_roundtrip(){let data=b"Rust-native .lock";let b=encrypted(data);assert_eq!(&b[..10],MAGIC);let v=authenticate(&mut Cursor::new(b),PASS).unwrap();assert_eq!(v.plaintext_bytes,data.len()as u64);assert_eq!(v.tar_sha256,openssl::sha::sha256(data));}
#[test]fn empty_stream(){assert!(verify(&encrypted(b"")));}
#[test]fn wrong_password(){assert!(authenticate(&mut Cursor::new(encrypted(b"data")),b"wrong-password").is_err());}
#[test]fn tampered_header(){let mut b=encrypted(b"data");b[15]^=1;assert!(!verify(&b));}
#[test]fn altered_ciphertext(){let mut b=encrypted(b"data");b[HEADER+4]^=1;assert!(!verify(&b));}
#[test]fn altered_final_tag(){let mut b=encrypted(b"data");let n=b.len();b[n-1]^=1;assert!(!verify(&b));}
#[test]fn invalid_header(){let mut b=encrypted(b"data");b[0]^=1;assert!(!verify(&b));}
#[test]fn oversized_frame(){let mut b=encrypted(b"data");b[HEADER..HEADER+4].copy_from_slice(&u32::MAX.to_le_bytes());assert!(!verify(&b));}
#[test]fn truncated(){let b=encrypted(b"data");assert!(!verify(&b[..HEADER]));assert!(!verify(&b[..b.len()-20]));}
#[test]fn trailing_bytes(){let mut b=encrypted(b"data");b.push(0);assert!(!verify(&b));}
#[test]fn multiple_blocks(){let data=vec![0xa5;BLOCK+37];let b=encrypted(&data);let v=authenticate(&mut Cursor::new(b),PASS).unwrap();assert_eq!(v.plaintext_bytes,data.len()as u64);assert_eq!(v.tar_sha256,openssl::sha::sha256(&data));}
#[test]fn reordered_and_duplicated_frames(){
    let data=vec![0x5a;2*BLOCK];let b=encrypted(&data);let frame=BLOCK+20;
    let first=&b[HEADER..HEADER+frame];let second=&b[HEADER+frame..HEADER+2*frame];let end=&b[HEADER+2*frame..];
    let mut reordered=b[..HEADER].to_vec();reordered.extend_from_slice(second);reordered.extend_from_slice(first);reordered.extend_from_slice(end);assert!(!verify(&reordered));
    let mut duplicated=b[..HEADER].to_vec();duplicated.extend_from_slice(first);duplicated.extend_from_slice(first);duplicated.extend_from_slice(end);assert!(!verify(&duplicated));
}
#[test]fn cross_archive_splice(){let a=encrypted(b"same-size");let b=encrypted(b"same-size");assert_ne!(&a[10..HEADER],&b[10..HEADER]);let mut c=a[..HEADER].to_vec();c.extend_from_slice(&b[HEADER..]);assert!(!verify(&c));}
#[test]fn accepts_original_python_format(){let b=include_bytes!("fixtures/python-v1.lock");let tar=include_bytes!("fixtures/python-v1.tar");let v=authenticate(&mut Cursor::new(b),PASS).unwrap();assert_eq!(v.plaintext_bytes,tar.len() as u64);assert_eq!(v.tar_sha256,openssl::sha::sha256(tar));}
#[test]fn short_password(){assert!(encode_tar(&mut Cursor::new(b"data"),&mut vec![],b"short").is_err());}

#[test]fn reject_previous_rust_revision(){let mut b=vec![0;HEADER+20];b[..10].copy_from_slice(b"FILELOCK\0\x02");assert!(authenticate(&mut Cursor::new(b),PASS).is_err());}
#[test]fn wrapped_key_tamper(){let mut b=encrypted(b"data");b[62]^=1;assert!(!verify(&b));}
