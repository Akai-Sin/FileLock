//! Windows CI explicitly runs these ignored integration tests with the legacy
//! Python reader/writer and a test-only cryptography dependency installed.
//! No Python dependency is needed by the compiled FileLock application.
use filelock::crypto::{authenticate, encode_tar};
use std::{io::{Cursor, Write}, process::{Command, Stdio}};
const PASS: &[u8] = "Fixture-mật-khẩu-2026".as_bytes();
const TAR: &[u8] = include_bytes!("fixtures/python-v1.tar");

fn legacy(mode: &str, input: &[u8]) -> Vec<u8> {
    let python = std::env::var_os("FILELOCK_INTEROP_PYTHON").unwrap_or_else(|| "python".into());
    let mut child = Command::new(python)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["tests/legacy_interop.py", mode])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().expect("start legacy interoperability checker");
    child.stdin.take().expect("stdin").write_all(input).expect("send public fixture");
    let result = child.wait_with_output().expect("legacy result");
    assert!(result.status.success(), "legacy checker failed: {}", String::from_utf8_lossy(&result.stderr));
    result.stdout
}

#[test]
#[ignore = "requires test-only Python + cryptography; run explicitly in Windows CI"]
fn fresh_python_archive_authenticates_in_rust() {
    let archive = legacy("encode", &[]);
    let verified = authenticate(&mut Cursor::new(archive), PASS).unwrap();
    assert_eq!(verified.plaintext_bytes, TAR.len() as u64);
    assert_eq!(verified.tar_sha256, openssl::sha::sha256(TAR));
}

#[test]
#[ignore = "requires test-only Python + cryptography; run explicitly in Windows CI"]
fn rust_archive_is_readable_by_original_python() {
    let mut archive = Vec::new();
    encode_tar(&mut Cursor::new(TAR), &mut archive, PASS).unwrap();
    let decoded = legacy("decode", &archive);
    assert_eq!(decoded.as_slice(), TAR);
}
