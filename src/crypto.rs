//! Wire format exactly as FileLock.py EncryptedWriter/EncryptedReader.
//! Do not publish decrypted bytes before GCM authentication. The public API
//! authenticates into a bounded in-memory buffer and never writes plaintext.
use openssl::{hash::{Hasher, MessageDigest}, pkcs5::scrypt, rand::rand_bytes, symm::{Cipher, Crypter, Mode}};
use std::{io::{self, Read, Seek, SeekFrom, Write}, path::Path, fs::OpenOptions};
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &[u8; 10] = b"FILELOCK\0\x01";
pub const HEADER: usize = MAGIC.len() + 16 + 12;
pub const BLOCK: usize = 4 * 1024 * 1024;
pub const MAX_STREAM: u64 = 60 * 1024 * 1024 * 1024;
const TAG: usize = 16;
fn invalid(msg: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg) }
fn crypto(e: openssl::error::ErrorStack) -> io::Error { io::Error::other(e) }
fn derive(password: &[u8], salt: &[u8]) -> io::Result<Zeroizing<[u8;32]>> {
    let mut key = Zeroizing::new([0u8;32]);
    scrypt(password, salt, 1 << 17, 8, 1, 256 * 1024 * 1024, &mut key[..]).map_err(crypto)?;
    Ok(key)
}
#[derive(Debug, PartialEq, Eq)]
pub struct Verified { pub plaintext_bytes: u64, pub tar_sha256: [u8;32] }

pub fn authenticate<R: Read + Seek>(input: &mut R, password: &[u8]) -> io::Result<Verified> {
    let total = input.seek(SeekFrom::End(0))?;
    let size = total.checked_sub((HEADER + TAG) as u64).filter(|n| *n <= MAX_STREAM).ok_or_else(|| invalid("Kích thước .lock không hợp lệ"))?;
    input.seek(SeekFrom::Start(0))?;
    let mut header = [0; HEADER]; input.read_exact(&mut header)?;
    if &header[..MAGIC.len()] != MAGIC { return Err(invalid("Định dạng FileLock không hợp lệ")); }
    input.seek(SeekFrom::End(-(TAG as i64)))?;
    let mut tag = [0; TAG]; input.read_exact(&mut tag)?;
    input.seek(SeekFrom::Start(HEADER as u64))?;
    let key = derive(password, &header[10..26])?;
    let mut c = Crypter::new(Cipher::aes_256_gcm(), Mode::Decrypt, &key[..], Some(&header[26..38])).map_err(crypto)?;
    c.pad(false); c.aad_update(&header).map_err(crypto)?;
    let mut raw = vec![0u8; BLOCK];
    let mut plain = Zeroizing::new(vec![0u8; BLOCK + 16]);
    let mut hash = Hasher::new(MessageDigest::sha256()).map_err(crypto)?;
    let mut left = size; let mut count = 0u64;
    while left > 0 {
        let n = left.min(BLOCK as u64) as usize;
        input.read_exact(&mut raw[..n])?;
        let out = c.update(&raw[..n], &mut plain[..]).map_err(crypto)?;
        hash.update(&plain[..out]).map_err(crypto)?;
        plain[..out].zeroize(); count += out as u64; left -= n as u64;
    }
    c.set_tag(&tag).map_err(crypto)?;
    let n = c.finalize(&mut plain[..]).map_err(|_| invalid("Mật khẩu sai hoặc dữ liệu bị thay đổi"))?;
    hash.update(&plain[..n]).map_err(crypto)?; count += n as u64;
    if count != size { return Err(invalid("Độ dài dữ liệu không khớp")); }
    let digest = hash.finish().map_err(crypto)?;
    let mut result = [0;32]; result.copy_from_slice(digest.as_ref());
    Ok(Verified { plaintext_bytes: count, tar_sha256: result })
}

pub fn authenticate_file(path: &Path, password: &[u8]) -> io::Result<Verified> {
    // Reject junctions/symlinks. On Windows deny write/delete sharing during
    // authentication and reject reparse-point handles, including the final item.
    for p in path.ancestors() {
        if p.as_os_str().is_empty() { continue; }
        let m = std::fs::symlink_metadata(p)?;
        if m.file_type().is_symlink() { return Err(invalid("Không hỗ trợ liên kết")); }
        #[cfg(windows)] { use std::os::windows::fs::MetadataExt; if m.file_attributes() & 0x400 != 0 { return Err(invalid("Không hỗ trợ reparse point")); } }
    }
    let mut opts = OpenOptions::new(); opts.read(true);
    #[cfg(windows)] { use std::os::windows::fs::OpenOptionsExt; opts.share_mode(1).custom_flags(0x00200000); }
    let mut f = opts.open(path)?;
    let m = f.metadata()?;
    if !m.is_file() { return Err(invalid("Không phải tệp thường")); }
    #[cfg(windows)] { use std::os::windows::fs::MetadataExt; if m.file_attributes() & 0x400 != 0 { return Err(invalid("Không hỗ trợ reparse point")); } }
    authenticate(&mut f, password)
}

/// Encodes a caller-supplied TAR stream. For fixture/interop tests only:
/// does not scan folders, delete source, publish archives or manage ACLs.
/// Caller must discard partial output on ANY error and authenticate the result.
pub fn encode_tar<R: Read, W: Write>(input: &mut R, output: &mut W, password: &[u8]) -> io::Result<Verified> {
    if std::str::from_utf8(password).map(|p| p.chars().count()).unwrap_or(0) < 8 { return Err(invalid("Mật khẩu mới tối thiểu 8 ký tự")); }
    let mut header = [0u8; HEADER]; header[..10].copy_from_slice(MAGIC);
    rand_bytes(&mut header[10..]).map_err(crypto)?;
    let key = derive(password, &header[10..26])?;
    let mut c = Crypter::new(Cipher::aes_256_gcm(), Mode::Encrypt, &key[..], Some(&header[26..])).map_err(crypto)?;
    c.pad(false); c.aad_update(&header).map_err(crypto)?;
    output.write_all(&header)?;
    let mut plain = Zeroizing::new(vec![0;BLOCK]); let mut encrypted = vec![0;BLOCK+16];
    let mut hash = Hasher::new(MessageDigest::sha256()).map_err(crypto)?; let mut size = 0u64;
    loop { let n = input.read(&mut plain[..])?; if n == 0 { break; }
        size = size.checked_add(n as u64).filter(|n| *n <= MAX_STREAM).ok_or_else(|| invalid("Vượt giới hạn 60 GiB"))?;
        hash.update(&plain[..n]).map_err(crypto)?;
        let m = c.update(&plain[..n], &mut encrypted).map_err(crypto)?; plain[..n].zeroize(); output.write_all(&encrypted[..m])?;
    }
    let n = c.finalize(&mut encrypted).map_err(crypto)?; output.write_all(&encrypted[..n])?;
    let mut tag = [0u8;TAG]; c.get_tag(&mut tag).map_err(crypto)?; output.write_all(&tag)?; output.flush()?;
    let digest = hash.finish().map_err(crypto)?; let mut result = [0;32]; result.copy_from_slice(digest.as_ref());
    Ok(Verified { plaintext_bytes: size, tar_sha256: result })
}
