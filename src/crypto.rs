//! Wire format exactly as FileLock.py EncryptedWriter/EncryptedReader.
//! Do not publish decrypted bytes before GCM authentication. The public API
//! authenticate() hashes through bounded buffers; decrypt_into is restricted to
//! the private restoration pipeline and requires a first authentication pass.
use openssl::{hash::{Hasher, MessageDigest}, pkcs5::scrypt, rand::rand_bytes, symm::{Cipher, Crypter, Mode}};
use std::{io::{self, Read, Seek, SeekFrom, Write}, path::Path, fs::OpenOptions};
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &[u8; 10] = b"FILELOCK\0\x01";
pub const HEADER: usize = MAGIC.len() + 16 + 12;
pub const BLOCK: usize = 4 * 1024 * 1024;
const BATCH: usize = 1024 * 1024;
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
    decrypt_into(input, password, &mut io::sink())
}

// Plaintext output is NOT authenticated until this returns Ok. Only call with a
// private, unpublished destination after a complete first authentication pass.
pub(crate) fn decrypt_into<R: Read + Seek, W: Write>(input: &mut R, password: &[u8], output: &mut W) -> io::Result<Verified> {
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
        output.write_all(&plain[..out])?;
        plain[..out].zeroize(); count += out as u64; left -= n as u64;
    }
    c.set_tag(&tag).map_err(crypto)?;
    let n = c.finalize(&mut plain[..]).map_err(|_| invalid("Mật khẩu sai hoặc dữ liệu bị thay đổi"))?;
    hash.update(&plain[..n]).map_err(crypto)?; output.write_all(&plain[..n])?; count += n as u64;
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

/// Stream a caller-supplied TAR into the original wire format.
pub fn encode_tar<R: Read, W: Write>(input: &mut R, output: &mut W, password: &[u8]) -> io::Result<Verified> {
    encode_with(output, password, |w| { io::copy(input, w)?; Ok(()) })
}

pub(crate) fn encode_with<W: Write>(output: &mut W, password: &[u8], produce: impl FnOnce(&mut EncryptSink<'_, W>) -> io::Result<()>) -> io::Result<Verified> {
    if std::str::from_utf8(password).map(|p| p.chars().count()).unwrap_or(0) < 8 { return Err(invalid("Mật khẩu mới tối thiểu 8 ký tự")); }
    let mut header = [0u8; HEADER]; header[..10].copy_from_slice(MAGIC);
    rand_bytes(&mut header[10..]).map_err(crypto)?;
    let key = derive(password, &header[10..26])?;
    let mut c = Crypter::new(Cipher::aes_256_gcm(), Mode::Encrypt, &key[..], Some(&header[26..])).map_err(crypto)?;
    c.pad(false); c.aad_update(&header).map_err(crypto)?;
    output.write_all(&header)?;
    let mut sink = EncryptSink { output, c, buffer: vec![0;BLOCK+16], pending:Zeroizing::new(vec![0;BATCH]), used:0, hash: Hasher::new(MessageDigest::sha256()).map_err(crypto)?, size:0, failed:false };
    produce(&mut sink)?;
    sink.finish()
}

pub(crate) struct EncryptSink<'a,W:Write> {
    output: &'a mut W, c:Crypter, buffer:Vec<u8>,
    pending:Zeroizing<Vec<u8>>, used:usize, hash:Hasher, size:u64, failed:bool
}
impl<W:Write> Write for EncryptSink<'_,W> {
    fn write(&mut self, data:&[u8]) -> io::Result<usize> {
        if self.failed{return Err(invalid("Luồng mã hóa đã bị lỗi"));}
        let n=data.len().min(BLOCK); if n==0 { return Ok(0); }
        let result=(||->io::Result<()>{
            self.size=self.size.checked_add(n as u64).filter(|n|*n<=MAX_STREAM).ok_or_else(||invalid("Vượt giới hạn 60 GiB"))?;
            let mut data=&data[..n];
            // Coalesce the small TAR header and file-copy writes. Large
            // writes bypass the plaintext staging buffer when it is empty.
            while !data.is_empty(){
                if self.used==0&&data.len()>=BATCH{
                    self.hash.update(data).map_err(crypto)?;
                    let m=self.c.update(data,&mut self.buffer).map_err(crypto)?;
                    self.output.write_all(&self.buffer[..m])?;
                    break;
                }
                let take=(BATCH-self.used).min(data.len());
                self.pending[self.used..self.used+take].copy_from_slice(&data[..take]);
                self.used+=take;data=&data[take..];
                if self.used==BATCH{self.emit_pending()?;}
            }
            Ok(())
        })();
        if result.is_err(){self.failed=true;}
        result.map(|_|n)
    }
    fn flush(&mut self)->io::Result<()> {
        if self.failed{return Err(invalid("Luồng mã hóa đã bị lỗi"));}
        let r=self.emit_pending().and_then(|_|self.output.flush());
        if r.is_err(){self.failed=true;}r
    }
}
impl<W:Write> EncryptSink<'_,W> {
    fn emit_pending(&mut self)->io::Result<()>{
        if self.used==0{return Ok(());}
        self.hash.update(&self.pending[..self.used]).map_err(crypto)?;
        let m=self.c.update(&self.pending[..self.used],&mut self.buffer).map_err(crypto)?;
        self.pending[..self.used].zeroize();self.used=0;
        self.output.write_all(&self.buffer[..m])
    }
    fn finish(mut self)->io::Result<Verified> {
        self.flush()?;
        let n=self.c.finalize(&mut self.buffer).map_err(crypto)?; self.output.write_all(&self.buffer[..n])?;
        let mut tag=[0;TAG]; self.c.get_tag(&mut tag).map_err(crypto)?; self.output.write_all(&tag)?; self.output.flush()?;
        let digest=self.hash.finish().map_err(crypto)?; let mut result=[0;32]; result.copy_from_slice(digest.as_ref());
        Ok(Verified{plaintext_bytes:self.size,tar_sha256:result})
    }
}


#[cfg(test)]
mod batch_tests{
    use super::*;
    #[test]fn mixed_write_sizes_and_flush_roundtrip(){
        let data=vec![0x5au8;BLOCK+BATCH+12345];
        let mut encrypted=Vec::new();
        let pw=b"FileLock-test-password";
        let a=encode_with(&mut encrypted,pw,|w|{
            w.write_all(&data[..17])?;w.flush()?;
            w.write_all(&data[17..12345])?;
            w.write_all(&data[12345..BLOCK+17])?;
            for c in data[BLOCK+17..].chunks(512){w.write_all(c)?;}
            Ok(())
        }).unwrap();
        assert_eq!(a.plaintext_bytes,data.len()as u64);
        assert_eq!(a.tar_sha256,openssl::sha::sha256(&data));
        let mut out=Vec::new();
        let b=decrypt_into(&mut std::io::Cursor::new(encrypted),pw,&mut out).unwrap();
        assert_eq!(a,b);assert_eq!(out,data);
    }
    #[test]fn failed_output_cannot_finalize(){
        struct Fail{written:usize}
        impl Write for Fail{
            fn write(&mut self,b:&[u8])->io::Result<usize>{
                if self.written>=HEADER{return Err(io::Error::other("injected write failure"));}
                self.written+=b.len();Ok(b.len())
            }
            fn flush(&mut self)->io::Result<()>{Ok(())}
        }
        let r=encode_with(&mut Fail{written:0},b"FileLock-test-password",|w|{
            w.write_all(b"small buffered data")?;
            assert!(w.flush().is_err());
            Ok(())
        });
        assert!(r.is_err());
    }
}
