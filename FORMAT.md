# FileLock native archive format

This is a new internal wire-format revision, not an application version displayed to the user. Filename suffix remains .lock. All lengths below are exact; no unspecified flags, padding, or algorithm negotiation.

## Header (50 bytes)
- 10 bytes: ASCII FILELOCK, NUL, byte 0x02.
- 32 bytes: random salt from OS-backed OpenSSL CSPRNG.
- 8 bytes: random nonce prefix from same CSPRNG.
- Argon2id v0x13, m=65536 KiB, t=3, p=4, output 32 bytes. Fixed parameters; no untrusted resource request.
- AES-256-GCM with 128-bit authentication tags, via RustCrypto. No compression; TAR/PAX plaintext payload (existing validated extractor retained).

## Frame encoding
Each frame: uint32 little-endian length, ciphertext of exactly that length, 16-byte tag. Nonempty frames contain 1..4,194,304 plaintext bytes. Implicit zero-based uint32 frame index. 12-byte nonce = header nonce prefix || index big-endian. Associated data = entire 50-byte header || index big-endian || length little-endian. Each frame is verified before output; never use a frame twice with the same key/nonce. New archive has fresh random salt and prefix.

A final zero-length frame is required, with its own nonce and tag. No bytes may follow it. A reader rejects truncated, reordered, duplicated, oversized, cross-archive or modified frames. No data is published until complete validation including final frame/EOF and TAR manifest checks. Limit: 1 TiB plaintext payload, at most 1,048,576 nonempty frames, plus one final frame. Full folder locking also has separate filesystem/handle limits. SHA-256 is calculated on complete plaintext for internal verification. This is a custom container using standard primitives, not a third-party audited file format.

## Migration
Old FILELOCK NUL 0x01 archives are rejected without modifying them. Keep the old application and original encrypted archives until data is successfully recovered and independently backed up. New Rust archives cannot be opened by the original Python reader.
