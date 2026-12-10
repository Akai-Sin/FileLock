# FileLock archive formats

## Legacy revision 01 (read-only recovery; never written by new builds)

38-byte header: `FILELOCK` + NUL + 0x01 (10 bytes), random salt (16 bytes), random nonce (12 bytes). scrypt N=131072, r=8, p=1, dkLen=32, maxmem=256 MiB. Header is AES-256-GCM AAD; ciphertext is a streaming uncompressed TAR, followed by a 16-byte tag. Maximum TAR size is 60 GiB. Authenticate before extracting and check the tag again before publishing the private restore directory. The key is operation-scoped. This revision uses less KDF memory and no per-frame authentication compared with revision 03. No automatic conversion of existing archives or Python ACL/settings records.

## Rust revision 03 (default for all new archives)

Internal revision 03 is the sole writable format. Revision 02 is rejected without mutation. Revision 01 uses a read-only recovery decoder because earlier Rust builds also wrote this format; Python interoperability is no longer a development target.

Header (110 bytes): 10-byte FILELOCK NUL 0x03 magic; 32-byte random salt; 8-byte random frame nonce prefix; 12-byte random wrapping nonce; 32-byte encrypted random DEK; 16-byte wrap tag. Argon2id v0x13 m=2097152 KiB, t=1, p=4, output 32 bytes. No cost negotiation or automatic fallback. KEK wraps random 256-bit DEK via AES-256-GCM, AAD first 62 header bytes, wrapping nonce from header. Failed unwrap produces no plaintext.

Data frames: uint32 LE length, ciphertext, 16-byte GCM tag. Length 1..4 MiB for data; zero for mandatory final frame. Implicit global uint32 index i, epoch = floor(i/256). HKDF-SHA256 extract salt ASCII FileLock-v3-data, IKM DEK, expand info ASCII FileLock-v3-data-epoch! followed by epoch uint32 BE, output 32 bytes. Epoch key changes after 256 frames (at most 1 GiB). Nonce = frame prefix || i BE. AAD = full immutable 110-byte header || i BE || length LE. No trailing bytes after final tag. Limits 1 TiB payload and 1048576 nonempty frames. Payload standard TAR/PAX, SHA-256 whole plaintext verification. No compression.

Key buffers are separately heap allocated, zeroized and VirtualLock'ed on Windows; failure aborts. KDF memory is fallibly reserved and zeroized, but not page locked; crypto internal copies and expanded keys are not guaranteed page locked. No guarantee against live malware, admin, dumps or paging. No password rewrap operation yet: frame AAD binds the complete header, so changing the header requires frame reauthentication. Custom protocol not independently audited.
