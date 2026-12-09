# FileLock native high-security archive format

Internal revision 03. The extension is still .lock. Old revisions 01 and 02 are rejected without mutation; restore using their original app first.

Header (110 bytes): 10-byte FILELOCK NUL 0x03 magic; 32-byte random salt; 8-byte random frame nonce prefix; 12-byte random wrapping nonce; 32-byte encrypted random DEK; 16-byte wrap tag. Argon2id v0x13 m=2097152 KiB, t=1, p=4, output 32 bytes (RFC 9106 first recommendation, with 256-bit salt). No cost negotiation or automatic fallback. KEK wraps random 256-bit DEK via AES-256-GCM, AAD first 62 header bytes, wrapping nonce from header. Failed unwrap produces no plaintext.

Data frames: uint32 LE length, ciphertext, 16-byte GCM tag. Length 1..4 MiB for data; zero for mandatory final frame. Implicit global uint32 index i, epoch = floor(i/256). HKDF-SHA256 extract salt ASCII FileLock-v3-data, IKM DEK, expand info ASCII FileLock-v3-data-epoch! followed by epoch uint32 BE, output 32 bytes. Epoch key changes after 256 frames (at most 1 GiB). Nonce = frame prefix || i BE. AAD = full immutable 110-byte header || i BE || length LE. No trailing bytes after final tag. Limits 1 TiB payload and 1048576 nonempty frames. Payload standard TAR/PAX, SHA-256 whole plaintext verification. No compression.

Key buffers are separately heap allocated, zeroized and VirtualLock'ed on Windows; failure aborts. KDF memory is fallibly reserved and zeroized, but not page locked; crypto internal copies and expanded keys are not guaranteed page locked. No guarantee against live malware, admin, dumps or paging. No password rewrap operation yet: frame AAD binds the complete header, so changing the header requires frame reauthentication. Custom protocol not independently audited.
