# FileLock archive format

[User guide](README.txt) · [Migration and recovery](MIGRATION.md) · [Implementation](src/crypto.rs)

| Revision byte | Read | Write | Maximum TAR payload |
| --- | --- | --- | --- |
| `0x03` | Yes | Default and only writer | 1 TiB |
| `0x01` | Recovery only | No | 60 GiB |
| `0x02` | Rejected | No | — |

The revision byte identifies an archive format, independently of the application build. An archive contains no local password record or backup code. The recovery code unlocks a separate local password copy bound to the original path. It cannot decrypt an archive on its own.

## Revision 03
### Header

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 10 | ASCII `FILELOCK`, NUL, `0x03` |
| 10 | 32 | Random salt |
| 42 | 8 | Random frame nonce prefix |
| 50 | 12 | Random wrapping nonce |
| 62 | 32 | Encrypted random data encryption key (DEK) |
| 94 | 16 | Wrapping authentication tag |

The header occupies 110 bytes. Argon2id v0x13 m=2097152 KiB, t=1, p=4, output 32 bytes. No cost negotiation or automatic fallback. KEK wraps random 256-bit DEK via AES-256-GCM, AAD first 62 header bytes, wrapping nonce from header. Failed unwrap produces no plaintext.

### Frames

Each frame holds a uint32 little-endian length, ciphertext and a 16-byte GCM tag. A data frame carries 1 byte to 4 MiB. A mandatory final frame has zero length. Implicit global uint32 index i, epoch = floor(i/256). HKDF-SHA256 extract salt ASCII FileLock-v3-data, IKM DEK, expand info ASCII FileLock-v3-data-epoch! followed by epoch uint32 BE, output 32 bytes. Epoch key changes after 256 frames (at most 1 GiB). Nonce = frame prefix || i BE. AAD = full immutable 110-byte header || i BE || length LE. No trailing bytes after final tag. Limits 1 TiB payload and 1048576 nonempty frames. Payload standard TAR/PAX, SHA-256 whole plaintext verification. No compression.

### Memory and limits

Key buffers are separately heap allocated, zeroized and VirtualLock'ed on Windows; failure aborts. KDF memory is fallibly reserved and zeroized, but not page locked; crypto internal copies and expanded keys are not guaranteed page locked. No guarantee against live malware, admin, dumps or paging. No password rewrap operation yet: frame AAD binds the complete header, so changing the header requires frame reauthentication. Custom protocol not independently audited.

## Revision 01

The 38-byte header contains `FILELOCK` + NUL + 0x01 (10 bytes), random salt (16 bytes), random nonce (12 bytes). scrypt N=131072, r=8, p=1, dkLen=32, maxmem=256 MiB. Header is AES-256-GCM AAD; ciphertext is a streaming uncompressed TAR, followed by a 16-byte tag. Maximum TAR size is 60 GiB. Authenticate before extracting and check the tag again before publishing the private restore directory. The key is operation-scoped. This revision uses less KDF memory and no per-frame authentication compared with revision 03. No automatic conversion of existing archives.

## Restore checks

Revision 03 verifies every frame before writing plaintext into private staging. Publication requires the authenticated final frame and successful integrity checks. Before removing an archive, the normal unlock path rechecks the ciphertext through the final exclusive handle. Separate recovery preserves the archive. Keep an independent backup even after a successful restore.
