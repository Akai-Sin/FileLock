# FileLock

Native Rust Windows folder encryption. New `.lock` archives use the independent Rust format defined in [FORMAT.md](FORMAT.md): Argon2id, chunked AES-256-GCM, authenticated final frame and streaming TAR payload. Old Python-format archives are intentionally rejected; unlock with the old application and lock again using Rust.

Features: lock/unlock, recovery, DPAPI password storage, NTFS archive protection, Chrome profile management. Default builds enable full locking. Use `--no-default-features` for copy-only mode.

Development build: keep independent backups, Windows acceptance is not yet complete. See [usage](README.txt) and [migration notes](MIGRATION.md). CI builds `FileLock.zip` with EXEs, installers and checksums. Use offline setup before a matching release exists.
