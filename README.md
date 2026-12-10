# FileLock

Native Rust Windows folder encryption. New `.lock` archives use the independent Rust format defined in [FORMAT.md](FORMAT.md): Argon2id, chunked AES-256-GCM, authenticated final frame and streaming TAR payload. Old Python-format archives are intentionally rejected; unlock with the old application and lock again using Rust.

Features: lock/unlock, recovery, DPAPI password storage, NTFS archive protection, Chrome profile management. Default builds enable full locking. Use `--no-default-features` for copy-only mode.

Development build: keep independent backups, Windows acceptance is not yet complete. See [usage](README.txt) and [migration notes](MIGRATION.md). CI builds `FileLock-Setup.exe` (self-contained native Windows installer), `FileLock.zip` (portable app), and SHA-256 checksums. Setup runs offline without PowerShell or additional runtimes. Install per user, select a FileLock folder, optionally create a desktop shortcut, and uninstall from Windows Settings. Setup refuses to replace unregistered files and never recursively removes folders or personal data. Close FileLock before updating or uninstalling. Old preview installations must be removed separately via their original Windows Settings entry.

Current high-security format: Argon2id 2 GiB (1 pass, 4 lanes), independent random DEK wrapped with AES-GCM, HKDF-SHA256 epoch keys every 256 frames, locked key buffers. Previous format 02 is also incompatible. Keep old builds until migration is complete. See FORMAT.md.

Password workflow: set and confirm a password on first lock, then lock using the stored DPAPI password with an empty password field. Unlock and Verify always require manually entered passwords. Successful unlock saves the authenticated password for the restored folder. Change saved passwords only while unlocked; Delete saved password resets the next lock to first-use setup. DPAPI protects stored records for the current Windows account, not against malware running as that user.

Anti-Delete denies file data, extended-attribute and attribute writes plus DELETE. The application reports current-token parent DELETE_CHILD rights; this can bypass a file-only ACL. It does not modify arbitrary parent directory permissions. Session handles block deletion while held, not after exit. Keep independent backups.

Anti-Delete scope: prevention of accidental direct deletion and modification of locked files, not parent deletion or administrator bypass. On NTFS, the readonly attribute and recorded deny ACE remain after exit. On startup or selection/refresh, FileLock reattaches a read-only no-write/no-delete-share handle to the selected archive only if its recorded ACL matches. This is not password verification. Other filesystems have session-only protection. Windows Explorer Delete/Shift+Delete behavior still needs real desktop validation.

CI validates the extracted ZIP contents against original file SHA-256 hashes before uploading. Tests use the optimized release profile and report all test binaries even if one fails. Optional `benchmark` workflow input measures memory-backed synthetic encryption and verification with the full production KDF; it is not a full disk or folder benchmark.
