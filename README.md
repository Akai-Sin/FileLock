# FileLock

Native Rust Windows folder encryption, with lock/unlock, authenticated recovery copies, DPAPI password storage, and scoped Chrome launch/cache cleanup. Default builds enable the full lock/unlock workflow; use `--no-default-features` to build copy-only mode.

Development build: functionality is enabled for evaluation; not independently verified on Windows. Keep an independent backup before use.

- [Build and usage instructions](README.txt)
- [Migration and known limitations](MIGRATION.md)
- Previous Python source: `legacy/FileLock-legacy.zip`.

Development binaries are uploaded before acceptance tests run, so a failed test does not hide a successfully built artifact. Manual release publication still requires successful tests and a reviewed lockfile.

ACL consent is automatic for all data selected for FileLock lock/unlock, including Chrome profiles. Operation confirmation and access checks remain. Restored folders use private ACLs; custom original NTFS ACLs are not preserved. No elevation or unrelated ACL changes are attempted.

Full lock/unlock transactions are bounded to 65,536 filesystem entries (including the root), and final verification uses up to 16 workers. Actual capacity depends on available Windows kernel handles and memory. Backup-only mode retains its separate archive limits.

The Windows CI artifact includes `FileLock.zip`, containing the executable, both installers, checksums and instructions. Use the offline setup before a matching GitHub release exists.

The `.lock` suffix is reserved for encrypted archives. Rename a directory ending in `.lock` before starting a new lock transaction.
