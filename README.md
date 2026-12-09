# FileLock

Native Rust Windows folder encryption, with lock/unlock, authenticated recovery copies, DPAPI password storage, and scoped Chrome launch/cache cleanup. Default builds enable the full lock/unlock workflow; use `--no-default-features` to build copy-only mode.

Development build: functionality is enabled for evaluation; not independently verified on Windows. Keep an independent backup before use.

- [Build and usage instructions](README.txt)
- [Migration and known limitations](MIGRATION.md)
- Previous Python source: `legacy/FileLock-legacy.zip`.

Development binaries are uploaded before acceptance tests run, so a failed test does not hide a successfully built artifact. Manual release publication still requires successful tests and a reviewed lockfile.
