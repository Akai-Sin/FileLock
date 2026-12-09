# FileLock

Native Rust Windows preview. Supports non-destructive encrypted backup, restore-copy, password storage with DPAPI, archive verification, and scoped Chrome launch/cache cleanup. The Rust migration remains incomplete; do not use it as the sole protection for important data.

- [Build and usage instructions](README.txt)
- [Migration and security gates](MIGRATION.md)
- Previous Python source: `legacy/FileLock-legacy.zip`.
- GitHub Actions builds Windows preview artifacts. Publishing requires a reviewed `Cargo.lock`.
