<div align="center">
  <img src="assets/FileLock.png" alt="FileLock logo" width="108">
  <h1>FileLock</h1>
  <hr>
  <p><strong>Keep private folders locked between uses.</strong></p>
  <p>Encrypt a folder or Chrome profile into a single <code>.lock</code> file on Windows.<br>
  FileLock checks for running apps before locking and verifies your files before removing the originals.</p>
  <p>
    <a href="https://github.com/Akai-Sin/FileLock/releases/latest"><img src="https://img.shields.io/badge/Download-Windows%20x64-2871BA?style=flat-square" alt="Download for Windows x64"></a>
    <a href="https://github.com/Akai-Sin/FileLock/actions/workflows/build-preview.yml"><img src="https://img.shields.io/github/actions/workflow/status/Akai-Sin/FileLock/build-preview.yml?branch=main&amp;style=flat-square&amp;label=Windows%20CI" alt="Windows CI"></a>
    <img src="https://img.shields.io/badge/Stack-Rust%20%C2%B7%20Win32-344D70?style=flat-square" alt="Rust and Win32">
    <a href="FORMAT.md"><img src="https://img.shields.io/badge/Encryption-AES--256--GCM-167668?style=flat-square" alt="AES-256-GCM"></a>
  </p>
  <p>
    <a href="#the-filelock-workspace">Explore</a> ·
    <a href="#download">Download</a> ·
    <a href="#run-from-source">Run from source</a> ·
    <a href="#security-and-recovery">Security</a> ·
    <a href="README.txt">Hướng dẫn tiếng Việt</a>
  </p>
</div>

---

## The FileLock workspace

| Workspace | What you can do |
| --- | --- |
| **Folder protection** | Check the folder status, lock it with a password, and restore it from a local archive. |
| **Running apps** | See which processes are running from the folder or its subfolders. Close them and retry, or cancel without forcing them to quit. Windows may restrict process details. |
| **Password recovery** | Save a backup code when setting or changing a password. Recover the password with the matching local record. |
| **Chrome profiles** | Choose a profile directory, clear its cache while unrelated profiles remain open, and optionally launch the profile after unlocking. |
| **Activity log** | Follow verification progress and investigate interrupted operations before trying again. |

## Download

Choose a file from the [latest Windows x64 release](https://github.com/Akai-Sin/FileLock/releases/latest).

| Download | Use |
| --- | --- |
| [FileLock-Setup.exe](https://github.com/Akai-Sin/FileLock/releases/latest/download/FileLock-Setup.exe) | Install offline for your Windows account. |
| [FileLock-Portable.zip](https://github.com/Akai-Sin/FileLock/releases/latest/download/FileLock-Portable.zip) | Extract the app, Vietnamese guide and archive format reference together. |
| [FileLock.exe](https://github.com/Akai-Sin/FileLock/releases/latest/download/FileLock.exe) | Run the standalone application. |
| [FileLock.zip](https://github.com/Akai-Sin/FileLock/releases/latest/download/FileLock.zip) | Rust source code for the release. GitHub also generates a separate source archive with a tag-based filename. |
| [SHA256SUMS.txt](https://github.com/Akai-Sin/FileLock/releases/latest/download/SHA256SUMS.txt) | Compare the download with `Get-FileHash .\FileLock.exe -Algorithm SHA256`, substituting the filename you downloaded. |

## First lock

> **Keep an independent backup.** Locking removes the original folder after verification. Try a disposable copy first. Allow space for temporary files and 2 GiB of memory for Argon2id in addition to normal system use.

1. Choose **DUYỆT**, select a folder and close apps using its files. Keep FileLock outside the folder.
2. Select **KHÓA THƯ MỤC** and set a password of at least eight characters. If an app is still running, save your work, exit the app and choose **THỬ LẠI**.
3. Choose **Sao chép** to copy the backup code, store it separately, then select **Tiếp tục** and paste it to confirm. Clear the clipboard and its history after use.
4. Select the resulting `.lock` file, enter your password and choose **MỞ KHÓA FILELOCK**. Check your restored files.

## Security and recovery

Both portable and installed copies use `%LOCALAPPDATA%\FileLock`. Windows DPAPI protects password reuse when locking again. A separate AES-128-GCM record supports recovery at the original path.

**Anyone with the code and matching record can recover the password.** Store them separately. To recover, choose **Quên mật khẩu** and enter the code. FileLock fills the masked field and clears it after 60 seconds if left unchanged. You still need to press the unlock button. The timer does not clear the clipboard.

Changing a password while the folder is unlocked creates a new code. Keep older passwords for older archives. Deleting a local record removes that recovery option. Without the matching record and code, you need the original password.

New archives use Argon2id and AES-256-GCM. The [format specification](FORMAT.md) explains compatibility and the limits of the custom protocol, which has not been independently audited. NTFS permissions can help prevent accidental deletion. Administrators and users with deletion rights on the parent folder may still remove files.

If you see **CẦN KIỂM TRA**, preserve the folder, archive, recovery directory and journal. Follow the [interrupted operation guide](MIGRATION.md#phuc-hoi) before deleting anything.

## Run from source

Use Windows x64 with stable Rust MSVC, Visual Studio C++ Build Tools, the Windows SDK, Perl and NASM. In an x64 Native Tools shell at the repository root, run

```powershell
cargo +stable build --release --locked --target x86_64-pc-windows-msvc --bin FileLock
.\target\x86_64-pc-windows-msvc\release\FileLock.exe
```

The default build enables full lock and unlock operations. Add `--no-default-features` to build in copy-only mode.

## Developer documentation

| Reference | Contents |
| --- | --- |
| [Migration and testing](MIGRATION.md) | Store migration, interrupted operations, automated checks and pending manual Windows tests |
| [Archive format](FORMAT.md) | File layout, key derivation and integrity checks |
| [Windows workflow](.github/workflows/build-preview.yml) | Build, installer tests, dependency audit, packaging and manual release |
