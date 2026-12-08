@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title FileLock - Rust preview build
where cargo.exe >nul 2>&1 || (echo Install Rust using rustup first. & goto :fail)
where rustc.exe >nul 2>&1 || (echo Rust compiler missing. & goto :fail)
where rc.exe >nul 2>&1
if errorlevel 1 (
  if not exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" goto :fail
  for /f "usebackq tokens=*" %%V in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%V\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64
)
where rc.exe >nul 2>&1 || (echo Install Desktop development with C++ and Windows SDK. & goto :fail)
where cl.exe >nul 2>&1 || (echo MSVC compiler missing from PATH. & goto :fail)
where perl.exe >nul 2>&1 || (echo Install Strawberry Perl for vendored OpenSSL. & goto :fail)
where nasm.exe >nul 2>&1 || (echo Install NASM for vendored OpenSSL. & goto :fail)
if not exist Cargo.lock (
  echo First build resolves dependencies from crates.io and creates Cargo.lock.
  echo Review dependencies, checksums, licenses and advisories before building.
  choice /c YN /n /m "Resolve dependencies now? [Y/N] "
  if errorlevel 2 goto :fail
  cargo generate-lockfile || goto :fail
  echo Review Cargo.lock now. Build again after review.
  pause
  exit /b 0
)
echo Experimental build. Never use for production locking or important data.
choice /c YN /n /m "Have you reviewed Cargo.lock and want to compile? [Y/N] "
if errorlevel 2 goto :fail
cargo test --locked --target x86_64-pc-windows-msvc -- --test-threads=1 || goto :fail
cargo build --release --locked --target x86_64-pc-windows-msvc || goto :fail
if not exist dist mkdir dist
if exist dist\FileLock.exe (
  echo Move existing dist\FileLock.exe before publishing a new preview.
  goto :fail
)
copy /b target\x86_64-pc-windows-msvc\release\FileLock.exe dist\FileLock.exe >nul || goto :fail
echo Build completed: dist\FileLock.exe
certutil -hashfile dist\FileLock.exe SHA256
choice /c YN /n /m "Also create FileLock-Setup.exe (no extra installer tools)? [Y/N] "
if errorlevel 2 goto :portable_done
call "%~dp0Build_Installer.bat" --from-build
if errorlevel 1 echo Portable build succeeded; installer was not confirmed. Run Build_Installer.bat to retry.
:portable_done
pause
exit /b 0
:fail
echo Build not published.
pause
exit /b 1
