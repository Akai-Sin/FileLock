@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
title FileLock - Self-contained installer build
if not exist "dist\FileLock.exe" (
  echo Missing dist\FileLock.exe. Run Build_EXE.bat successfully first.
  goto :fail
)
fc /b "dist\FileLock.exe" "target\x86_64-pc-windows-msvc\release\FileLock.exe" >nul 2>&1 || (echo Portable EXE does not match the local Cargo release output. & goto :fail)
if exist "dist\FileLock-Setup.exe" (
  echo Move the existing dist\FileLock-Setup.exe before building again.
  goto :fail
)
where rustc.exe >nul 2>&1 || (echo Rust compiler missing. & goto :fail)
where rc.exe >nul 2>&1
if errorlevel 1 (
  if not exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" goto :fail
  for /f "usebackq tokens=*" %%V in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%V\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64
)
where rc.exe >nul 2>&1 || (echo Windows SDK resource compiler missing. & goto :fail)
where link.exe >nul 2>&1 || (echo MSVC linker missing. & goto :fail)
echo This packages the Rust PREVIEW EXE. No additional installer compiler is required.
choice /c YN /n /m "Package the executable from your successful local build? [Y/N] "
if errorlevel 2 goto :fail
set "STAGE=dist\.setup-build-%RANDOM%-%RANDOM%"
mkdir "%STAGE%" || goto :fail
rc.exe /nologo /fo "%STAGE%\setup.res" assets\FileLock.rc || goto :stagefail
rustc --edition=2021 --target x86_64-pc-windows-msvc -C opt-level=3 -C lto=thin -C strip=symbols -C "link-arg=%STAGE%\setup.res" installer\setup.rs -o "%STAGE%\FileLock-Setup.exe" || goto :stagefail
if exist "dist\FileLock-Setup.exe" goto :stagefail
move /-Y "%STAGE%\FileLock-Setup.exe" "dist\FileLock-Setup.exe" <nul || goto :stagefail
del "%STAGE%\setup.res" >nul 2>&1
rd "%STAGE%" >nul 2>&1
echo Installer created: dist\FileLock-Setup.exe
certutil -hashfile "dist\FileLock-Setup.exe" SHA256
if /i not "%~1"=="--from-build" pause
exit /b 0
:stagefail
echo Incomplete build outputs, if any, remain in "%STAGE%". Do not distribute them.
:fail
echo Installer not confirmed.
if /i not "%~1"=="--from-build" pause
exit /b 1
