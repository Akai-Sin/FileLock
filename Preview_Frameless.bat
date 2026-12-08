@echo off
cd /d "%~dp0"
if not exist dist\FileLock.exe (echo Build FileLock first. & pause & exit /b 1)
start "" "%~dp0dist\FileLock.exe" --custom-frame
