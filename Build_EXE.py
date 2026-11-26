# -*- coding: utf-8 -*-
"""Build FileLock.exe using the current Windows Python installation."""
import os
from pathlib import Path
import subprocess
import sys


def main():
    if os.name != 'nt' or sys.version_info < (3, 10):
        raise RuntimeError('Build FileLock on Windows with Python 3.10 or newer.')
    root = Path(__file__).resolve().parent
    icon = root / 'FileLock.ico'
    if not icon.is_file():
        raise FileNotFoundError(f'Missing application icon: {icon}')
    # All dependencies are installed into an isolated build environment.
    env = root / '.build_venv'
    if not (env / 'Scripts/python.exe').is_file():
        subprocess.check_call([sys.executable, '-m', 'venv', str(env)])
    python = str(env / 'Scripts/python.exe')
    subprocess.check_call([python, '-m', 'pip', 'install', '--disable-pip-version-check',
                           'cryptography>=42', 'pyinstaller>=6'])
    data_sep = ';' if os.name == 'nt' else ':'
    header = root / 'FileLock_header.png'
    cmd = [python, '-m', 'PyInstaller', '--noconfirm', '--clean',
           '--onefile', '--windowed', '--name', 'FileLock',
           '--icon', str(icon), '--add-data', f'{icon}{data_sep}.']
    if header.is_file():
        cmd.extend(['--add-data', f'{header}{data_sep}.'])
    cmd.extend(['--distpath', str(root / 'dist'), '--workpath', str(root / 'build'),
                '--specpath', str(root), str(root / 'FileLock.py')])
    subprocess.check_call(cmd, cwd=root)
    exe = root / 'dist' / 'FileLock.exe'
    if not exe.is_file(): raise RuntimeError('FileLock.exe was not produced.')
    print(f'Build complete: {exe}')


if __name__ == '__main__':
    try: main()
    except Exception as e:
        print(f'Build failed: {e}', file=sys.stderr)
        sys.exit(1)
