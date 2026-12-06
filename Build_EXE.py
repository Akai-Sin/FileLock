# -*- coding: utf-8 -*-
"""Build FileLock.exe on Windows from a reviewed, hash-pinned wheelhouse."""
import argparse
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import queue
import threading
import zipfile

ROOT = Path(__file__).resolve().parent
WHEELS = ROOT / 'build-wheelhouse'
CANDIDATE = ROOT / 'requirements-build.candidate.txt'
APPROVED = ROOT / 'requirements-build.lock.txt'
GUI_LOG = None
LINE = re.compile(r'([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+) --hash=sha256:([0-9a-f]{64})')


def console_python():
    # Double-click can launch pythonw.exe; use its console counterpart for pip.
    executable = Path(sys.executable)
    if executable.name.lower() == 'pythonw.exe':
        executable = executable.with_name('python.exe')
        if not executable.is_file():
            raise RuntimeError('Không tìm thấy python.exe cạnh pythonw.exe.')
    return str(executable)


def log(message):
    if GUI_LOG is None:
        print(message)
    else:
        GUI_LOG(str(message))


def run_command(cmd, *, capture=False, **kwargs):
    if GUI_LOG is None:
        if capture:
            return subprocess.check_output(cmd, text=True, **kwargs)
        return subprocess.check_call(cmd, **kwargs)
    if capture:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, errors='replace',
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                                **kwargs)
        if result.stderr: log(result.stderr.rstrip())
        result.check_returncode()
        return result.stdout
    # Child tools do not need their own console windows. Stream their logs into
    # the builder window. Use argument lists, never shell command strings.
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors='replace',
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                          **kwargs) as process:
        for line in process.stdout:
            log(line.rstrip('\r\n'))
        code = process.wait()
    if code:
        raise subprocess.CalledProcessError(code, cmd)
    return None


def sha256(path):
    with path.open('rb') as f:
        h = hashlib.sha256()
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
        return h.hexdigest()


def wheel_metadata(wheel):
    # A wheel's own metadata is at the archive root. Vendored packages may
    # contain additional nested .dist-info directories (e.g. setuptools).
    parts = wheel.stem.split('-')
    if wheel.suffix != '.whl' or len(parts) not in (5, 6):
        raise RuntimeError('Invalid wheel filename: '+wheel.name)
    expected = f'{parts[0]}-{parts[1]}.dist-info/METADATA'
    with zipfile.ZipFile(wheel) as z:
        meta = [n for n in z.namelist()
                if n.count('/') == 1 and n.endswith('.dist-info/METADATA')]
        if meta != [expected]:
            raise RuntimeError('Invalid root wheel metadata: '+wheel.name)
        info = BytesParser().parsebytes(z.read(expected))
    names = info.get_all('Name', [])
    versions = info.get_all('Version', [])
    if len(names) != 1 or len(versions) != 1:
        raise RuntimeError('Missing or duplicate wheel Name/Version: '+wheel.name)
    name = re.sub(r'[-_.]+', '-', names[0]).lower()
    version = versions[0]
    if name != re.sub(r'[-_.]+', '-', parts[0]).lower() or version != parts[1]:
        raise RuntimeError('Wheel filename/metadata mismatch: '+wheel.name)
    return name, version


def prepare():
    # Download wheels only; do not install or execute unreviewed candidates.
    # Never overwrite the previously approved wheelhouse or lock.
    if WHEELS.exists() or CANDIDATE.exists() or APPROVED.exists():
        raise RuntimeError('Move the existing wheelhouse and lock files aside before preparing new candidates.')
    with tempfile.TemporaryDirectory(prefix='filelock-wheels-',dir=ROOT) as tmp:
        directory=Path(tmp)
        run_command([console_python(),'-m','pip','--isolated','download','--no-cache-dir','--only-binary=:all:',
                               '--index-url','https://pypi.org/simple','--dest',str(directory),'cryptography>=42','pyinstaller>=6'])
        rows=[]; names=set()
        for wheel in sorted(directory.glob('*.whl')):
            name, version = wheel_metadata(wheel)
            line=f'{name}=={version} --hash=sha256:{sha256(wheel)}'
            if not LINE.fullmatch(line) or name in names: raise RuntimeError('Unexpected wheel metadata: '+wheel.name)
            names.add(name); rows.append(line)
        if not {'cryptography','pyinstaller'}<=names: raise RuntimeError('Missing build packages.')
        WHEELS.mkdir()
        for wheel in directory.glob('*.whl'): wheel.replace(WHEELS/wheel.name)
        CANDIDATE.write_text('\n'.join(sorted(rows))+'\n',encoding='utf-8')
    log('Đã tạo danh sách dependency và SHA-256 để phê duyệt.')


def validate_lock(path, content=None):
    if not path.is_file() or not WHEELS.is_dir():
        raise RuntimeError('Thiếu danh sách dependency hoặc thư mục build-wheelhouse.')
    lines=(path.read_text(encoding='utf-8') if content is None else content).splitlines()
    matches=[LINE.fullmatch(line) for line in lines if line.strip()]
    if not matches or not all(matches): raise RuntimeError('Invalid lock format: exact version and SHA-256 per line required.')
    names=[re.sub(r'[-_.]+','-',m[1]).lower() for m in matches]
    if len(set(names))!=len(names) or not {'cryptography','pyinstaller'}<=set(names): raise RuntimeError('Incomplete or duplicate lock.')
    # Refuse unexpected wheel files, even if pip would otherwise ignore them.
    if {sha256(p) for p in WHEELS.iterdir() if p.is_file() and p.suffix=='.whl'} != {m[3] for m in matches}:
        raise RuntimeError('Wheelhouse does not match approved hashes.')


def approved_lock():
    validate_lock(APPROVED)


def one_click(approve):
    """Prepare if necessary, require explicit first-time approval, then build.

    approve receives the exact candidate text shown to the user. An existing
    approved lock is never regenerated or overwritten on a failed validation.
    """
    if APPROVED.exists():
        log('Kiểm tra bộ dependency đã phê duyệt...')
        approved_lock()
    else:
        if not WHEELS.exists() and not CANDIDATE.exists():
            log('Đang tải thư viện build từ PyPI...')
            prepare()
        elif not WHEELS.is_dir() or not CANDIDATE.is_file():
            raise RuntimeError('Bộ dependency chưa hoàn chỉnh. Di chuyển build-wheelhouse và '
                               'requirements-build.candidate.txt hiện có sang nơi khác rồi mở lại Build_EXE.py. '
                               'Không tự động xóa hoặc thay thế dữ liệu cũ.')
        candidate = CANDIDATE.read_text(encoding='utf-8')
        validate_lock(CANDIDATE, candidate)
        if not approve(candidate):
            log('Đã hủy phê duyệt. Không cài dependency, không build EXE.')
            return False
        if CANDIDATE.read_text(encoding='utf-8') != candidate:
            raise RuntimeError('Danh sách dependency đã thay đổi trong lúc phê duyệt.')
        validate_lock(CANDIDATE, candidate)
        # Exclusive creation: never overwrite a lock made by another process.
        with APPROVED.open('x', encoding='utf-8') as stream:
            stream.write(candidate)
    log('Đang tạo môi trường build mới và kiểm tra hash...')
    build()
    return True


def build():
    approved_lock()
    icon=ROOT/'FileLock.ico'; header=ROOT/'FileLock_header.png'
    if not icon.is_file(): raise FileNotFoundError(icon)
    with tempfile.TemporaryDirectory(prefix='filelock-build-') as tmp:
        env=Path(tmp)/'venv'
        run_command([console_python(),'-m','venv',str(env)])
        python=str(env/'Scripts/python.exe')
        run_command([python,'-m','pip','--isolated','install','--disable-pip-version-check','--no-index',
                               '--only-binary=:all:','--find-links',str(WHEELS),'--require-hashes','-r',str(APPROVED)])
        run_command([python,'-m','pip','check'])
        packages=run_command([python,'-m','pip','freeze','--all'],capture=True).splitlines()
        cmd=[python,'-m','PyInstaller','--noconfirm','--clean','--onefile','--windowed','--name','FileLock',
             '--icon',str(icon),'--add-data',f'{icon};.']
        if header.is_file(): cmd.extend(['--add-data',f'{header};.'])
        cmd.extend(['--distpath',str(ROOT/'dist'),'--workpath',str(Path(tmp)/'work'),'--specpath',tmp,str(ROOT/'FileLock.py')])
        run_command(cmd,cwd=ROOT)
    exe=ROOT/'dist'/'FileLock.exe'
    if not exe.is_file(): raise RuntimeError('FileLock.exe was not produced.')
    manifest={'python':sys.version,'packages':packages,'lock_sha256':sha256(APPROVED),'exe_sha256':sha256(exe),
              'source_sha256':sha256(ROOT/'FileLock.py'),'build_script_sha256':sha256(Path(__file__))}
    (exe.parent/'FileLock.build.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
    log(f'Build complete: {exe}\nSHA-256: {manifest["exe_sha256"]}')


def build_window():
    import tkinter as tk
    from tkinter import ttk, messagebox, scrolledtext
    global GUI_LOG
    root = tk.Tk()
    root.title('FileLock — Build EXE')
    root.geometry('760x460')
    root.minsize(520, 320)
    events = queue.Queue()
    finished = False
    status = tk.StringVar(value='Đang chuẩn bị...')
    frame = ttk.Frame(root, padding=14)
    frame.pack(fill='both', expand=True)
    ttk.Label(frame, text='FileLock — Build EXE', font=('Segoe UI', 16, 'bold')).pack(anchor='w')
    ttk.Label(frame, textvariable=status).pack(anchor='w', pady=(5, 8))
    progress = ttk.Progressbar(frame, mode='indeterminate')
    progress.pack(fill='x', pady=(0, 10)); progress.start(12)
    output = scrolledtext.ScrolledText(frame, wrap='word', height=12, state='disabled', font=('Consolas', 10))
    output.pack(fill='both', expand=True)
    buttons = ttk.Frame(frame); buttons.pack(fill='x', pady=(10, 0))
    def open_dist():
        try: os.startfile(str(ROOT/'dist'))
        except OSError as e: messagebox.showerror('Không mở được thư mục', str(e), parent=root)
    open_button = ttk.Button(buttons, text='Mở thư mục dist', command=open_dist, state='disabled')
    open_button.pack(side='left')
    def close():
        if finished: root.destroy()
        else: messagebox.showinfo('Đang build', 'Quá trình đang chạy. Chỉ đóng cửa sổ sau khi hoàn tất.', parent=root)
    close_button = ttk.Button(buttons, text='Đóng', command=close, state='disabled')
    close_button.pack(side='right')
    root.protocol('WM_DELETE_WINDOW', close)

    def approve(candidate):
        done = threading.Event(); answer = []
        events.put(('approve', (candidate, done, answer)))
        done.wait()
        return bool(answer and answer[0])

    def review(candidate, done, answer):
        status.set('Chờ phê duyệt dependency lần đầu...')
        dialog = tk.Toplevel(root); dialog.title('Phê duyệt dependency'); dialog.geometry('760x470')
        dialog.transient(root); dialog.grab_set()
        body = ttk.Frame(dialog, padding=14); body.pack(fill='both', expand=True)
        ttk.Label(body, text='Kiểm tra dependency trước khi cài đặt', font=('Segoe UI', 13, 'bold')).pack(anchor='w')
        ttk.Label(body, text='Đối chiếu độc lập phiên bản, nguồn PyPI, cảnh báo bảo mật và SHA-256. '
                  'Hash tải về không tự chứng minh thư viện an toàn. Chỉ phê duyệt nếu đã kiểm tra.',
                  wraplength=690).pack(anchor='w', pady=8)
        listing = scrolledtext.ScrolledText(body, wrap='word', height=12, font=('Consolas', 10))
        listing.insert('1.0', candidate); listing.configure(state='disabled'); listing.pack(fill='both', expand=True)
        def resolve(value):
            answer.append(value); dialog.destroy(); done.set()
            status.set('Đang tiếp tục build...' if value else 'Đã hủy phê duyệt.')
        bar = ttk.Frame(body); bar.pack(fill='x', pady=(10, 0))
        ttk.Button(bar, text='Hủy', command=lambda: resolve(False)).pack(side='right')
        ttk.Button(bar, text='Đã kiểm tra — Phê duyệt và build', command=lambda: resolve(True)).pack(side='right', padx=8)
        dialog.protocol('WM_DELETE_WINDOW', lambda: resolve(False))

    def worker():
        global GUI_LOG
        GUI_LOG = lambda text: events.put(('log', text))
        try:
            result = one_click(approve)
            events.put(('done', result))
        except Exception as e:
            events.put(('error', str(e)))
        finally:
            GUI_LOG = None

    def append(text):
        output.configure(state='normal'); output.insert('end', text+'\n'); output.see('end'); output.configure(state='disabled')

    def poll():
        nonlocal finished
        for _ in range(100):
            try: kind, value = events.get_nowait()
            except queue.Empty: break
            if kind == 'log': append(value)
            elif kind == 'approve': review(*value)
            else:
                finished = True; progress.stop(); close_button.configure(state='normal')
                if kind == 'error':
                    status.set('Build thất bại'); append('Lỗi: '+value)
                    messagebox.showerror('Build thất bại', value, parent=root)
                elif value:
                    status.set('Build hoàn tất — dist\\FileLock.exe'); open_button.configure(state='normal')
                else: status.set('Đã hủy — chưa build EXE')
        if not finished: root.after(80, poll)
    root.after(80, poll)
    threading.Thread(target=worker, daemon=True).start()
    root.mainloop()


def main():
    if os.name!='nt' or sys.version_info<(3,10): raise RuntimeError('Build FileLock on Windows with Python 3.10 or newer.')
    parser=argparse.ArgumentParser(); group=parser.add_mutually_exclusive_group()
    group.add_argument('--prepare',action='store_true'); group.add_argument('--build-only',action='store_true')
    args=parser.parse_args()
    if args.prepare:
        prepare()
        log('Sau khi kiểm tra độc lập, mở Build_EXE.py để phê duyệt và build.')
    elif args.build_only: build()
    else: build_window()


if __name__=='__main__':
    try: main()
    except Exception as e:
        print(f'Build failed: {e}',file=sys.stderr)
        if not any(arg in sys.argv for arg in ('--prepare','--build-only')):
            try:
                import tkinter as tk
                from tkinter import messagebox
                root=tk.Tk(); root.withdraw(); messagebox.showerror('FileLock — Build thất bại',str(e),parent=root); root.destroy()
            except Exception: pass
        sys.exit(1)
