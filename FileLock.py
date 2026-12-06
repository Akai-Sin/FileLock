# -*- coding: utf-8 -*-
"""FileLock — password-protected folders for Windows. Python 3.10+."""
import base64
from collections import deque
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from contextlib import nullcontext, contextmanager
from functools import lru_cache
import ctypes
from ctypes import wintypes
import hashlib
import io
from itertools import islice
import json
import math
import zlib
import os
from pathlib import Path
import queue
import random
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox
from datetime import datetime

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.exceptions import InvalidTag
except ImportError:
    Cipher = None

APP = 'FileLock'
SUFFIX = '.lock'
RECOVERY = '.lock-recovery'
MAGIC = b'FILELOCK\x00\x01'
HEADER_SIZE = len(MAGIC) + 16 + 12
BLOCK = 4 * 1024 * 1024
TAR_READ_BUFFER = 16 * 1024  # Small TAR buffer; large buffered decrypt stream supplies I/O.
PREFETCH_MIN = 16 * 1024 * 1024
MAX_SCAN_WORKERS = 32
SCAN_WAVE = 32
RESTORE_SMALL = 32 * 1024 * 1024
RESTORE_BATCH_BYTES = 16 * 1024 * 1024
RESTORE_BATCH_FILES = 8
RESTORE_RAM = 256 * 1024 * 1024
SCAN_BATCH = 32
MAX_STREAM = 60 * 1024**3  # Conservative bound for one AES-GCM stream.
COL = {
    "bg": "#0A101E", "panel": "#111C2D", "raised": "#17263C",
    "field": "#0D1726", "border": "#25354D", "white": "#F1F6FF",
    "muted": "#9DAEC4", "soft": "#7288A5", "accent": "#68A7FF",
    "accent_hover": "#8DBEFF", "green": "#30D6A1", "green_hover": "#5BE6BC",
    "orange": "#FFC56D", "orange_hover": "#FFDA97", "red": "#FF788A",
}
COL['blue'] = COL['accent']
COL['title'] = '#DDF2FF'
COL['subtitle'] = '#8FB4DB'


def resource_path(name):
    base = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent))
    return base / name


def cfg_path():
    return Path(os.getenv('LOCALAPPDATA') or Path.home() / '.config') / APP / 'settings.json'


def load_settings():
    try:
        d = json.loads(cfg_path().read_text(encoding='utf-8'))
        if isinstance(d, dict):
            return d
    except (OSError, ValueError):
        pass
    return {}


def save_settings(d):
    p = cfg_path(); p.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='settings-', dir=p.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(d, f, ensure_ascii=False, indent=2); f.flush(); os.fsync(f.fileno())
        os.replace(name, p)
    finally:
        if os.path.exists(name): os.unlink(name)


class Blob(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_ubyte))]


def dpapi(data, decrypt=False):
    if os.name != 'nt': raise RuntimeError('DPAPI chỉ có trên Windows.')
    dll = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    src = Blob(len(data), buf); out = Blob()
    fn = dll.CryptUnprotectData if decrypt else dll.CryptProtectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    fn.restype = wintypes.BOOL
    if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)):
        raise ctypes.WinError(ctypes.get_last_error())
    try: return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel.LocalFree.argtypes = [ctypes.c_void_p]; kernel.LocalFree.restype = ctypes.c_void_p
        kernel.LocalFree(out.pbData)


def path_key(p): return os.path.normcase(str(p.absolute()))


def contained(p, parent):
    try: p.relative_to(parent); return True
    except ValueError: return False


def reparse(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & 0x400)


def exists(p): return os.path.lexists(p)


def paths(text):
    text = text.strip().strip('"')
    if not text: raise ValueError('Hãy chọn thư mục hoặc tệp .lock.')
    p = Path(os.path.abspath(os.path.expanduser(text)))
    if str(p).lower().endswith(SUFFIX): p = Path(str(p)[:-len(SUFFIX)])
    if p == p.parent or not p.name or p.name.lower().endswith((SUFFIX, RECOVERY)):
        raise ValueError('Đường dẫn thư mục không hợp lệ.')
    # No traversal through links, junctions, or mount points.
    for a in (p, *p.parents):
        if exists(a) and reparse(a.lstat()): raise ValueError(f'Không hỗ trợ liên kết/junction: {a}')
    for protected in (cfg_path().parent, Path(sys.executable), Path(__file__).absolute(),
                      Path.home(), Path(os.getenv('SystemRoot', 'C:/Windows')),
                      Path(os.getenv('ProgramFiles', 'C:/Program Files')),
                      Path(os.getenv('ProgramFiles(x86)', 'C:/Program Files (x86)'))):
        protected = protected.absolute()
        if contained(protected, p) or (protected.is_dir() and protected != Path.home() and contained(p, protected)):
            raise ValueError('Không khóa thư mục hệ thống, thư mục ứng dụng hoặc toàn bộ hồ sơ người dùng.')
    return p, Path(str(p) + SUFFIX), Path(str(p) + RECOVERY)


# Windows file-level protection. No directory ACLs or services are modified.
# The owner/administrator can still override NTFS permissions; a parent with
# DELETE_CHILD may also bypass the file's DELETE restriction.
PROTECT_DENY = 0x00010000 | 0x0002 | 0x0004 | 0x0010 | 0x0100
WORLD_SID = bytes.fromhex('010100000000000100000000')  # S-1-1-0 (Everyone)


def acl_with_protection(original):
    """Prepend an explicit deny ACE; retain the original ACEs byte for byte."""
    ace = struct.pack('<BBHI', 1, 0, 8 + len(WORLD_SID), PROTECT_DENY) + WORLD_SID
    if original is None:  # NULL DACL originally grants all rights.
        allow = struct.pack('<BBHI', 0, 0, 8 + len(WORLD_SID), 0x001f01ff) + WORLD_SID
        rev, count, body = 2, 1, allow
    else:
        rev, _, size, count, _ = struct.unpack_from('<BBHHH', original)
        if rev not in (2, 4) or size != len(original): raise ValueError('ACL NTFS không hợp lệ.')
        pos = 8
        for _ in range(count):
            if pos + 4 > size: raise ValueError('ACL NTFS bị cắt ngắn.')
            n = struct.unpack_from('<H', original, pos + 2)[0]
            if n < 4 or n % 4 or pos + n > size: raise ValueError('ACE NTFS không hợp lệ.')
            pos += n
        body = original[8:pos]
    body = ace + body
    if len(body) + 8 > 65535: raise ValueError('ACL NTFS quá lớn.')
    return struct.pack('<BBHHH', rev, 0, len(body) + 8, count + 1, 0) + body


def acl_aces(acl):
    # Compare actual ACEs, not reserved bytes or unused ACL allocation space.
    if acl is None: return None
    rev, _, size, count, _ = struct.unpack_from('<BBHHH', acl)
    if size != len(acl): raise ValueError('ACL NTFS không hợp lệ.')
    result = []; pos = 8
    for _ in range(count):
        if pos + 4 > size: raise ValueError('ACL NTFS bị cắt ngắn.')
        n = struct.unpack_from('<H', acl, pos + 2)[0]
        if n < 4 or n % 4 or pos+n > size: raise ValueError('ACE NTFS không hợp lệ.')
        result.append(acl[pos:pos+n]); pos += n
    return tuple(result)


class WinArchiveProtection:
    """Owns read-only sharing handles and durable, reversible file ACL records."""
    READ = 0x80000000
    READ_CONTROL = 0x20000
    WRITE_DAC = 0x40000
    READ_ATTR = 0x80
    WRITE_ATTR = 0x100
    DELETE = 0x10000
    DACL = 4
    PROTECTED = 0x80000000
    UNPROTECTED = 0x20000000
    READONLY = 1

    class Info(ctypes.Structure):
        _fields_ = [('attrs', wintypes.DWORD), ('creation', wintypes.FILETIME),
                    ('access', wintypes.FILETIME), ('write', wintypes.FILETIME),
                    ('volume', wintypes.DWORD), ('sizehi', wintypes.DWORD),
                    ('sizelo', wintypes.DWORD), ('links', wintypes.DWORD),
                    ('indexhi', wintypes.DWORD), ('indexlo', wintypes.DWORD)]

    class Basic(ctypes.Structure):
        _fields_ = [('creation', ctypes.c_int64), ('access', ctypes.c_int64),
                    ('write', ctypes.c_int64), ('change', ctypes.c_int64),
                    ('attrs', wintypes.DWORD)]

    def __init__(self):
        self.lock = threading.RLock(); self.handles = {}
        self.record_path = cfg_path().with_name('archive_protection.json')
        self.records = {}
        self.record_error = None
        try:
            if self.record_path.exists():
                self.records = json.loads(self.record_path.read_text(encoding='utf-8'))
                if not isinstance(self.records, dict): raise ValueError('Cấu hình bảo vệ không hợp lệ.')
        except (OSError, ValueError) as e:
            self.records = {}; self.record_error = str(e)
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        a = ctypes.WinDLL('advapi32', use_last_error=True)
        ptr = ctypes.c_void_p; pp = ctypes.POINTER(ptr); dw = wintypes.DWORD
        def bind(dll, name, restype, *args):
            fn = getattr(dll, name); fn.argtypes = args; fn.restype = restype; return fn
        self.create = bind(k, 'CreateFileW', wintypes.HANDLE, wintypes.LPCWSTR, dw, dw, ptr, dw, dw, wintypes.HANDLE)
        self.close_handle = bind(k, 'CloseHandle', wintypes.BOOL, wintypes.HANDLE)
        self.get_info = bind(k, 'GetFileInformationByHandle', wintypes.BOOL, wintypes.HANDLE, ctypes.POINTER(self.Info))
        self.set_info = bind(k, 'SetFileInformationByHandle', wintypes.BOOL, wintypes.HANDLE, ctypes.c_int, ptr, dw)
        self.volume_info = bind(k, 'GetVolumeInformationByHandleW', wintypes.BOOL, wintypes.HANDLE, wintypes.LPWSTR, dw, ctypes.POINTER(dw), ctypes.POINTER(dw), ctypes.POINTER(dw), wintypes.LPWSTR, dw)
        self.get_security = bind(a, 'GetSecurityInfo', dw, wintypes.HANDLE, ctypes.c_int, dw, pp, pp, pp, pp, pp)
        self.set_security = bind(a, 'SetSecurityInfo', dw, wintypes.HANDLE, ctypes.c_int, dw, ptr, ptr, ptr, ptr)
        self.get_control = bind(a, 'GetSecurityDescriptorControl', wintypes.BOOL, ptr, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(dw))
        self.valid_acl = bind(a, 'IsValidAcl', wintypes.BOOL, ptr)
        self.local_free = bind(k, 'LocalFree', ptr, ptr)

    def _open(self, p, access, share=1):
        # FILE_FLAG_OPEN_REPARSE_POINT, OPEN_EXISTING. Do not follow symlinks.
        h = self.create(str(p), access, share, None, 3, 0x00200000, None)
        if h == ctypes.c_void_p(-1).value: raise ctypes.WinError(ctypes.get_last_error())
        try:
            info = self._info(h)
            if info.attrs & (0x400 | 0x10) or info.links != 1:
                raise ValueError('Không bảo vệ tệp liên kết, junction hoặc hardlink.')
            return h
        except BaseException:
            self.close_handle(h); raise

    def _info(self, h):
        i = self.Info()
        if not self.get_info(h, ctypes.byref(i)): raise ctypes.WinError(ctypes.get_last_error())
        return i

    def _identity(self, h):
        i = self._info(h)
        return ':'.join(f'{v:08x}' for v in (i.volume, i.indexhi, i.indexlo, i.creation.dwHighDateTime, i.creation.dwLowDateTime))

    def _is_ntfs(self, h):
        fs = ctypes.create_unicode_buffer(64); flags = wintypes.DWORD()
        if not self.volume_info(h, None, 0, None, None, ctypes.byref(flags), fs, len(fs)):
            raise ctypes.WinError(ctypes.get_last_error())
        return fs.value.upper() == 'NTFS' and bool(flags.value & 8)  # FILE_PERSISTENT_ACLS

    def _acl(self, h):
        acl, sd = ctypes.c_void_p(), ctypes.c_void_p()
        err = self.get_security(h, 1, self.DACL, None, None, ctypes.byref(acl), None, ctypes.byref(sd))
        if err: raise ctypes.WinError(err)
        try:
            control = wintypes.WORD(); rev = wintypes.DWORD()
            if not self.get_control(sd, ctypes.byref(control), ctypes.byref(rev)):
                raise ctypes.WinError(ctypes.get_last_error())
            if not acl.value: data = None
            else:
                if not self.valid_acl(acl): raise ValueError('ACL NTFS không hợp lệ.')
                size = struct.unpack_from('<H', ctypes.string_at(acl, 8), 2)[0]
                data = ctypes.string_at(acl, size)
            return data, bool(control.value & 0x1000)  # SE_DACL_PROTECTED
        finally:
            if sd.value: self.local_free(sd)

    def _set_acl(self, h, acl, protected):
        buf = ctypes.create_string_buffer(acl) if acl is not None else None
        if buf is not None and not self.valid_acl(buf): raise ValueError('ACL NTFS không hợp lệ.')
        err = self.set_security(h, 1, self.DACL | (self.PROTECTED if protected else self.UNPROTECTED), None, None, buf, None)
        if err: raise ctypes.WinError(err)

    def _readonly(self, h, value):
        attrs = self._info(h).attrs
        if bool(attrs & self.READONLY) == value: return
        # FILE_BASIC_INFO: zero times leave timestamps unchanged. NORMAL is exclusive.
        # Only set flags accepted by FileBasicInfo, preserve other settable attributes.
        # Archive created by FileLock is a normal file, not compressed/encrypted by this call.
        attrs = attrs & ~0x80
        attrs = (attrs | 1) if value else (attrs & ~1)
        # Strip flags not settable through FileBasicInfo (compression, sparse, etc.).
        attrs &= 0x00003127  # READONLY,HIDDEN,SYSTEM,ARCHIVE,TEMPORARY,OFFLINE,NOT_CONTENT_INDEXED
        basic = self.Basic(0, 0, 0, 0, attrs or 0x80)
        if not self.set_info(h, 0, ctypes.byref(basic), ctypes.sizeof(basic)):
            raise ctypes.WinError(ctypes.get_last_error())

    @staticmethod
    def _encode(data): return None if data is None else base64.b64encode(data).decode('ascii')
    @staticmethod
    def _decode(data): return None if data is None else base64.b64decode(data, validate=True)

    def _save(self):
        if self.record_error: raise RuntimeError('Không đọc được hồ sơ ACL cũ; giữ nguyên tệp cấu hình: '+self.record_error)
        p = self.record_path; p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix='protection-', dir=p.parent)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(self.records, f, ensure_ascii=False, indent=2); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)

    def hold(self, p):
        """No FILE_SHARE_WRITE or FILE_SHARE_DELETE; allows ordinary reads."""
        with self.lock:
            key = path_key(p)
            if key in self.handles: return self.handles[key][1]
            h = self._open(p, self.READ)
            try:
                with p.open('rb') as f:
                    if f.read(len(MAGIC)) != MAGIC: raise ValueError('Tệp FileLock không hợp lệ.')
                ident = self._identity(h)
                self.handles[key] = (h, ident)
                return ident
            except BaseException:
                self.close_handle(h); raise

    @contextmanager
    def reader(self, p):
        with self.lock:
            self.hold(p)
            with read_win_handle(self.handles[path_key(p)][0]) as f:
                yield f

    def _release(self, p):
        held = self.handles.pop(path_key(p), None)
        if held: self.close_handle(held[0])

    def close(self):
        with self.lock:
            for h, _ in self.handles.values(): self.close_handle(h)
            self.handles.clear()

    def restore_handles(self, report):
        if self.record_error: report('Không đọc được hồ sơ ACL: '+self.record_error)
        with self.lock:
            for ident, record in list(self.records.items()):
                try:
                    p = Path(record['path'])
                    if p.suffix.lower() != SUFFIX or not p.is_file() or reparse(p.lstat()): continue
                    folder, archive, _ = paths(str(p))
                    if path_key(archive) != path_key(p): continue
                    actual = self.hold(p)
                    if actual != ident:
                        self._release(p); report('Tệp .lock đã thay đổi vị trí hoặc nhận dạng: '+str(p))
                except Exception as e: report('Không giữ được handle cho tệp đã khóa: '+str(e))

    def protect_new(self, p, report):
        """Pin final archive and apply protection BEFORE source removal."""
        with self.lock:
            ident = self.hold(p)
            h = self.handles[path_key(p)][0]
            if not self._is_ntfs(h):
                # No persistent ACL claim on unsupported volumes. Keep handle for this session.
                report('Ổ đĩa không hỗ trợ bảo vệ NTFS; chỉ giữ tệp khi FileLock đang chạy.')
                return
            m = self._open(p, self.READ_CONTROL | self.WRITE_DAC | self.READ_ATTR | self.WRITE_ATTR)
            original = None; recorded = False
            try:
                if self._identity(m) != ident: raise RuntimeError('Nhận dạng tệp .lock thay đổi.')
                original, was_protected = self._acl(m)
                was_readonly = bool(self._info(m).attrs & self.READONLY)
                new = acl_with_protection(original)
                record = {'path': str(p), 'original': self._encode(original), 'original_protected': was_protected,
                          'original_readonly': was_readonly, 'applied': self._encode(new), 'applied_protected': True}
                if ident in self.records: raise RuntimeError('Tệp trùng nhận dạng với hồ sơ bảo vệ cũ.')
                self.records[ident] = record
                try: self._save()
                except BaseException: self.records.pop(ident, None); raise
                recorded = True
                # Metadata handle already has permission, before deny ACE takes effect.
                self._readonly(m, True)
                self._set_acl(m, new, True)
                actual, protected = self._acl(m)
                if (not protected or not acl_aces(actual) or acl_aces(actual)[0] != acl_aces(new)[0]
                        or not self._info(m).attrs & self.READONLY):
                    raise RuntimeError('Windows không xác nhận ACL hoặc thuộc tính chỉ đọc.')
                # Make sure the current account can still read and later restore the DACL.
                check = self._open(p, self.READ | self.READ_CONTROL | self.WRITE_DAC)
                try:
                    if self._identity(check) != ident: raise RuntimeError('Nhận dạng tệp .lock thay đổi.')
                finally: self.close_handle(check)
                record['applied'] = self._encode(actual); record['applied_protected'] = protected
                self._save()
            except BaseException as e:
                if recorded:
                    try:
                        self._set_acl(m, original, was_protected); self._readonly(m, was_readonly)
                        self.records.pop(ident, None)
                        try: self._save()
                        except BaseException: self.records[ident] = record; raise
                    except Exception as rollback:
                        raise RuntimeError(f'Không thiết lập được bảo vệ ({e}); không hoàn tác được ACL ({rollback}). Giữ cả thư mục và tệp .lock.') from e
                raise RuntimeError(f'Không thiết lập được bảo vệ NTFS: {e}. Giữ nguyên thư mục gốc và tệp .lock. Kiểm tra quyền sở hữu hoặc chạy với quyền phù hợp.') from e
            finally: self.close_handle(m)

    def delete_verified(self, p, report):
        """Only call AFTER both authentication passes and successful restore publish."""
        with self.lock:
            ident = self.hold(p); record = self.records.get(ident)
            m = None; original_state = None; changed = False; removed = False
            try:
                held = self.handles[path_key(p)][0]
                readonly = bool(self._info(held).attrs & self.READONLY)
                if record:
                    m = self._open(p, self.READ_CONTROL | self.WRITE_DAC | self.READ_ATTR)
                    if self._identity(m) != ident: raise RuntimeError('Nhận dạng tệp .lock thay đổi.')
                    actual, protected = self._acl(m)
                    original = self._decode(record['original']); applied = self._decode(record['applied'])
                    old_state = (acl_aces(original), bool(record['original_protected']))
                    new_state = (acl_aces(applied), bool(record['applied_protected']))
                    if (acl_aces(actual), protected) not in (old_state, new_state):
                        raise RuntimeError('ACL của tệp đã được sửa bên ngoài. Không tự ghi đè quyền truy cập.')
                    original_state = (actual, protected, readonly)
                    changed = True
                    self._set_acl(m, original, bool(record['original_protected']))
                    self.close_handle(m); m = None
                # Copied/legacy read-only archives can be cleared only after successful authentication.
                if readonly:
                    m = self._open(p, self.READ_ATTR | self.WRITE_ATTR)
                    if self._identity(m) != ident: raise RuntimeError('Nhận dạng tệp .lock thay đổi.')
                    changed = True; self._readonly(m, False)
                    self.close_handle(m); m = None
                verified_info = self._info(held)
                signature = (verified_info.sizehi, verified_info.sizelo, verified_info.write.dwHighDateTime, verified_info.write.dwLowDateTime)
                self._release(p)
                # Request DELETE on the verified file itself, then check identity before marking it.
                d = self._open(p, self.DELETE | self.READ_ATTR)
                try:
                    after = self._info(d)
                    if self._identity(d) != ident or (after.sizehi, after.sizelo, after.write.dwHighDateTime, after.write.dwLowDateTime) != signature:
                        raise RuntimeError('Tệp .lock đã bị thay thế hoặc thay đổi; không xóa.')
                    flag = ctypes.c_ubyte(1)  # FILE_DISPOSITION_INFO.DeleteFile is BOOLEAN.
                    if not self.set_info(d, 4, ctypes.byref(flag), ctypes.sizeof(flag)):
                        raise ctypes.WinError(ctypes.get_last_error())
                    removed = True
                finally: self.close_handle(d)
            except BaseException as e:
                if m is not None: self.close_handle(m); m = None
                if not removed:
                    try:
                        if self.hold(p) != ident:
                            self._release(p); raise RuntimeError('Tệp đã thay đổi; không sửa ACL của tệp thay thế.')
                        if changed:
                            access = self.READ_ATTR | self.WRITE_ATTR
                            if original_state: access |= self.READ_CONTROL | self.WRITE_DAC
                            m = self._open(p, access)
                            try:
                                if self._identity(m) != ident: raise RuntimeError('Tệp đã thay đổi.')
                                if original_state:
                                    self._readonly(m, original_state[2]); self._set_acl(m, original_state[0], original_state[1])
                                else: self._readonly(m, readonly)
                            finally: self.close_handle(m); m = None
                    except Exception as rollback:
                        report('Không khôi phục được bảo vệ tệp .lock: '+str(rollback))
                raise RuntimeError(f'Đã khôi phục thư mục nhưng không xóa được tệp .lock: {e}. Giữ lại cả hai bản, không ghi đè.') from e
            finally:
                if m is not None: self.close_handle(m)
            if record and removed:
                self.records.pop(ident, None)
                try: self._save()
                except Exception as e:
                    self.records[ident] = record
                    report('Không dọn được hồ sơ ACL cũ: '+str(e))


class StreamInfo(ctypes.Structure):
    _fields_ = [('size', ctypes.c_longlong), ('name', wintypes.WCHAR * 296)]


@lru_cache(maxsize=1)
def stream_api():
    """Initialize signatures once; each scan still checks every object's ADS."""
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    first = k.FindFirstStreamW; first.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(StreamInfo), wintypes.DWORD]; first.restype = wintypes.HANDLE
    nxt = k.FindNextStreamW; nxt.argtypes = [wintypes.HANDLE, ctypes.POINTER(StreamInfo)]; nxt.restype = wintypes.BOOL
    close = k.FindClose; close.argtypes = [wintypes.HANDLE]; close.restype = wintypes.BOOL
    return first, nxt, close


def reject_streams(p):
    if os.name != 'nt': return
    first, nxt, close = stream_api()
    data = StreamInfo(); h = first(str(p), 0, ctypes.byref(data), 0)
    if h == ctypes.c_void_p(-1).value:
        error = ctypes.get_last_error()
        if error in (38, 1, 50): return  # no streams / filesystem lacks stream support
        raise ctypes.WinError(error)
    try:
        while True:
            if data.name != '::$DATA': raise ValueError(f'Có luồng dữ liệu NTFS bổ sung, không thể khóa an toàn: {p}')
            if not nxt(h, ctypes.byref(data)):
                error = ctypes.get_last_error()
                if error != 38: raise ctypes.WinError(error)
                break
    finally: close(h)


def storage_seek_penalty(path):
    """Best-effort Windows storage query; never affects integrity checks."""
    if os.name != 'nt': return None
    try:
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        volume_path = k.GetVolumePathNameW
        volume_path.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]; volume_path.restype = wintypes.BOOL
        volume_name = k.GetVolumeNameForVolumeMountPointW
        volume_name.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]; volume_name.restype = wintypes.BOOL
        mount = ctypes.create_unicode_buffer(32768); volume = ctypes.create_unicode_buffer(128)
        if not volume_path(str(path.absolute()), mount, len(mount)): return None
        if not volume_name(mount.value, volume, len(volume)): return None
        create = k.CreateFileW
        create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create.restype = wintypes.HANDLE
        ioctl = k.DeviceIoControl
        ioctl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        ioctl.restype = wintypes.BOOL
        close = k.CloseHandle; close.argtypes = [wintypes.HANDLE]; close.restype = wintypes.BOOL
        # Open the volume, not its root directory; no read/write access requested.
        h = create(volume.value.rstrip('\\'), 0, 7, None, 3, 0, None)
        if not h or h == ctypes.c_void_p(-1).value: return None
        try:
            # STORAGE_PROPERTY_QUERY: StorageDeviceSeekPenaltyProperty (7), PropertyStandardQuery (0).
            query = struct.pack('<II4x', 7, 0)
            descriptor = ctypes.create_string_buffer(64); returned = wintypes.DWORD()
            if not ioctl(h, 0x002D1400, query, len(query), descriptor, len(descriptor), ctypes.byref(returned), None): return None
            if returned.value < 9: return None
            version, size, penalty = struct.unpack_from('<IIB', descriptor.raw)
            if version < 9 or size < 9 or penalty not in (0, 1): return None
            return bool(penalty)
        finally: close(h)
    except (OSError, ValueError, AttributeError, ctypes.ArgumentError):
        return None


def scan_workers(root):
    cpu = os.cpu_count() or 2
    penalty = storage_seek_penalty(root)
    if penalty is True: return 1
    if penalty is False: return min(MAX_SCAN_WORKERS, max(4, cpu * 2))
    return min(8, max(2, cpu))


def io_block(root, size=0):
    # Large sequential streams benefit from larger blocks on known SSDs.
    if storage_seek_penalty(root) is False:
        return 16 * 1024**2 if size >= 512 * 1024**2 else 8 * 1024**2
    return BLOCK


class AdaptiveScan:
    """Tune on real, fresh scan batches, never skip checks or reuse hashes."""
    def __init__(self, limit):
        self.limit = max(1, min(MAX_SCAN_WORKERS, limit))
        self.count = min(4, self.limit)
        self.best = None
        self.direction = 1

    def observe(self, count, size, elapsed):
        if count < SCAN_BATCH * 8 or self.limit <= 1: return
        rate = count / max(elapsed, 1e-6)
        mean = max(1, size / count)
        previous = self.best
        if previous is None or not .5 <= mean / previous[2] <= 2:
            self.best = (self.count, rate, mean)
        elif rate >= previous[1] * 1.08:
            self.best = (self.count, rate, mean)
        elif self.count != previous[0]:
            self.count = previous[0]
            self.direction = -self.direction
            return
        else:
            self.best = (self.count, rate, mean)
        candidate = min(self.limit, self.count * 2) if self.direction > 0 else max(1, self.count // 2)
        if candidate == self.count:
            self.direction = -self.direction
            candidate = min(self.limit, self.count * 2) if self.direction > 0 else max(1, self.count // 2)
        self.count = candidate


@lru_cache(maxsize=1)
def handle_stream_api():
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    fn = k.GetFileInformationByHandleEx
    fn.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    fn.restype = wintypes.BOOL
    return fn


def check_stream_buffer(data, p):
    # FILE_STREAM_INFO: two DWORDs, two LARGE_INTEGERs, UTF-16 name.
    offset = 0
    while True:
        if offset + 24 > len(data): raise ValueError('Thông tin NTFS không hợp lệ.')
        nxt, length = struct.unpack_from('<II', data, offset)
        end = offset + 24 + length
        if not length or length % 2 or end > len(data): raise ValueError('Thông tin NTFS không hợp lệ.')
        name = bytes(data[offset+24:end]).decode('utf-16-le')
        if name != '::$DATA': raise ValueError(f'Có luồng dữ liệu NTFS bổ sung, không thể khóa an toàn: {p}')
        if not nxt: return
        if nxt % 8 or offset + nxt < end or offset + nxt >= len(data): raise ValueError('Thông tin NTFS không hợp lệ.')
        offset += nxt


def reject_open_streams(p, f):
    """Check ADS through the already open handle; fall back to full enumeration."""
    if os.name != 'nt': return
    import msvcrt
    if not hasattr(_hash_local, 'stream_buffer'):
        _hash_local.stream_buffer = ctypes.create_string_buffer(4096)
    buf = _hash_local.stream_buffer
    ctypes.memset(buf, 0, len(buf))
    try:
        ok = handle_stream_api()(msvcrt.get_osfhandle(f.fileno()), 7, buf, len(buf))
    except (OSError, AttributeError, ctypes.ArgumentError):
        ok = False
    if ok:
        check_stream_buffer(buf.raw, p)
    else:
        # Including unsupported filesystems or insufficient buffer: never skip ADS checks.
        reject_streams(p)

def validate_stat(p, s):
    if reparse(s): raise ValueError(f'Không hỗ trợ liên kết/junction: {p}')
    directory = stat.S_ISDIR(s.st_mode)
    if not directory and (not stat.S_ISREG(s.st_mode) or s.st_nlink > 1):
        raise ValueError(f'Không hỗ trợ tệp đặc biệt/hardlink: {p}')
    if getattr(s, 'st_file_attributes', 0) & (0x4000 | 0x1000):
        raise ValueError(f'Không hỗ trợ tệp EFS/offline: {p}')
    return directory


_hash_local = threading.local()


def hash_file(f):
    # One reusable buffer per worker, not one allocation for every small file.
    if not hasattr(_hash_local, 'buffer'):
        _hash_local.buffer = bytearray(BLOCK)
    view = memoryview(_hash_local.buffer); h = hashlib.sha256()
    while True:
        n = f.readinto(view)
        if not n: return h.hexdigest()
        h.update(view[:n])


def snapshot(root, hashes=False, workers=None, tuner=None):
    """Fresh complete scan, deterministic archive order, bounded adaptive waves."""
    if workers is None: workers = scan_workers(root)
    workers = max(1, min(MAX_SCAN_WORKERS, workers))
    tuner = tuner or AdaptiveScan(workers)
    if os.name == 'nt': stream_api()
    result = {}; batch = []; wave = []

    def fingerprint(s):
        return (s.st_size, s.st_mtime_ns, s.st_ino, s.st_mode, s.st_dev,
                s.st_nlink, getattr(s, 'st_file_attributes', 0))

    def inspect_file(p):
        s = p.lstat()
        if validate_stat(p, s): raise RuntimeError(f'Tệp thay đổi trong lúc kiểm tra: {p}')
        digest = None
        if hashes:
            with p.open('rb') as f:
                reject_open_streams(p, f)
                digest = hash_file(f)
            after = p.lstat()
            if fingerprint(after) != fingerprint(s): raise RuntimeError(f'Tệp thay đổi trong lúc đọc: {p}')
        else:
            reject_streams(p)
        return (False, s.st_size, s.st_mtime_ns, digest)

    def inspect_batch(items):
        rows = []
        for name, p in items:
            try: rows.append((name, inspect_file(p)))
            except OSError as e: raise source_error(e, p)
        return rows

    pool_context = (ThreadPoolExecutor(max_workers=workers, thread_name_prefix='FileLockScan')
                    if workers > 1 else nullcontext(None))
    with pool_context as pool:
        def process_wave():
            if not wave: return
            start = time.perf_counter(); count = total = 0
            # Fixed-size waves, variable active concurrency. No extra read for benchmarking.
            active = min(tuner.count, workers)
            for i in range(0, len(wave), active):
                group = wave[i:i+active]
                futures = [pool.submit(inspect_batch, part) for part in group] if pool else []
                try:
                    rows = (future.result() for future in futures) if pool else (inspect_batch(part) for part in group)
                    for row in rows:
                        for name, entry in row:
                            result[name] = entry; count += 1; total += entry[1]
                except BaseException:
                    for future in futures: future.cancel()
                    raise
            tuner.observe(count, total, time.perf_counter()-start)
            wave.clear()

        def submit_batch():
            if batch:
                wave.append(tuple(batch)); batch.clear()
                if len(wave) >= SCAN_WAVE: process_wave()

        def walk(p, name, directory_hint):
            if directory_hint:
                st = p.lstat()
                if not validate_stat(p, st): raise RuntimeError(f'Thư mục thay đổi trong lúc kiểm tra: {p}')
                reject_streams(p)
                result[name] = (True, 0, st.st_mtime_ns, None)
                with os.scandir(p) as entries:
                    children = sorted((e.name, e.is_dir(follow_symlinks=False)) for e in entries)
                for child, is_dir in children:
                    walk(p / child, child if not name else name + '/' + child, is_dir)
            else:
                result[name] = None
                batch.append((name,p))
                if len(batch) >= SCAN_BATCH: submit_batch()
        walk(root, '', True); submit_batch(); process_wave()
    return result


class PrefetchReader:
    """Bounded sequential read-ahead for large files; no plaintext temp files."""
    def __init__(self, source, block=BLOCK):
        self.source = source; self.block = block; self.queue = queue.Queue(maxsize=2)
        self.stop = threading.Event(); self.chunk = b''; self.offset = 0; self.eof = False
        self.thread = threading.Thread(target=self._produce, name='FileLockPrefetch')
    def _put(self, item):
        while not self.stop.is_set():
            try: self.queue.put(item, timeout=.05); return True
            except queue.Full: pass
        return False
    def _produce(self):
        try:
            while not self.stop.is_set():
                data = self.source.read(self.block)
                if not self._put(data) or not data: return
        except BaseException as error:
            self._put(error)
    def __enter__(self):
        self.thread.start(); return self
    def __exit__(self, *_):
        self.stop.set(); self.thread.join()
    def read(self, n):
        if n <= 0: return b''
        parts = []; left = n
        while left and not self.eof:
            if self.offset == len(self.chunk):
                data = self.queue.get()
                if isinstance(data, BaseException): raise data
                if not data: self.eof = True; break
                self.chunk = data; self.offset = 0
            take = min(left, len(self.chunk) - self.offset)
            parts.append(self.chunk[self.offset:self.offset + take]); self.offset += take; left -= take
        return b''.join(parts)


class HashReader:
    def __init__(self, source): self.source = source; self.h = hashlib.sha256()
    def read(self, n):
        data = self.source.read(n); self.h.update(data); return data


def key_for(password, salt):
    return hashlib.scrypt(password.encode('utf-8'), salt=salt, n=2**17, r=8, p=1, dklen=32, maxmem=256*1024*1024)


class OperationKeys:
    """Only reuse a derived key for the same salt within one lock/unlock call."""
    def __init__(self, password): self.password = password; self.salt = self.key = None
    def derive(self, salt):
        if self.salt != salt or self.key is None:
            self.key = key_for(self.password, salt); self.salt = salt
        return self.key


class QueuedSink(io.RawIOBase):
    """Bounded ordered pipeline. Each queued buffer has exactly one owner.
    Worker errors are propagated before publication; no writes remain after close.
    """
    def __init__(self, consume, block, depth=3):
        super().__init__(); self.consume = consume; self.block = block
        self.free = queue.Queue(); self.work = queue.Queue(); self.error = None; self.pos = 0
        self.finished = False
        for _ in range(depth): self.free.put(bytearray(block))
        self.thread = threading.Thread(target=self._run, name='FileLockPipeline'); self.thread.start()
    def _run(self):
        while True:
            item = self.work.get()
            if item is None: return
            buf, n = item
            try:
                if self.error is None: self.consume(memoryview(buf)[:n])
            except BaseException as exc:
                self.error = exc
            finally: self.free.put(buf)
    def writable(self): return True
    def tell(self): return self.pos
    def write(self, data):
        if self.finished: raise ValueError('Pipeline already finished')
        view = memoryview(data)
        for i in range(0, len(view), self.block):
            if self.error: raise self.error
            buf = self.free.get()
            if self.error:
                self.free.put(buf); raise self.error
            part = view[i:i+self.block]; buf[:len(part)] = part
            self.work.put((buf, len(part)))
        self.pos += len(view); return len(view)
    def finish(self):
        if not self.finished:
            self.finished = True; self.work.put(None); self.thread.join()
        if self.error: raise self.error
    def close(self):
        try: self.finish()
        finally: super().close()


def write_all(f, data):
    view = memoryview(data)
    while view:
        n = f.write(view)
        if not n: raise OSError('Không thể ghi đầy đủ dữ liệu.')
        view = view[n:]


class EncryptedWriter(io.RawIOBase):
    def __init__(self, f, password, block=BLOCK, keys=None, pipeline=False):
        super().__init__()
        salt, nonce = os.urandom(16), os.urandom(12)
        header = MAGIC + salt + nonce
        self.f = f; write_all(f, header)
        self.c = Cipher(algorithms.AES(keys.derive(salt) if keys else key_for(password, salt)), modes.GCM(nonce)).encryptor()
        self.c.authenticate_additional_data(header); self.hash = hashlib.sha256(); self.pos = 0
        self.block = block; self.buffer = bytearray(block + 15)
        self.sink = QueuedSink(lambda data: write_all(f, data), block) if pipeline else None
    def writable(self): return True
    def write(self, data):
        if self.pos + len(data) > MAX_STREAM: raise ValueError('Dung lượng vượt giới hạn 60 GiB của FileLock.')
        view = memoryview(data)
        for i in range(0, len(view), self.block):
            part = view[i:i+self.block]; self.hash.update(part)
            n = self.c.update_into(part, self.buffer)
            write_all(self.sink or self.f, memoryview(self.buffer)[:n])
        self.pos += len(view); return len(view)
    def tell(self): return self.pos
    def finish(self):
        if self.sink: self.sink.finish()
        write_all(self.f, self.c.finalize()); write_all(self.f, self.c.tag)
        self.f.flush(); os.fsync(self.f.fileno()); return self.hash.digest()
    def close(self):
        try:
            if self.sink: self.sink.close()
        finally: super().close()


class EncryptedReader(io.RawIOBase):
    def __init__(self, f, password, block=BLOCK, keys=None):
        super().__init__(); self.f = f; self.done = False; self.hash = hashlib.sha256()
        header = f.read(HEADER_SIZE)
        if len(header) != HEADER_SIZE or not header.startswith(MAGIC): raise ValueError('Tệp FileLock không hợp lệ.')
        f.seek(0, 2); size = f.tell(); self.left = size - HEADER_SIZE - 16
        if self.left < 0 or self.left > MAX_STREAM: raise ValueError('Kích thước tệp FileLock không hợp lệ.')
        f.seek(-16, 2); tag = f.read(16); f.seek(HEADER_SIZE)
        salt = header[len(MAGIC):len(MAGIC)+16]
        self.c = Cipher(algorithms.AES(keys.derive(salt) if keys else key_for(password, salt)), modes.GCM(header[-12:], tag)).decryptor()
        self.c.authenticate_additional_data(header)
        self.raw_buffer = bytearray(block); self.plain_buffer = bytearray(block + 15)
    def readable(self): return True
    def readinto(self, b):
        if not len(b): return 0
        if self.left:
            raw = memoryview(self.raw_buffer)[:min(len(b), self.left, len(self.raw_buffer))]
            n = self.f.readinto(raw)
            if not n: raise ValueError('Tệp mã hóa bị cắt ngắn.')
            self.left -= n
            count = self.c.update_into(raw[:n], self.plain_buffer)
            plain = memoryview(self.plain_buffer)[:count]; self.hash.update(plain); b[:count] = plain
            return count
        if not self.done:
            self.c.finalize(); self.done = True
        return 0


class DecryptionPipeline(io.RawIOBase):
    """Ordered read/decrypt/hash producer; bounded reusable plaintext buffers.
    The consumer must drain to EOF to authenticate the GCM tag. Closing early
    cancels and joins the producer, never implies successful authentication.
    """
    def __init__(self, reader, block, depth=3):
        super().__init__(); self.reader = reader
        self.free = queue.Queue(); self.ready = queue.Queue()
        self.stop = threading.Event(); self.current = None; self.offset = 0
        self.eof = False
        for _ in range(depth): self.free.put(bytearray(block))
        self.thread = threading.Thread(target=self._run, name='FileLockDecrypt')
        self.thread.start()
    def _run(self):
        try:
            while not self.stop.is_set():
                try: buf = self.free.get(timeout=.05)
                except queue.Empty: continue
                n = self.reader.readinto(buf)
                if not n:
                    self.ready.put(None); return
                self.ready.put((buf, n))
        except BaseException as exc:
            self.ready.put(exc)
    def readable(self): return True
    def readinto(self, dest):
        if self.eof or not len(dest): return 0
        if self.current is None:
            item = self.ready.get()
            if isinstance(item, BaseException): raise item
            if item is None:
                self.eof = True; return 0
            self.current = item; self.offset = 0
        buf, n = self.current
        count = min(len(dest), n - self.offset)
        dest[:count] = memoryview(buf)[self.offset:self.offset+count]
        self.offset += count
        if self.offset == n:
            self.current = None; self.free.put(buf)
        return count
    def close(self):
        if not self.closed:
            self.stop.set(); self.thread.join()
        super().close()


def restore_settings(archive, size):
    penalty = storage_seek_penalty(archive)
    cpu = os.cpu_count() or 2
    if penalty is True: return 1, BLOCK, 0
    limit = min(32, max(4, cpu * 2)) if penalty is False else min(16, max(2, cpu * 2))
    block = (32 * 1024**2 if size >= 2 * 1024**3 else 8 * 1024**2) if penalty is False else BLOCK
    # Bounded queued file payloads; pipeline buffers and Python overhead are extra.
    return limit, block, RESTORE_RAM


class RestoreQueue:
    """Bound pending plaintext and adapt concurrency on completed write batches.
    Workers do not touch TAR, archive, or crypto state. Each file is flushed
    and fsynced independently before its task succeeds.
    """
    def __init__(self, pool, limit, budget):
        self.pool = pool; self.limit = limit; self.budget = budget
        self.target = min(8, limit); self.pending = {}; self.bytes = 0
        self.started = time.perf_counter(); self.count = self.total = 0
        self.best = None; self.direction = 1
    @staticmethod
    def write_batch(items):
        for dest, data, mtime in items:
            with dest.open('xb') as output:
                write_all(output, data); output.flush(); os.fsync(output.fileno())
            os.utime(dest, (mtime, mtime))
    def reap(self, blocking=False):
        if not self.pending: return
        done = wait(self.pending, return_when=FIRST_COMPLETED).done if blocking else {f for f in self.pending if f.done()}
        for future in done:
            size, count = self.pending.pop(future); self.bytes -= size
            future.result(); self.count += count; self.total += size
        # Compare windows of similar mean file size, without re-reading data.
        if self.count >= 128 and self.limit > 1:
            elapsed = time.perf_counter() - self.started
            mean = max(1, self.total / self.count); rate = self.count / max(elapsed, 1e-6)
            if self.best is None or not .5 <= mean / self.best[2] <= 2:
                self.best = (self.target, rate, mean)
            elif rate > self.best[1] * 1.08:
                self.best = (self.target, rate, mean)
            elif self.target != self.best[0]:
                self.target = self.best[0]; self.direction *= -1
            candidate = min(self.limit, self.target * 2) if self.direction > 0 else max(1, self.target // 2)
            if candidate == self.target:
                self.direction *= -1
                candidate = min(self.limit, self.target * 2) if self.direction > 0 else max(1, self.target // 2)
            self.target = candidate
            self.started = time.perf_counter(); self.count = self.total = 0
    def reserve(self, size):
        self.reap()
        while self.pending and (len(self.pending) >= self.target or self.bytes + size > self.budget):
            self.reap(True)
    def submit(self, items, size):
        self.reserve(size)
        f = self.pool.submit(self.write_batch, tuple(items))
        self.pending[f] = (size, len(items)); self.bytes += size
    def finish(self):
        while self.pending: self.reap(True)


@contextmanager
def read_win_handle(handle):
    """Duplicate the existing kernel handle, not its pathname."""
    import msvcrt
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                                  ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                                  wintypes.BOOL, wintypes.DWORD]
    k.DuplicateHandle.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    dup = wintypes.HANDLE(); proc = k.GetCurrentProcess()
    if not k.DuplicateHandle(proc, handle, proc, ctypes.byref(dup), 0, False, 2):
        raise ctypes.WinError(ctypes.get_last_error())
    try: fd = msvcrt.open_osfhandle(dup.value, os.O_RDONLY | os.O_BINARY)
    except BaseException: k.CloseHandle(dup); raise
    with os.fdopen(fd, 'rb') as f:
        f.seek(0); yield f


@contextmanager
def archive_reader(archive, protection=None):
    if protection is not None:
        with protection.reader(archive) as f: yield f
    else:
        with archive.open('rb') as f: yield f


def authenticate(archive, password, block=BLOCK, keys=None, protection=None):
    with archive_reader(archive, protection) as f, EncryptedReader(f, password, block, keys) as reader:
        buf = bytearray(block)
        while reader.readinto(buf): pass
        return reader.hash.digest()


def move_new(src, dest):
    if exists(dest): raise FileExistsError(str(dest))
    if os.name == 'nt' or src.is_dir(): os.rename(src, dest)
    else: os.link(src, dest); src.unlink()


def cleanup_tree(p):
    # On Windows read-only files may need chmod before unlinking.
    def retry(fn, path, exc):
        if not isinstance(exc[1], PermissionError): raise exc[1]
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD); fn(path)
    shutil.rmtree(p, onerror=retry)




def validate_new_password(password):
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError('Mật khẩu khóa phải có ít nhất 8 ký tự. Đổi mật khẩu đã lưu nếu quá ngắn.')


def win_file_api():
    k = conflict_kernel_api()
    k.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(WinArchiveProtection.Info)]
    k.GetFileInformationByHandle.restype = wintypes.BOOL
    k.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.SetFileInformationByHandle.restype = wintypes.BOOL
    return k



@contextmanager
def pinned_parent(parent):
    if os.name!='nt':
        yield; return
    k=win_file_api(); held=[]
    try:
        for p in reversed((parent,*parent.parents)):
            h=k.CreateFileW(str(p),0x80,3,None,3,0x02000000|0x00200000,None)
            if h==ctypes.c_void_p(-1).value: raise ctypes.WinError(ctypes.get_last_error())
            held.append(h); info=WinArchiveProtection.Info()
            if not k.GetFileInformationByHandle(h,ctypes.byref(info)) or not info.attrs&0x10 or info.attrs&0x400:
                raise ValueError('Thư mục cha không ổn định hoặc là junction: '+str(p))
        yield
    finally:
        for h in reversed(held): k.CloseHandle(h)


def rename_info_buffer(dest):
    # Fixed-width Win32 types; WCHAR is UTF-16 even when tests run on Linux.
    # Include an explicit trailing NUL, but exclude it from FileNameLength.
    class RenameInfo(ctypes.Structure):
        _fields_=[('flags',ctypes.c_uint32),('root',ctypes.c_void_p),
                  ('length',ctypes.c_uint32),('name',ctypes.c_uint16*1)]
    name=str(dest)
    if '\0' in name: raise ValueError('Tên thư mục đích không hợp lệ.')
    encoded=name.encode('utf-16-le')
    size=RenameInfo.name.offset+len(encoded)+2
    buf=ctypes.create_string_buffer(max(size,ctypes.sizeof(RenameInfo)))
    info=RenameInfo.from_buffer(buf); info.flags=0; info.root=None; info.length=len(encoded)
    ctypes.memmove(ctypes.addressof(buf)+RenameInfo.name.offset,encoded,len(encoded))
    return buf


def rename_held_directory(h, dest):
    # FILE_RENAME_INFO: ReplaceIfExists=False, RootDirectory=NULL, absolute path.
    buf=rename_info_buffer(dest)
    k=win_file_api()
    if not k.SetFileInformationByHandle(h,3,buf,len(buf)):
        raise ctypes.WinError(ctypes.get_last_error())


def held_directory_path(h):
    k=win_file_api()
    api=k.GetFinalPathNameByHandleW
    api.argtypes=[wintypes.HANDLE,wintypes.LPWSTR,wintypes.DWORD,wintypes.DWORD]
    api.restype=wintypes.DWORD
    size=512
    while size<=32768:
        buf=ctypes.create_unicode_buffer(size)
        n=api(h,buf,size,0)
        if not n: raise ctypes.WinError(ctypes.get_last_error())
        if n<size: return buf.value
        size=n+1
    raise RuntimeError('Không đọc được tên thư mục sau giải mã.')


def verify_published_directory(folder, stage_stat, stage_handle=None):
    # Verify both the actual spelling and identity before deleting the archive.
    # The held object supplies the real name; the target must still be that object.
    if stage_handle is not None:
        from ntpath import basename
        actual=held_directory_path(stage_handle)
        if basename(actual)!=folder.name:
            raise RuntimeError(f'Tên thư mục sau giải mã không đúng: {actual}. Tên dự kiến: {folder}. Giữ tệp .lock để kiểm tra.')
    try: current=folder.lstat()
    except OSError as e:
        raise RuntimeError(f'Không xác nhận được thư mục đã giải mã: {folder}. Giữ tệp .lock để kiểm tra.') from e
    if reparse(current) or not stat.S_ISDIR(current.st_mode) or not os.path.samestat(stage_stat,current):
        raise RuntimeError(f'Định danh thư mục sau giải mã không khớp: {folder}. Giữ tệp .lock để kiểm tra.')


def win_source_handle(k, p, directory):
    # DELETE access + no sharing of WRITE or DELETE. Reject existing writers.
    access = 0x10000 | 0x80000000
    h = k.CreateFileW(str(p), access, 1, None, 3,
                      0x00200000 | (0x02000000 if directory else 0), None)
    if h == ctypes.c_void_p(-1).value: raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = WinArchiveProtection.Info()
        if not k.GetFileInformationByHandle(h, ctypes.byref(info)): raise ctypes.WinError(ctypes.get_last_error())
        if (bool(info.attrs & 0x10) != directory or info.attrs & (0x400 | 0x4000 | 0x1000)
                or (not directory and info.links != 1)):
            raise ValueError('Đối tượng nguồn không còn an toàn: '+str(p))
        return h, info
    except BaseException: k.CloseHandle(h); raise


def mark_delete(k, h):
    # The filesystem rejects deletion of a nonempty directory. No recursive delete.
    flag = ctypes.c_ubyte(1)
    if not k.SetFileInformationByHandle(h, 4, ctypes.byref(flag), ctypes.sizeof(flag)):
        raise ctypes.WinError(ctypes.get_last_error())


def reject_held_streams(p, h):
    # No path reopen while DELETE-capable handles exclude other writers.
    api = handle_stream_api()
    for size in (4096, 65536, 1048576):
        buf = ctypes.create_string_buffer(size)
        if api(h, 7, buf, size):
            # A directory without data streams may return a zeroed buffer.
            if not buf.raw[:8].strip(b'\0'): return
            check_stream_buffer(buf.raw, p); return
        error = ctypes.get_last_error()
        if error == 38: return  # ERROR_HANDLE_EOF: no streams
        if error not in (122, 234): raise ctypes.WinError(error)
    raise RuntimeError('Không xác nhận được luồng dữ liệu NTFS: '+str(p))


def verify_source_handle(p, h, entry):
    reject_held_streams(p,h)
    with read_win_handle(h) as f:
        st = os.fstat(f.fileno())
        if (st.st_size, st.st_mtime_ns) != entry[1:3] or hash_file(f) != entry[3]:
            raise RuntimeError('Dữ liệu nguồn đã thay đổi: '+str(p))


def remove_verified_source(root, before, workers):
    """Only remove known, individually verified objects. New/changed data survives.

    On Windows keep all directory handles stable and verify each file on its
    DELETE-capable, write-exclusive handle. No pathname-based recursive removal.
    POSIX is a test-only fallback, not a Windows security claim.
    """
    if os.name != 'nt':
        if snapshot(root, True, workers) != before:
            raise RuntimeError('Dữ liệu thay đổi; giữ bản phục hồi.')
        for name, entry in reversed(list(before.items())):
            p = root / name
            if entry[0]: p.rmdir()
            else:
                with p.open('rb') as f:
                    st = os.fstat(f.fileno())
                    if (st.st_size, st.st_mtime_ns) != entry[1:3] or hash_file(f) != entry[3] or not os.path.samestat(st, p.lstat()):
                        raise RuntimeError('Dữ liệu thay đổi: '+str(p))
                p.unlink()
        return
    k = win_file_api(); dirs = []; files = []
    try:
        # Pin every known directory (including root) against replacement/rename.
        # No deletion until all file handles have been acquired and verified.
        for name, entry in before.items():
            if entry[0]:
                p = root / name
                h, info = win_source_handle(k, p, True)
                dirs.append((p, h))
                reject_held_streams(p,h)
        for name, entry in before.items():
            if not entry[0]:
                p = root / name; h, info = win_source_handle(k, p, False)
                files.append((p, h, entry))
        # Hash from stable handles in parallel, without a further pathname scan.
        with ThreadPoolExecutor(max_workers=max(1, min(workers, MAX_SCAN_WORKERS))) as pool:
            for off in range(0, len(files), SCAN_BATCH):
                jobs = [pool.submit(verify_source_handle, p, h, e) for p,h,e in files[off:off+SCAN_BATCH]]
                for job in jobs: job.result()
        # New entries are never in this list; nonempty directories remain intact.
        while files:
            p,h,e = files.pop();
            try: mark_delete(k,h)
            finally: k.CloseHandle(h)
        while dirs:
            p,h = dirs.pop()
            try: mark_delete(k,h)
            finally: k.CloseHandle(h)
    finally:
        for _,h,_ in files: k.CloseHandle(h)
        for _,h in dirs: k.CloseHandle(h)


def restore_journal(folder):
    key = hashlib.sha256(path_key(folder).encode('utf-8')).hexdigest()
    return cfg_path().parent / 'transactions' / (key+'.json')


def recovery_warning(folder):
    journal = restore_journal(folder)
    if exists(journal):
        try:
            entry=json.loads(journal.read_text(encoding='utf-8'))
            stage=Path(entry['stage'])
            if stage.parent==folder.parent and stage.name.startswith('.lock-restore-'):
                return 'Giao dịch chưa hoàn tất. Kiểm tra vùng tạm: '+str(stage)+' và thư mục cùng cấp (có thể đã đổi tên). Giữ tệp .lock. | Nhật ký: '+str(journal)
        except (OSError,ValueError,KeyError,TypeError): pass
        return 'Giao dịch mở khóa chưa hoàn tất. Kiểm tra nhật ký: '+str(journal)
    # Older releases used random names, so these cannot be attributed reliably.
    try:
        for p in folder.parent.glob('.lock-restore-*'):
            return 'Có vùng khôi phục tạm chưa kiểm tra: '+str(p)
    except OSError: return 'Không kiểm tra được vùng khôi phục tạm.'
    return None


def private_stage(stage):
    if os.name != 'nt':
        stage.mkdir(mode=0o700); return
    # Explicit protected DACL from creation, not an ACL applied after plaintext.
    k = win_file_api(); adv = ctypes.WinDLL('advapi32', use_last_error=True)
    ptr = ctypes.c_void_p; dw = wintypes.DWORD; pp = ctypes.POINTER(ptr)
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.LocalFree.argtypes = [ptr]; k.LocalFree.restype = ptr
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE,dw,ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE,ctypes.c_int,ptr,dw,ctypes.POINTER(dw)]
    adv.ConvertSidToStringSidW.argtypes = [ptr,pp]; adv.ConvertSidToStringSidW.restype = wintypes.BOOL
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR,dw,pp,ctypes.POINTER(dw)]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    adv.GetSecurityDescriptorDacl.argtypes = [ptr,ctypes.POINTER(wintypes.BOOL),pp,ctypes.POINTER(wintypes.BOOL)]
    adv.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    adv.GetSecurityInfo.argtypes = [wintypes.HANDLE,ctypes.c_int,dw,pp,pp,pp,pp,pp]; adv.GetSecurityInfo.restype = dw
    adv.EqualSid.argtypes = [ptr,ptr]; adv.EqualSid.restype = wintypes.BOOL
    adv.GetSecurityDescriptorControl.argtypes = [ptr,ctypes.POINTER(wintypes.WORD),ctypes.POINTER(dw)]; adv.GetSecurityDescriptorControl.restype = wintypes.BOOL
    class SA(ctypes.Structure):
        _fields_ = [('length',dw),('descriptor',ptr),('inherit',wintypes.BOOL)]
    k.CreateDirectoryW.argtypes = [wintypes.LPCWSTR,ctypes.POINTER(SA)]; k.CreateDirectoryW.restype = wintypes.BOOL
    buf,sid = cache_token_user(k.GetCurrentProcess(),k,adv)
    sid_text=ptr(); sd=ptr(); actual=ptr(); h=None
    if not adv.ConvertSidToStringSidW(sid,ctypes.byref(sid_text)): raise ctypes.WinError(ctypes.get_last_error())
    try:
        user=ctypes.wstring_at(sid_text)
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW('O:'+user+'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;'+user+')',1,ctypes.byref(sd),None): raise ctypes.WinError(ctypes.get_last_error())
        sa=SA(ctypes.sizeof(SA),sd,False)
        if not k.CreateDirectoryW(str(stage),ctypes.byref(sa)): raise ctypes.WinError(ctypes.get_last_error())
        h=k.CreateFileW(str(stage),0x20000|0x10000|0x80,3,None,3,0x02000000|0x00200000,None)
        if h==ptr(-1).value: h=None; raise ctypes.WinError(ctypes.get_last_error())
        info=WinArchiveProtection.Info()
        if not k.GetFileInformationByHandle(h,ctypes.byref(info)) or not info.attrs&0x10 or info.attrs&0x400:
            raise RuntimeError('Vùng khôi phục không phải thư mục thường.')
        expected_acl=ptr(); present=wintypes.BOOL(); defaulted=wintypes.BOOL()
        if not adv.GetSecurityDescriptorDacl(sd,ctypes.byref(present),ctypes.byref(expected_acl),ctypes.byref(defaulted)) or not present.value or not expected_acl.value:
            raise RuntimeError('Không đọc được DACL dự kiến.')
        actual_acl=ptr(); owner=ptr(); rc=adv.GetSecurityInfo(h,1,5,ctypes.byref(owner),None,ctypes.byref(actual_acl),None,ctypes.byref(actual))
        if rc: raise ctypes.WinError(rc)
        if not owner.value or not adv.EqualSid(owner,sid): raise RuntimeError('Chủ sở hữu vùng khôi phục không đúng.')
        control=wintypes.WORD(); revision=dw()
        if not adv.GetSecurityDescriptorControl(actual,ctypes.byref(control),ctypes.byref(revision)) or not control.value & 0x1000 or not actual_acl.value:
            raise RuntimeError('Không xác nhận được DACL riêng của vùng khôi phục.')
        def acl_bytes(a): return ctypes.string_at(a,struct.unpack('<H',ctypes.string_at(a.value+2,2))[0])
        if acl_aces(acl_bytes(expected_acl)) != acl_aces(acl_bytes(actual_acl)):
            raise RuntimeError('DACL vùng khôi phục không khớp; không ghi bản rõ.')
        result=h; h=None; return result
    finally:
        if h: k.CloseHandle(h)
        if actual.value: k.LocalFree(actual)
        if sd.value: k.LocalFree(sd)
        k.LocalFree(sid_text)



def source_acl_warning(folder, before, workers):
    if os.name != 'nt': return False
    k=win_file_api(); adv=ctypes.WinDLL('advapi32',use_last_error=True)
    ptr=ctypes.c_void_p; dw=wintypes.DWORD; pp=ctypes.POINTER(ptr)
    k.GetCurrentProcess.restype=wintypes.HANDLE
    k.LocalFree.argtypes=[ptr]; k.LocalFree.restype=ptr
    adv.OpenProcessToken.argtypes=[wintypes.HANDLE,dw,ctypes.POINTER(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes=[wintypes.HANDLE,ctypes.c_int,ptr,dw,ctypes.POINTER(dw)]
    adv.GetLengthSid.argtypes=[ptr]; adv.GetLengthSid.restype=dw
    adv.GetNamedSecurityInfoW.argtypes=[wintypes.LPWSTR,ctypes.c_int,dw,pp,pp,pp,pp,pp]; adv.GetNamedSecurityInfoW.restype=dw
    adv.GetSecurityDescriptorControl.argtypes=[ptr,ctypes.POINTER(wintypes.WORD),ctypes.POINTER(dw)]; adv.GetSecurityDescriptorControl.restype=wintypes.BOOL
    buf,sid=cache_token_user(k.GetCurrentProcess(),k,adv)
    private_sids={ctypes.string_at(sid,adv.GetLengthSid(sid)), bytes.fromhex('010100000000000512000000')}
    def is_private(p):
        acl=ptr(); sd=ptr()
        rc=adv.GetNamedSecurityInfoW(str(p),1,4,None,None,ctypes.byref(acl),None,ctypes.byref(sd))
        if rc: raise ctypes.WinError(rc)
        try:
            if not acl.value: return False
            raw=ctypes.string_at(acl,struct.unpack('<H',ctypes.string_at(acl.value+2,2))[0]); aces=acl_aces(raw)
            control=wintypes.WORD(); rev=dw()
            if not adv.GetSecurityDescriptorControl(sd,ctypes.byref(control),ctypes.byref(rev)): raise ctypes.WinError(ctypes.get_last_error())
            if p==folder and not control.value&0x1000: return False
            # Exact set of user/SYSTEM allow ACEs; no other explicit or inherited rights.
            return (len(aces)==len(private_sids) and all(a[0]==0 and len(a)>=20 and struct.unpack_from('<I',a,4)[0]==0x1f01ff for a in aces)
                    and {a[8:] for a in aces}==private_sids)
        finally:
            if sd.value: k.LocalFree(sd)
    if not is_private(folder): return True
    with ThreadPoolExecutor(max_workers=max(1,min(workers,MAX_SCAN_WORKERS))) as pool:
        paths_iter=(folder/name for name in before if name)
        # Bounded waves; stop at the first non-private ACL.
        while True:
            batch=list(islice(paths_iter,SCAN_BATCH))
            if not batch: return False
            if not all(pool.map(is_private,batch)): return True


# On-demand process conflict handling. No background watcher and no forced termination.
class RMUniqueProcess(ctypes.Structure):
    _fields_ = [('pid', wintypes.DWORD), ('started', wintypes.FILETIME)]


class RMProcessInfo(ctypes.Structure):
    _fields_ = [('process', RMUniqueProcess), ('app', wintypes.WCHAR * 256),
                ('service', wintypes.WCHAR * 64), ('kind', ctypes.c_int),
                ('status', wintypes.ULONG), ('session', wintypes.DWORD),
                ('restartable', wintypes.BOOL)]


@lru_cache(maxsize=1)
def restart_manager_api():
    dll = ctypes.WinDLL('Rstrtmgr', use_last_error=True)
    D, P = wintypes.DWORD, ctypes.POINTER
    signatures = {
        'RmStartSession': [P(D), D, wintypes.LPWSTR],
        'RmEndSession': [D],
        'RmRegisterResources': [D, wintypes.UINT, P(wintypes.LPCWSTR), wintypes.UINT,
                                P(RMUniqueProcess), wintypes.UINT, P(wintypes.LPCWSTR)],
        'RmGetList': [D, P(wintypes.UINT), P(wintypes.UINT), P(RMProcessInfo), P(D)],
        'RmShutdown': [D, wintypes.ULONG, ctypes.c_void_p],
    }
    for name, args in signatures.items():
        fn = getattr(dll, name); fn.argtypes = args; fn.restype = D
    return dll


class RestartSession:
    def __enter__(self):
        self.api = restart_manager_api(); self.handle = wintypes.DWORD()
        self.key = ctypes.create_unicode_buffer(33)
        self.check(self.api.RmStartSession(ctypes.byref(self.handle), 0, self.key))
        return self

    @staticmethod
    def check(code):
        if code: raise ctypes.WinError(code)

    def __exit__(self, *_): self.api.RmEndSession(self.handle)

    def register_files(self, paths):
        names = (wintypes.LPCWSTR * len(paths))(*(str(p) for p in paths))
        self.check(self.api.RmRegisterResources(self.handle, len(names), names, 0, None, 0, None))

    def register_processes(self, processes):
        entries = (RMUniqueProcess * len(processes))(*(p.process for p in processes))
        self.check(self.api.RmRegisterResources(self.handle, 0, None, len(entries), entries, 0, None))

    def list(self):
        needed, count, reason = wintypes.UINT(), wintypes.UINT(), wintypes.DWORD()
        rows = None
        for _ in range(5):
            code = self.api.RmGetList(self.handle, ctypes.byref(needed), ctypes.byref(count), rows, ctypes.byref(reason))
            if code == 0: return list(rows[:count.value]) if rows is not None else [], reason.value
            if code != 234: self.check(code)
            if needed.value > 1024: raise RuntimeError('Quá nhiều tiến trình đang sử dụng dữ liệu.')
            count.value = max(needed.value, 1); rows = (RMProcessInfo * count.value)()
        raise RuntimeError('Danh sách tiến trình thay đổi liên tục.')

    def shutdown(self): self.check(self.api.RmShutdown(self.handle, 0, None))  # NEVER RmForceShutdown


def process_identity(row):
    p = row.process
    return (p.pid, p.started.dwHighDateTime, p.started.dwLowDateTime)


@lru_cache(maxsize=1)
def conflict_kernel_api():
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    sig = {
        'CreateFileW': ([wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE], wintypes.HANDLE),
        'CloseHandle': ([wintypes.HANDLE], wintypes.BOOL),
        'OpenProcess': ([wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
        'GetProcessTimes': ([wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4, wintypes.BOOL),
        'QueryFullProcessImageNameW': ([wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
        'ProcessIdToSessionId': ([wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
    }
    for name, (args, result) in sig.items():
        fn = getattr(k, name); fn.argtypes = args; fn.restype = result
    return k


def verified_chrome(row):
    # Only opt in to shutting down verified Chrome processes in our own session.
    if row.kind not in (0, 1, 2) or row.service or row.process.pid == os.getpid(): return False
    k = conflict_kernel_api(); session = wintypes.DWORD()
    if not k.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)) or row.session != session.value: return False
    h = k.OpenProcess(0x1000, False, row.process.pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h: return False
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(h, *(ctypes.byref(t) for t in times)): return False
        if (times[0].dwHighDateTime, times[0].dwLowDateTime) != process_identity(row)[1:]: return False
        buf = ctypes.create_unicode_buffer(32768); n = wintypes.DWORD(len(buf))
        return bool(k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n))) and Path(buf.value).name.casefold() == 'chrome.exe'
    finally: k.CloseHandle(h)


def access_conflict(e):
    return isinstance(e, PermissionError) or getattr(e, 'winerror', None) in (5, 32, 33)


def source_error(e, p):
    # ctypes errors may not carry a filename; preserve native winerror and errno.
    if access_conflict(e) and not getattr(e, 'filename', None): e.filename = str(p)
    return e


def source_conflict_path(e, root):
    if not access_conflict(e) or not getattr(e, 'filename', None): return None
    try:
        path = Path(e.filename); path.relative_to(root)
        if not path.is_absolute() or not path.is_file(): return None
        # Do not hand a symlink/junction or a path outside the source to Restart Manager.
        for parent in (path, *path.parents):
            if reparse(parent.lstat()): return None
            if parent == root: return path
    except (ValueError, OSError, TypeError): pass
    return None


def probe_source(path):
    # A short-lived read handle denying write/delete sharing detects current writers.
    # This is only a probe, NOT a claim of exclusive ownership for the whole operation.
    k = conflict_kernel_api()
    h = k.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if h == ctypes.c_void_p(-1).value:
        err = ctypes.WinError(ctypes.get_last_error()); err.filename = str(path); raise err
    k.CloseHandle(h)


def chrome_probe_paths(root):
    # Only sample known Chrome files, with no recursive pre-scan or process enumeration.
    candidates = ('Local State', 'Preferences', 'Secure Preferences', 'History',
                  'Network/Cookies', 'Cache/Cache_Data/data_0', 'Cache/Cache_Data/index')
    roots = [root]
    if (root / 'Local State').is_file():
        with os.scandir(root) as entries:
            for entry in entries:
                if entry.name == 'Default' or entry.name.startswith('Profile '):
                    if entry.is_dir(follow_symlinks=False): roots.append(root / entry.name)
                if len(roots) >= 33: break
    if not (root / 'Local State').is_file() and not (root / 'Preferences').is_file(): return
    for directory in roots:
        for name in candidates:
            p = directory / name
            try:
                if p.is_file() and source_conflict_path(PermissionError(13, 'probe', str(p)), root): yield p
            except OSError: pass


def diagnose_conflict(path):
    with RestartSession() as rm:
        rm.register_files([path]); return rm.list()


def request_chrome_shutdown(rows):
    # Register only approved PID+creation-time identities, never filenames here:
    # RmShutdown refreshes its resource list internally. New file users must not be targeted.
    if not rows or not all(verified_chrome(row) for row in rows): return False
    approved = {process_identity(row) for row in rows}
    with RestartSession() as rm:
        rm.register_processes(rows)
        current, reason = rm.list()
        if reason or not current or not {process_identity(row) for row in current} <= approved: return False
        if not all(verified_chrome(row) for row in current): return False
        rm.shutdown()
    return True


class LockCancelled(Exception): pass


def resolve_conflict(path, report, ask):
    # Retry briefly before doing expensive diagnostics (e.g. transient antivirus access).
    for delay in (0.15, 0.4):
        time.sleep(delay)
        try: probe_source(path); return
        except OSError as e:
            if not access_conflict(e): raise
    try: rows, reason = diagnose_conflict(path)
    except Exception as e:
        rows, reason = [], 1; report('Không thể nhận diện tiến trình: '+str(e))
    display = '\n'.join(f'• {r.app or "Ứng dụng không xác định"} (PID {r.process.pid})' for r in rows[:5])
    if len(rows) > 5: display += '\n• Và các tiến trình khác.'
    try: auto = bool(rows and not reason and all(verified_chrome(r) for r in rows))
    except Exception: auto = False
    body = f'Tệp đang không thể truy cập: {path.name}\n'
    body += (display+'\n\n') if display else '\nChưa xác định được tiến trình; có thể do quyền NTFS hoặc ứng dụng khác.\n\n'
    if auto:
        body += 'Hãy lưu công việc và tải xuống đang thực hiện. Cho phép Windows yêu cầu Chrome đóng bình thường? Các cửa sổ dùng chung tiến trình có thể đóng.'
        if not ask('Phát hiện xung đột truy cập', body, 'ĐÓNG CHROME'): raise LockCancelled()
        try:
            if not request_chrome_shutdown(rows): report('Không thể yêu cầu đóng Chrome một cách chắc chắn.')
        except Exception as e: report('Chrome chưa thể đóng an toàn: '+str(e))
    else:
        body += 'Hãy thoát ứng dụng đang sử dụng dữ liệu (Chrome: menu Thoát), hoặc kiểm tra quyền truy cập, rồi chọn THỬ LẠI. Không có tiến trình nào bị tự động đóng.'
        if not ask('Xung đột quyền truy cập', body, 'THỬ LẠI'): raise LockCancelled()
    for delay in (0, .2, .4, .8, 1.0, 1.0):
        if delay: time.sleep(delay)
        try: probe_source(path); return
        except OSError as e:
            if not access_conflict(e): raise
    raise PermissionError(13, 'Tệp vẫn đang được sử dụng hoặc không có quyền truy cập. Hãy thoát hẳn ứng dụng và kiểm tra quyền NTFS', str(path))


def lock_with_conflict_management(folder, archive, recovery, password, remember, report, protection, ask):
    if os.name != 'nt': return lock_folder(folder, archive, recovery, password, remember, report, protection, ask)
    if not folder.is_dir() or exists(archive) or exists(recovery): raise ValueError('Trạng thái thư mục không cho phép khóa.')
    handled = 0
    for path in chrome_probe_paths(folder):
        try: probe_source(path)
        except OSError as e:
            if not access_conflict(e): raise
            if handled >= 3: raise
            handled += 1
            resolve_conflict(path, report, ask)
    # Restart from a fresh scan at most once. Never retry after publishing an archive
    # or staging/removing plaintext; those states require manual recovery.
    try: return lock_folder(folder, archive, recovery, password, remember, report, protection, ask)
    except OSError as e:
        path = source_conflict_path(e, folder)
        if path is None or not folder.is_dir() or exists(archive) or exists(recovery): raise
        report('Phát hiện xung đột truy cập; đang kiểm tra tiến trình…')
        resolve_conflict(path, report, ask)
        report('Đang thực hiện lại từ bước kiểm tra dữ liệu…')
        return lock_folder(folder, archive, recovery, password, remember, report, protection, ask)


def lock_folder(folder, archive, recovery, password, remember, report, protection=None, ask=None):
    with pinned_parent(folder.parent):
        return _lock_folder(folder,archive,recovery,password,remember,report,protection,ask)


def _lock_folder(folder, archive, recovery, password, remember, report, protection=None, ask=None):
    if not folder.is_dir() or exists(archive) or exists(recovery): raise ValueError('Trạng thái thư mục không cho phép khóa.')
    validate_new_password(password)
    if recovery_warning(folder): raise RuntimeError(recovery_warning(folder))
    if os.name == 'nt' and protection is None: raise RuntimeError('Thiếu handle bảo vệ Windows; không khóa.')
    report('Đang kiểm tra tính toàn vẹn dữ liệu…')
    workers = scan_workers(folder)
    tuner = AdaptiveScan(workers)
    before = snapshot(folder, True, workers, tuner)
    if source_acl_warning(folder,before,workers):
        text='FileLock khôi phục dữ liệu với quyền riêng của tài khoản hiện tại và SYSTEM, không bảo toàn ACL tùy chỉnh hoặc quyền chia sẻ cũ. Chỉ tiếp tục nếu bạn chấp nhận chính sách quyền riêng này.'
        if ask is None: raise RuntimeError(text)
        if not ask('Xác nhận thay đổi quyền truy cập',text,'TIẾP TỤC'): raise LockCancelled()
    names = set()
    for name in before:
        safe_member(name)
        if name.casefold() in names: raise ValueError('Có tên tệp trùng khi không phân biệt chữ hoa/thường.')
        names.add(name.casefold())
    if sum(e[1] for e in before.values()) > MAX_STREAM: raise ValueError('Dung lượng vượt giới hạn 60 GiB.')
    fd, tmp_name = tempfile.mkstemp(prefix='.lock-', suffix='.tmp', dir=folder.parent)
    tmp = Path(tmp_name)
    try:
        report('Đang mã hóa AES-256-GCM…')
        block = io_block(folder, sum(e[1] for e in before.values()))
        keys = OperationKeys(password)
        pipeline = workers > 1
        with os.fdopen(fd, 'wb', buffering=block) as f, EncryptedWriter(f, password, block, keys, pipeline) as writer:
            # TAR producer -> encryption worker -> ordered disk writer. Bounded RAM only.
            with (QueuedSink(writer.write, block) if pipeline else nullcontext(writer)) as producer:
                # Detach so BufferedWriter doesn't close the encryption stage before finish().
                buffered = io.BufferedWriter(producer, block)
                try:
                    with tarfile.open(fileobj=buffered, mode='w', format=tarfile.PAX_FORMAT, copybufsize=block) as tar:
                        for name, entry in before.items():
                            p = folder / name
                            info = tar.gettarinfo(str(p), arcname=name or '.')
                            if entry[0] and not info.isdir() or not entry[0] and not info.isfile(): raise ValueError('Loại tệp đã thay đổi.')
                            if entry[0]: tar.addfile(info)
                            else:
                                with p.open('rb') as source:
                                    if pipeline and info.size >= max(PREFETCH_MIN, block*2):
                                        with PrefetchReader(source, block) as prefetch:
                                            stream = HashReader(prefetch); tar.addfile(info, stream)
                                    else:
                                        stream = HashReader(source); tar.addfile(info, stream)
                                    if stream.h.hexdigest() != entry[3]: raise RuntimeError(f'Tệp đã thay đổi: {p}')
                    buffered.flush()
                finally:
                    buffered.detach()
                if pipeline: producer.finish()
                expected = writer.finish()
        if snapshot(folder, True, workers, tuner) != before: raise RuntimeError('Thư mục đã thay đổi, hãy đóng ứng dụng đang sử dụng rồi thử lại.')
        # Recheck likely Chrome writers immediately before publishing the archive.
        # Never close an application or retry from inside the commit stage.
        if os.name == 'nt':
            for candidate in chrome_probe_paths(folder): probe_source(candidate)
        remember()  # Persist the password before any plaintext is removed.
        move_new(tmp, archive)
        if protection is not None: protection.protect_new(archive, report)
        # Authenticate the final ciphertext, using the same held object on Windows.
        report('Đang xác thực tệp mã hóa cuối cùng…')
        if authenticate(archive, password, block, keys, protection) != expected:
            raise RuntimeError('Bản mã hóa cuối cùng không khớp; giữ nguyên dữ liệu gốc.')
        move_new(folder, recovery)
        report('Đang xóa từng đối tượng nguồn đã xác thực…')
        try: remove_verified_source(recovery, before, workers)
        except Exception as e:
            raise RuntimeError(f'Không thể dọn nguồn an toàn: {e}. Giữ tệp .lock và bản .lock-recovery để đối chiếu.') from e
        report('Đã khóa thư mục.')
    finally:
        if exists(tmp): tmp.unlink()


def safe_member(name):
    if name in ('.', ''): return []
    parts = name.split('/')
    if any(not x or x in ('.', '..') or any(c in x for c in '\\:<>"|?*') or x[-1] in '. ' or any(ord(c)<32 for c in x) or x.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in '123456789¹²³'),*(f'LPT{i}' for i in '123456789¹²³')} for x in parts):
        raise ValueError('Tên tệp không an toàn trong bản mã hóa.')
    return parts


def unlock_folder(folder, archive, recovery, password, remember, report, protection=None):
    with pinned_parent(folder.parent):
        return _unlock_folder(folder,archive,recovery,password,remember,report,protection)


def _unlock_folder(folder, archive, recovery, password, remember, report, protection=None):
    if os.name=='nt' and protection is None: raise RuntimeError('Thiếu handle bảo vệ Windows; không mở khóa.')
    if exists(folder) or exists(recovery) or not archive.is_file() or reparse(archive.lstat()): raise ValueError('Trạng thái thư mục không cho phép mở khóa.')
    if recovery_warning(folder): raise RuntimeError(recovery_warning(folder))
    if protection is not None: protection.hold(archive)
    report('Đang kiểm tra mật khẩu và tính toàn vẹn…')
    workers, block, budget = restore_settings(archive, archive.stat().st_size)
    keys = OperationKeys(password)
    expected = authenticate(archive, password, block, keys, protection)  # Before ANY plaintext is written.
    stage = folder.parent / ('.lock-restore-'+uuid.uuid4().hex)
    journal = restore_journal(folder); journal.parent.mkdir(parents=True, exist_ok=True)
    with journal.open('x', encoding='utf-8') as jf:
        json.dump({'folder':str(folder),'archive':str(archive),'stage':str(stage)},jf,ensure_ascii=False)
        jf.flush(); os.fsync(jf.fileno())
    published = False; publication_attempted = False; stage_stat = None; stage_handle=None
    try:
        stage_handle=private_stage(stage); stage_stat = stage.lstat()
        report('Vùng khôi phục riêng: chỉ tài khoản hiện tại và SYSTEM; không phục hồi ACL riêng của từng tệp.')
        report('Đang giải mã thư mục…')
        batch = []; batch_bytes = 0
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='FileLockRestore') as pool:
            restores = RestoreQueue(pool, workers, budget)
            def submit():
                nonlocal batch_bytes
                if batch:
                    restores.submit(batch, batch_bytes); batch.clear(); batch_bytes = 0
            # File and decrypt context stay alive until the producer is joined.
            with archive_reader(archive, protection) as f, EncryptedReader(f, password, block, keys) as decrypted:
                with (DecryptionPipeline(decrypted, block) if workers > 1 else nullcontext(decrypted)) as stream:
                    with io.BufferedReader(stream, block) as reader:
                        with tarfile.open(fileobj=reader, mode='r|', bufsize=TAR_READ_BUFFER, copybufsize=block) as tar:
                            seen = set(); dirs = []; created = {stage}
                            def make_dir(dest):
                                if dest not in created:
                                    dest.mkdir(parents=True, exist_ok=True); created.add(dest)
                            for item in tar:
                                parts = safe_member(item.name); dest = stage.joinpath(*parts)
                                key = '/'.join(parts).casefold()
                                if key in seen: raise ValueError('Trùng đường dẫn trong bản mã hóa.')
                                seen.add(key)
                                if item.isdir():
                                    make_dir(dest); dirs.append((dest, item.mtime))
                                elif item.isfile() and parts:
                                    if item.size < 0: raise ValueError('Kích thước tệp không hợp lệ.')
                                    make_dir(dest.parent)
                                    with tar.extractfile(item) as source:
                                        if workers > 1 and item.size <= RESTORE_SMALL:
                                            if batch and batch_bytes + item.size > RESTORE_BATCH_BYTES: submit()
                                            restores.reserve(batch_bytes + item.size)
                                            data = source.read(item.size)
                                            if len(data) != item.size: raise ValueError('Dữ liệu giải mã bị cắt ngắn.')
                                            batch.append((dest,data,item.mtime)); batch_bytes += len(data)
                                            if len(batch) >= RESTORE_BATCH_FILES or batch_bytes >= RESTORE_BATCH_BYTES: submit()
                                        else:
                                            submit()
                                            with dest.open('xb') as output:
                                                shutil.copyfileobj(source, output, block); output.flush(); os.fsync(output.fileno())
                                            os.utime(dest, (item.mtime, item.mtime))
                                else: raise ValueError('Loại dữ liệu không được hỗ trợ.')
                            submit()
                            # Drain past TAR EOF, then verify the second GCM tag and hash.
                            while reader.read(block): pass
                            if not decrypted.done or decrypted.hash.digest() != expected:
                                raise RuntimeError('Tệp mã hóa thay đổi trong lúc mở khóa.')
                            restores.finish()
                            for d, m in reversed(dirs): os.utime(d, (m,m))
        try: remember()
        except Exception as e: report('Không lưu được mật khẩu cho lần sau: '+str(e))
        if stage_stat is None or reparse(stage.lstat()) or not os.path.samestat(stage_stat,stage.lstat()):
            raise RuntimeError('Vùng khôi phục đã thay đổi; giữ tệp .lock.')
        if exists(folder): raise FileExistsError(str(folder))
        publication_attempted = True
        if stage_handle is not None:
            rename_held_directory(stage_handle,folder)
        else: move_new(stage,folder)
        verify_published_directory(folder,stage_stat,stage_handle)
        published = True
        if stage_handle is not None:
            win_file_api().CloseHandle(stage_handle); stage_handle=None
        if protection is not None: protection.delete_verified(archive, report)
        else: archive.unlink()
        report('Đã mở khóa thư mục.')
    finally:
        try:
            if not published and not publication_attempted and stage_stat is not None and exists(stage):
                if reparse(stage.lstat()) or not os.path.samestat(stage_stat, stage.lstat()):
                    raise RuntimeError('Vùng khôi phục đã thay đổi; không tự xóa. Xem '+str(journal))
                if stage_handle is None: cleanup_tree(stage)
                else:
                    # Root stays pinned; delete only children within the private stage.
                    # Never recurse into a reparse point, even on an error path.
                    for child in stage.rglob('*'):
                        if reparse(child.lstat()): raise RuntimeError('Vùng tạm có liên kết; giữ nguyên để kiểm tra.')
                    for child in stage.iterdir():
                        if child.is_dir(): cleanup_tree(child)
                        else: child.unlink()
                    mark_delete(win_file_api(),stage_handle)
        finally:
            if stage_handle is not None: win_file_api().CloseHandle(stage_handle)
            # A failed creation/cleanup may leave an object; preserve the journal.
            if not exists(stage) and (published or not publication_attempted): journal.unlink()


def find_chrome(text):
    if text.strip():
        p = Path(text.strip().strip('"')).absolute()
        if not p.is_file() or p.name.lower() != 'chrome.exe': raise ValueError('Hãy chọn đúng chrome.exe.')
        return str(p)
    for env in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA'):
        if os.getenv(env):
            p = Path(os.environ[env]) / 'Google/Chrome/Application/chrome.exe'
            if p.is_file(): return str(p)
    raise ValueError('Không tìm thấy Chrome. Hãy chọn chrome.exe thủ công.')



@contextmanager
def trusted_chrome(exe):
    if os.name != 'nt': raise RuntimeError('Chỉ xác minh Chrome trên Windows.')
    p=Path(exe).absolute()
    for part in (p,*p.parents):
        if reparse(part.lstat()): raise ValueError('Không chạy Chrome qua liên kết/junction.')
    k=win_file_api(); h=k.CreateFileW(str(p),0x80000000,1,None,3,0x00200000,None)
    if h==ctypes.c_void_p(-1).value: raise ctypes.WinError(ctypes.get_last_error())
    try:
        info=WinArchiveProtection.Info()
        if not k.GetFileInformationByHandle(h,ctypes.byref(info)) or info.attrs & (0x400|0x10):
            raise ValueError('Tệp Chrome không hợp lệ.')
        k.GetSystemDirectoryW.argtypes=[wintypes.LPWSTR,wintypes.UINT]; k.GetSystemDirectoryW.restype=wintypes.UINT
        buf=ctypes.create_unicode_buffer(32768); n=k.GetSystemDirectoryW(buf,len(buf))
        if not 0<n<len(buf): raise RuntimeError('Không xác định được thư mục hệ thống Windows.')
        ps=Path(buf.value)/'WindowsPowerShell/v1.0/powershell.exe'
        env=os.environ.copy(); env['FILELOCK_CHROME_VERIFY']=str(p)
        command="$ErrorActionPreference='Stop'; $s=Get-AuthenticodeSignature -LiteralPath $env:FILELOCK_CHROME_VERIFY; if ($s.Status -eq 'Valid' -and $s.SignerCertificate -and $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -eq 'Google LLC') { exit 0 }; exit 1"
        result=subprocess.run([str(ps),'-NoLogo','-NoProfile','-NonInteractive','-Command',command],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60,creationflags=0x08000000)
        if result.returncode: raise ValueError('Không xác minh được chữ ký Authenticode hợp lệ của Google LLC. Không tự chạy Chrome.')
        yield str(p)
    finally: k.CloseHandle(h)


def chrome_args(exe, profile):
    p = Path(profile.strip().strip('"'))
    if not profile.strip() or not p.is_dir(): raise ValueError('Chọn thư mục Chrome Profile đã mở khóa.')
    for parent in (p, *p.parents):
        if exists(Path(str(parent)+SUFFIX)) or exists(Path(str(parent)+RECOVERY)):
            raise ValueError('Chrome Profile nằm trong thư mục đã khóa hoặc đang cần phục hồi.')
    if (p / 'Preferences').is_file() and (p.parent / 'Local State').is_file():
        return [exe, '--user-data-dir='+str(p.parent.resolve()), '--profile-directory='+p.name]
    if (p / 'Preferences').is_file(): raise ValueError('Hãy chọn thư mục gốc chứa hồ sơ Chrome, không chỉ thư mục profile riêng lẻ.')
    return [exe, '--user-data-dir='+str(p.resolve())]


# Explicit Chromium cache allowlist. Never recurse through the profile looking
# for names containing "cache": Service Worker/CacheStorage, databases, extension
# storage and other site data can be user data (including offline content).
PROFILE_CACHES = ('Cache', 'Code Cache', 'GPUCache', 'Media Cache',
                  'DawnGraphiteCache', 'DawnWebGPUCache')
ROOT_CACHES = ('ShaderCache', 'GrShaderCache', 'GraphiteDawnCache',
               'GPUPersistentCache/GPUCache', 'GPUPersistentCache/DawnGraphiteCache',
               'GPUPersistentCache/DawnWebGPUCache')


def cache_path_stat(path):
    # Check every path component, including the selected root's ancestors.
    # Do not traverse a junction, symbolic link or other reparse point.
    for component in reversed((path, *path.parents)):
        st = component.lstat()
        if reparse(st):
            raise ValueError(f'Không dọn qua liên kết/junction: {component}')
    return st


def cache_marker(path):
    try: st = cache_path_stat(path)
    except FileNotFoundError: return False
    if not stat.S_ISREG(st.st_mode): return False
    try:
        with path.open('r', encoding='utf-8') as f: return isinstance(json.load(f), dict)
    except (ValueError, UnicodeError): return False


def cache_scope(text):
    raw = text.strip().strip('"')
    if not raw or not Path(raw).is_absolute() or raw.lower().endswith((SUFFIX, RECOVERY)):
        raise ValueError('Chọn đúng thư mục Chrome Profile đã mở khóa.')
    root, _, _ = paths(raw)
    if not stat.S_ISDIR(cache_path_stat(root).st_mode):
        raise ValueError('Chọn đúng thư mục Chrome Profile đã mở khóa.')
    for parent in (root, *root.parents):
        if exists(Path(str(parent)+SUFFIX)) or exists(Path(str(parent)+RECOVERY)):
            raise ValueError('Chrome Profile đang khóa hoặc có bản phục hồi. Không dọn cache.')
    if cache_marker(root / 'Local State'):
        profiles = []
        with os.scandir(root) as entries:
            for entry in entries:
                name = entry.name
                if name not in ('Default', 'Guest Profile', 'System Profile') and not (
                        name.startswith('Profile ') and name[8:].isascii() and name[8:].isdigit()):
                    continue
                if entry.is_dir(follow_symlinks=False) and not reparse(entry.stat(follow_symlinks=False)):
                    child = root / name
                    if cache_marker(child / 'Preferences'): profiles.append(child)
        if not profiles:
            raise ValueError('Không tìm thấy hồ sơ Chrome hợp lệ trong thư mục đã chọn.')
        return root, sorted(profiles), True
    if cache_marker(root / 'Preferences') and cache_marker(root.parent / 'Local State'):
        return root, [root], False
    raise ValueError('Không nhận diện được thư mục dữ liệu Chrome. Hãy chọn thư mục có Local State hoặc một hồ sơ có Preferences.')


def cache_targets(scope):
    root, profiles, shared = scope
    candidates = [p / name for p in profiles for name in PROFILE_CACHES]
    if shared: candidates.extend(root / name for name in ROOT_CACHES)
    return candidates


# Cache cleanup must distinguish independent Chrome user-data roots, not merely
# --profile-directory names (several profiles share one browser process).
class ChromeProcessEntry(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.c_size_t),
                ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
                ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', wintypes.LONG),
                ('dwFlags', wintypes.DWORD), ('szExeFile', wintypes.WCHAR * 260)]


class ProcessUnicodeString(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ushort), ('maximum', ctypes.c_ushort), ('buffer', ctypes.c_void_p)]


@lru_cache(maxsize=1)
def cache_process_api():
    k = conflict_kernel_api()
    shell = ctypes.WinDLL('shell32', use_last_error=True)
    adv = ctypes.WinDLL('advapi32', use_last_error=True)
    nt = ctypes.WinDLL('ntdll')
    ole = ctypes.WinDLL('ole32')
    P = ctypes.POINTER; D = wintypes.DWORD; H = wintypes.HANDLE
    signatures = [
        (k, 'CreateToolhelp32Snapshot', [D, D], H),
        (k, 'Process32FirstW', [H, P(ChromeProcessEntry)], wintypes.BOOL),
        (k, 'Process32NextW', [H, P(ChromeProcessEntry)], wintypes.BOOL),
        (k, 'GetCurrentProcess', [], H),
        (k, 'LocalFree', [ctypes.c_void_p], ctypes.c_void_p),
        (adv, 'OpenProcessToken', [H, D, P(H)], wintypes.BOOL),
        (adv, 'GetTokenInformation', [H, ctypes.c_int, ctypes.c_void_p, D, P(D)], wintypes.BOOL),
        (adv, 'EqualSid', [ctypes.c_void_p, ctypes.c_void_p], wintypes.BOOL),
        (nt, 'NtQueryInformationProcess', [H, ctypes.c_int, ctypes.c_void_p, D, P(D)], ctypes.c_long),
        (shell, 'CommandLineToArgvW', [wintypes.LPCWSTR, P(ctypes.c_int)], P(wintypes.LPWSTR)),
        (shell, 'SHGetKnownFolderPath', [ctypes.c_void_p, D, H, P(ctypes.c_void_p)], ctypes.c_long),
        (ole, 'CoTaskMemFree', [ctypes.c_void_p], None),
    ]
    for dll, name, args, result in signatures:
        fn = getattr(dll, name); fn.argtypes = args; fn.restype = result
    return k, shell, adv, nt, ole


def cache_token_user(handle, k, adv):
    token = wintypes.HANDLE()
    if not adv.OpenProcessToken(handle, 8, ctypes.byref(token)): raise ctypes.WinError(ctypes.get_last_error())
    try:
        needed = wintypes.DWORD()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if not 0 < needed.value <= 65536: raise RuntimeError('Không đọc được tài khoản tiến trình.')
        buf = ctypes.create_string_buffer(needed.value)
        if not adv.GetTokenInformation(token, 1, buf, len(buf), ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is PSID.
        sid = ctypes.c_void_p.from_buffer(buf).value
        if not sid or not ctypes.addressof(buf) <= sid < ctypes.addressof(buf)+len(buf):
            raise RuntimeError('SID tiến trình không hợp lệ.')
        return buf, sid  # keep buffer alive while comparing
    finally: k.CloseHandle(token)


def cache_command_line(handle, nt, shell, k):
    # ProcessCommandLineInformation (60), queried dynamically; unsupported or
    # denied access is UNKNOWN, never interpreted as the default profile.
    needed = wintypes.DWORD()
    nt.NtQueryInformationProcess(handle, 60, None, 0, ctypes.byref(needed))
    if not ctypes.sizeof(ProcessUnicodeString) <= needed.value <= 256*1024:
        raise RuntimeError('Không đọc được tham số Chrome.')
    buf = ctypes.create_string_buffer(needed.value)
    status = nt.NtQueryInformationProcess(handle, 60, buf, len(buf), ctypes.byref(needed))
    if status != 0: raise RuntimeError('Không đọc được tham số Chrome.')
    info = ProcessUnicodeString.from_buffer(buf); start = ctypes.addressof(buf)
    if (not info.buffer or not info.length or info.length % 2 or info.length > info.maximum
            or info.buffer < start or info.buffer + info.length > start + len(buf)):
        raise RuntimeError('Tham số Chrome không hợp lệ.')
    command = ctypes.wstring_at(info.buffer, info.length//2)
    if '\x00' in command: raise RuntimeError('Tham số Chrome không hợp lệ.')
    count = ctypes.c_int(); argv = shell.CommandLineToArgvW(command, ctypes.byref(count))
    if not argv: raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not 0 < count.value <= 32768: raise RuntimeError('Tham số Chrome không hợp lệ.')
        return tuple(argv[i] for i in range(count.value))
    finally: k.LocalFree(ctypes.cast(argv, ctypes.c_void_p))


def chrome_process_records():
    if os.name != 'nt': return {}
    k, shell, adv, nt, _ = cache_process_api()
    h = k.CreateToolhelp32Snapshot(2, 0)
    if h == ctypes.c_void_p(-1).value or not h: raise ctypes.WinError(ctypes.get_last_error())
    raw = []
    try:
        row = ChromeProcessEntry(); row.dwSize = ctypes.sizeof(row)
        if not k.Process32FirstW(h, ctypes.byref(row)): raise ctypes.WinError(ctypes.get_last_error())
        while True:
            if row.szExeFile.casefold() == 'chrome.exe': raw.append((row.th32ProcessID, row.th32ParentProcessID))
            if not k.Process32NextW(h, ctypes.byref(row)):
                err = ctypes.get_last_error()
                if err != 18: raise ctypes.WinError(err)
                break
    finally: k.CloseHandle(h)
    if not raw: return {}
    current_user = cache_token_user(k.GetCurrentProcess(), k, adv)
    current_session = wintypes.DWORD()
    if not k.ProcessIdToSessionId(os.getpid(), ctypes.byref(current_session)):
        raise ctypes.WinError(ctypes.get_last_error())
    records = {}
    for pid, parent in raw:
        record = {'pid':pid, 'parent':parent, 'identity':None, 'image':None, 'args':None, 'same_user':False, 'same_session':False}
        records[pid] = record
        handle = k.OpenProcess(0x1000, False, pid)
        if not handle:
            # A snapshot entry may have exited; conservatively keep it UNKNOWN.
            continue
        try:
            times = [wintypes.FILETIME() for _ in range(4)]
            if not k.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)): continue
            record['identity'] = (pid, times[0].dwHighDateTime, times[0].dwLowDateTime)
            buf = ctypes.create_unicode_buffer(32768); n = wintypes.DWORD(len(buf))
            if not k.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(n)): continue
            if Path(buf.value).name.casefold() != 'chrome.exe': continue
            record['image'] = buf.value
            token_user = cache_token_user(handle, k, adv)
            record['same_user'] = bool(adv.EqualSid(current_user[1], token_user[1]))
            session = wintypes.DWORD()
            record['same_session'] = bool(k.ProcessIdToSessionId(pid, ctypes.byref(session)) and session.value == current_session.value)
            if record['same_user']: record['args'] = cache_command_line(handle, nt, shell, k)
        except (OSError, RuntimeError, ValueError):
            # Never log command lines; URLs or other sensitive values may be present.
            pass
        finally: k.CloseHandle(handle)
    return records


def cache_chrome_policy_present():
    # UserDataDir and DiskCacheDir policies can override command-line switches.
    # Unknown registry access/policy is handled conservatively, not guessed.
    import winreg
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            for key in (r'SOFTWARE\Policies\Google\Chrome', r'SOFTWARE\Policies\Chromium',
                        r'SOFTWARE\Policies\Google\Chrome\Recommended', r'SOFTWARE\Policies\Chromium\Recommended'):
                try:
                    with winreg.OpenKey(hive, key, 0, winreg.KEY_QUERY_VALUE | view) as h:
                        for name in ('UserDataDir', 'DiskCacheDir'):
                            try: winreg.QueryValueEx(h, name); return True
                            except FileNotFoundError: pass
                except FileNotFoundError: pass
                except OSError: return True
    return False


def cache_local_appdata():
    import uuid
    _, shell, _, _, ole = cache_process_api()
    guid = (ctypes.c_ubyte*16).from_buffer_copy(uuid.UUID('F1B32785-6FBA-4FCF-9D55-7B8E7F157091').bytes_le)
    p = ctypes.c_void_p()
    status = shell.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(p))
    try:
        if status != 0 or not p.value: raise RuntimeError('Không xác định được LocalAppData.')
        return Path(ctypes.wstring_at(p.value))
    finally:
        if p.value: ole.CoTaskMemFree(p)


def cache_switches(args):
    # Chromium switch values use =; duplicate or ambiguous switches are rejected.
    switches = {}; relevant = {'type', 'user-data-dir', 'disk-cache-dir'}
    for arg in args[1:]:
        if arg == '--': break
        prefix = 2 if arg.startswith('--') else 1 if arg.startswith(('-', '/')) else 0
        if not prefix: continue
        name, sep, val = arg[prefix:].partition('='); name = name.casefold()
        if name not in relevant: continue
        if name in switches or not sep or not val: raise ValueError('Tham số Chrome không rõ ràng.')
        switches[name] = val
    return switches


def cache_default_root(image, local):
    if local is None: raise ValueError('Không xác định được LocalAppData.')
    # Only recognize standard branded install layouts. Portable/unknown builds
    # without explicit --user-data-dir must not be assumed to use a default.
    parts = tuple(p.casefold() for p in Path(image).parts)
    for channel in ('Chrome', 'Chrome Beta', 'Chrome Dev', 'Chrome SxS'):
        if parts[-4:] == ('google', channel.casefold(), 'application', 'chrome.exe'):
            return local / 'Google' / channel / 'User Data'
    if parts[-3:] == ('chromium', 'application', 'chrome.exe'):
        return local / 'Chromium' / 'User Data'
    raise ValueError('Không xác định được thư mục mặc định của Chrome.')


def cache_canonical(path):
    p = Path(path)
    if not p.is_absolute(): raise ValueError('Đường dẫn Chrome không tuyệt đối.')
    p = p.resolve(strict=True)
    if not p.is_dir(): raise ValueError('Đường dẫn Chrome không phải thư mục.')
    return p


def cache_roots_overlap(a, b):
    # Resolve aliases and also compare filesystem identity through ancestors
    # (e.g. alternate drive mappings). Any failure is UNKNOWN upstream.
    a, b = cache_canonical(a), cache_canonical(b)
    if contained(a,b) or contained(b,a): return True
    return any(os.path.samefile(a,p) for p in (b,*b.parents)) or any(os.path.samefile(b,p) for p in (a,*a.parents))


def classify_cache_processes(records, root, local=None, policy=False):
    """Return active, unknown, independent and browser-root identities.

    A child inherits the validated browser's data/cache roots; PID reuse and
    missing parents are not trusted. A child-specific override must also be safe.
    """
    memo = {}
    def locations(pid, trail=()):
        if pid in memo: return memo[pid]
        r = records[pid]
        if (pid in trail or not r['same_user'] or not r['identity'] or not r['image'] or not r['args'] or policy):
            raise ValueError('Không đủ thông tin tiến trình.')
        sw = cache_switches(r['args'])
        if 'type' in sw:
            parent = records.get(r['parent'])
            if not parent or not parent['identity'] or parent['identity'][1:] >= r['identity'][1:]:
                raise ValueError('Không xác minh được tiến trình Chrome cha.')
            roots, browser = locations(parent['pid'], trail+(pid,))
            roots = list(roots)
            if 'user-data-dir' in sw: roots.append(cache_canonical(sw['user-data-dir']))
            if 'disk-cache-dir' in sw: roots.append(cache_canonical(sw['disk-cache-dir']))
        else:
            roots = [cache_canonical(sw['user-data-dir'] if 'user-data-dir' in sw else cache_default_root(r['image'],local))]
            if 'disk-cache-dir' in sw: roots.append(cache_canonical(sw['disk-cache-dir']))
            browser = r['identity']
        memo[pid] = (tuple(roots), browser)
        return memo[pid]
    active, unknown, independent, browsers = [], [], [], set()
    for pid,r in records.items():
        try:
            roots, browser = locations(pid)
            if any(cache_roots_overlap(root,p) for p in roots):
                active.append(r); browsers.add(browser)
            else: independent.append(r)
        except (OSError, ValueError, RuntimeError, KeyError, RecursionError): unknown.append(r)
    return active, unknown, independent, browsers


def cache_process_state(scope):
    if os.name != 'nt': return [], [], [], set()
    root, _, shared = scope
    records = chrome_process_records()
    if not records: return [], [], [], set()
    policy = cache_chrome_policy_present()
    try: local = cache_local_appdata()
    except (OSError, RuntimeError, ValueError): local = None
    return classify_cache_processes(records, root if shared else root.parent, local, policy)


def ensure_chrome_closed(scope):
    active, unknown, _, _ = cache_process_state(scope)
    if active or unknown:
        raise ValueError('Chrome đang sử dụng thư mục dữ liệu này hoặc chưa xác minh được tiến trình. Hãy thoát Chrome liên quan rồi dọn cache lại.')


def cache_shutdown_rows(browsers):
    # Query Restart Manager for only the identified browser identities, not
    # unrelated Chrome instances or arbitrary users of a cache file.
    if not browsers: return []
    rows = []
    for pid, hi, lo in sorted(browsers):
        row = RMProcessInfo(); row.process.pid = pid
        row.process.started.dwHighDateTime = hi; row.process.started.dwLowDateTime = lo
        rows.append(row)
    with RestartSession() as rm:
        rm.register_processes(rows); current, reason = rm.list()
        if reason or not current or {process_identity(row) for row in current} != set(browsers): return []
        if not all(verified_chrome(row) for row in current): return []
        return current


def prepare_cache_processes(scope, report, ask):
    active, unknown, independent, browsers = cache_process_state(scope)
    if not active and not unknown:
        if independent: report('Chrome đang chạy với thư mục dữ liệu độc lập; cho phép dọn cache đã chọn.')
        return
    # Brief retry handles Chrome that is just exiting. Only prompt when needed.
    for delay in (.15,.4):
        time.sleep(delay)
        active, unknown, independent, browsers = cache_process_state(scope)
        if not active and not unknown: return
    if ask is None: ensure_chrome_closed(scope); return
    rows = []
    if active and not unknown and all(r['same_session'] for r in active):
        try: rows = cache_shutdown_rows(browsers)
        except Exception: pass
    if rows:
        msg = ('Chrome đang sử dụng thư mục dữ liệu cần dọn. Hãy lưu công việc và tải xuống trước khi đóng. '
               'Mọi cửa sổ dùng chung thư mục User Data có thể đóng; Chrome dùng thư mục độc lập không bị yêu cầu đóng.\n\n'
               'Cho phép Windows yêu cầu Chrome đóng bình thường?')
        if not ask('Chrome đang sử dụng dữ liệu',msg,'ĐÓNG CHROME'): raise LockCancelled()
        # Revalidate scope and process identities after consent. Never close a
        # newly appearing or newly ambiguous process under stale approval.
        active_now, unknown_now, _, current = cache_process_state(scope)
        if active_now and not unknown_now and current == browsers and all(r['same_session'] for r in active_now):
            try:
                if not request_chrome_shutdown(rows): report('Không thể yêu cầu Chrome đóng an toàn; hãy thoát thủ công.')
            except Exception: report('Windows chưa thể đóng Chrome an toàn; hãy thoát thủ công.')
    else:
        msg = ('Chrome đang sử dụng thư mục này hoặc FileLock chưa xác minh được thư mục của một số tiến trình. '
               'Hãy thoát Chrome liên quan bằng menu Thoát (kể cả chạy ngầm), rồi chọn THỬ LẠI. '
               'FileLock không tự đóng tiến trình chưa xác định.')
        if not ask('Chưa thể dọn cache',msg,'THỬ LẠI'): raise LockCancelled()
    for delay in (0,.2,.4,.8,1.,1.):
        if delay: time.sleep(delay)
        active, unknown, _, _ = cache_process_state(scope)
        if not active and not unknown: return
    ensure_chrome_closed(scope)


def cache_probe_scope(scope):
    if os.name != 'nt': return
    root, profiles, shared = scope
    base = root if shared else root.parent
    candidates = [base / 'lockfile', base / 'Local State']
    for profile in profiles:
        candidates.extend(profile / name for name in ('Preferences', 'History',
            'Network/Cookies', 'Cache/Cache_Data/data_0', 'Cache/Cache_Data/index'))
    for path in candidates:
        try: st = cache_path_stat(path)
        except FileNotFoundError: continue
        if not stat.S_ISREG(st.st_mode): raise ValueError(f'Tệp kiểm tra Chrome không hợp lệ: {path}')
        try: probe_source(path)
        except OSError as e:
            if not access_conflict(e): raise
            # A file probe alone cannot prove which Chrome user-data root is in
            # use. Never shut down an unclassified process on this evidence.
            raise ValueError(f'Không thể truy cập an toàn: {path.name}. Hãy thoát ứng dụng đang sử dụng tệp hoặc kiểm tra quyền truy cập, rồi dọn lại.') from e


def cache_tree_plan(target):
    # Preflight the whole allowed cache before removing any entry. Never follow
    # links, delete special files or chmod a file to bypass access restrictions.
    st = cache_path_stat(target)
    if not stat.S_ISDIR(st.st_mode): raise ValueError(f'Cache không phải thư mục: {target}')
    plan = []
    def visit(path, original):
        if not os.path.samestat(original, cache_path_stat(path)):
            raise OSError(f'Cache đã thay đổi: {path}')
        with os.scandir(path) as entries:
            for entry in entries:
                child = path / entry.name
                # Use fresh lstat identity consistently; Windows DirEntry.stat
                # may report zero st_dev/st_ino. Keep all safety checks.
                info = cache_path_stat(child)
                if reparse(info): raise ValueError(f'Cache chứa liên kết/junction: {child}')
                if stat.S_ISDIR(info.st_mode): visit(child, info)
                elif stat.S_ISREG(info.st_mode): plan.append((child, info, False))
                else: raise ValueError(f'Cache chứa tệp đặc biệt: {child}')
        plan.append((path, original, True))
    visit(target, st)
    return plan


def clean_chrome_cache(text, report, expected_scope=None, ask=None):
    scope = cache_scope(text)
    if expected_scope is not None and scope != expected_scope:
        raise ValueError('Phạm vi Chrome Profile đã thay đổi. Hãy xác nhận lại.')
    prepare_cache_processes(scope, report, ask)
    if cache_scope(text) != scope: raise ValueError('Phạm vi Chrome Profile đã thay đổi. Dừng dọn cache.')
    cache_probe_scope(scope)
    files = size = cleaned = 0
    skipped = []
    for target in cache_targets(scope):
        ensure_chrome_closed(scope)
        # Recheck state and scope; no cleanup in a .lock/recovery transition.
        if cache_scope(text) != scope: raise ValueError('Phạm vi Chrome Profile đã thay đổi. Dừng dọn cache.')
        try: plan = cache_tree_plan(target)
        except FileNotFoundError:
            if not exists(target): continue
            skipped.append(str(target)); report('Bỏ qua cache đã thay đổi: '+str(target)); continue
        except (OSError, ValueError) as e:
            skipped.append(str(target)); report('Không dọn cache: '+str(e)); continue
        ensure_chrome_closed(scope)
        try:
            for i, (path, original, directory) in enumerate(plan):
                if i and i % 128 == 0:
                    ensure_chrome_closed(scope)
                    if cache_scope(text) != scope: raise ValueError('Phạm vi Chrome Profile đã thay đổi. Dừng dọn cache.')
                current = cache_path_stat(path)
                if not os.path.samestat(original, current) or stat.S_IFMT(current.st_mode) != stat.S_IFMT(original.st_mode):
                    raise OSError(f'Cache đã thay đổi: {path}')
                if directory: path.rmdir()
                else:
                    if (original.st_size, original.st_mtime_ns) != (current.st_size, current.st_mtime_ns):
                        raise OSError(f'Cache đã thay đổi: {path}')
                    path.unlink(); files += 1; size += current.st_size
            cleaned += 1
        except OSError as e:
            skipped.append(str(target)); report('Dọn cache chưa hoàn tất: '+str(e))
    return files, size, cleaned, skipped


def blend_color(start, end, amount):
    """Mix palette colors without adding any imaging dependency."""
    first = tuple(int(start[i:i + 2], 16) for i in (1, 3, 5))
    last = tuple(int(end[i:i + 2], 16) for i in (1, 3, 5))
    return "#" + "".join(f"{round(a + (b - a) * amount):02x}"
                         for a, b in zip(first, last))


def gradient_image(master, width, height, start, end):
    """Create a smooth horizontal gradient with Tk's built-in PPM reader."""
    width, height = max(1, width), max(1, height)
    row = b"".join(bytes.fromhex(blend_color(start, end, x / max(1, width - 1))[1:])
                   for x in range(width))
    data = f"P6\n{width} {height}\n255\n".encode("ascii") + row * height
    return tk.PhotoImage(master=master, data=data, format="PPM")


def vertical_gradient_image(master, width, height, start, end):
    """Opaque gradient image, one Canvas item instead of nested HWNDs."""
    width, height = max(1, int(width)), max(1, int(height))
    a = tuple(int(start[i:i+2], 16) for i in (1,3,5))
    b = tuple(int(end[i:i+2], 16) for i in (1,3,5))
    rows = []
    for y in range(height):
        t = y / max(1, height - 1)
        pixel = bytes(round(x+(z-x)*t) for x,z in zip(a,b))
        rows.append(pixel * width)
    return tk.PhotoImage(master=master,
                         data=f"P6\n{width} {height}\n255\n".encode('ascii') + b''.join(rows),
                         format='PPM')


class CanvasLabel:
    """Lightweight text control with the configure() API used by disk workers."""
    def __init__(self, canvas, text, *, fg, font, anchor='nw', width=None, justify='left'):
        self.canvas = canvas
        self.item = canvas.create_text(0, 0, text=text, fill=fg, font=font,
                                       anchor=anchor, width=width, justify=justify,
                                       tags=('content', 'canvas-label'))

    def move(self, x, y, width=None):
        self.canvas.coords(self.item, x, y)
        if width is not None:
            self.canvas.itemconfigure(self.item, width=max(20, int(width)))

    def configure(self, **kwargs):
        options = {}
        if 'text' in kwargs:
            options['text'] = kwargs['text']
        if 'fg' in kwargs:
            options['fill'] = kwargs['fg']
        if options:
            self.canvas.itemconfigure(self.item, **options)

    config = configure

    def cget(self, key):
        return self.canvas.itemcget(self.item, {'fg':'fill'}.get(key, key))


class GradientText:
    """Simple horizontal gradient title made from per-character Canvas text."""
    def __init__(self, canvas, text, *, colors, font, anchor='nw'):
        self.canvas = canvas
        self.text = text
        self.colors = colors
        self.font_spec = font
        self.anchor = anchor
        self.font = tkfont.Font(canvas, font=font)
        self.items = []
        self._build()

    def _hex_to_rgb(self, value):
        value = value.lstrip('#')
        return tuple(int(value[i:i+2], 16) for i in (0, 2, 4))

    def _rgb_to_hex(self, rgb):
        return '#%02x%02x%02x' % tuple(max(0, min(255, int(v))) for v in rgb)

    def _blend(self, c1, c2, t):
        a = self._hex_to_rgb(c1)
        b = self._hex_to_rgb(c2)
        return self._rgb_to_hex(tuple(a[i] + (b[i] - a[i]) * t for i in range(3)))

    def _palette(self, n):
        if n <= 1:
            return [self.colors[-1]]
        if len(self.colors) == 1:
            return [self.colors[0]] * n
        result = []
        segments = len(self.colors) - 1
        for i in range(n):
            t = i / (n - 1)
            pos = min(segments - 1e-9, t * segments)
            idx = int(pos)
            local_t = pos - idx
            result.append(self._blend(self.colors[idx], self.colors[idx + 1], local_t))
        return result

    def _build(self):
        for item in self.items:
            self.canvas.delete(item)
        self.items.clear()
        palette = self._palette(len(self.text))
        for ch, color in zip(self.text, palette):
            item = self.canvas.create_text(0, 0, text=ch, fill=color, font=self.font_spec,
                                           anchor=self.anchor, tags=('content', 'gradient-title'))
            self.items.append(item)

    def move(self, x, y, width=None):
        dx = 0
        for item, ch in zip(self.items, self.text):
            self.canvas.coords(item, x + dx, y)
            dx += self.font.measure(ch)

    def configure(self, **kwargs):
        if 'text' in kwargs and kwargs['text'] != self.text:
            self.text = kwargs['text']
            self._build()

    config = configure



class CanvasButton:
    """Draw a button on the shared Canvas; no extra Win32 child window."""
    _counter = 0
    def __init__(self, canvas, text, command, *, bg, fg=None, hover=None, height=36):
        CanvasButton._counter += 1
        self.canvas = canvas
        self.tag = f'canvas-btn-{CanvasButton._counter}'
        self.text = text
        self.command = command
        self.base = bg
        self.hover = hover or bg
        self.fg = fg or COL['bg']
        self.height = height
        self.state = 'normal'
        self.over = False
        self._position = None
        self._images = {}
        self.backdrop = canvas.create_image(0, 0, anchor='nw', tags=('content',self.tag))
        self.title = canvas.create_text(0,0,text=text,
                   fill=self.fg, font=('Segoe UI',10,'bold'), anchor='center',
                   tags=('content',self.tag))
        canvas.tag_bind(self.tag,'<Enter>', self._enter)
        canvas.tag_bind(self.tag,'<Leave>', self._leave)
        canvas.tag_bind(self.tag,'<Button-1>', self._click)

    def _enter(self, _event):
        self.over = True
        if self.state != 'disabled':
            self.canvas.configure(cursor='hand2')
        self._render()

    def _leave(self, _event):
        self.over = False
        self.canvas.configure(cursor='')
        self._render()

    def _click(self, _event):
        self.invoke()

    def invoke(self):
        if self.state == 'normal':
            self.command()

    def move(self, x, y, w, h=None):
        h = h or self.height
        position = (int(x), int(y), max(1,int(w)), max(1,int(h)))
        if position == self._position:
            return
        self._position = position
        self.canvas.coords(self.backdrop, position[0], position[1])
        self.canvas.coords(self.title, position[0]+position[2]/2, position[1]+position[3]/2)
        self._render()

    def configure(self, **kwargs):
        if 'state' in kwargs:
            self.state = str(kwargs['state'])
        if 'text' in kwargs:
            self.text = kwargs['text']
            self.canvas.itemconfigure(self.title, text=self.text)
        self._render()

    config = configure

    def enable(self, value):
        state = 'normal' if value else 'disabled'
        if self.state != state:
            self.configure(state=state)

    def cget(self, key):
        return {'state':self.state,'text':self.text}.get(key)

    def _render(self):
        if not self._position:
            return
        _,_,w,h = self._position
        disabled = self.state == 'disabled'
        color = self.hover if self.over and not disabled else self.base
        if disabled:
            color = blend_color(COL['raised'],self.base,0.15)
        start = blend_color(color,COL['white'],0.07)
        end = blend_color(color,COL['bg'],0.15)
        key=(w,h,start,end)
        image=self._images.get(key)
        if image is None:
            image=gradient_image(self.canvas,w,h,start,end)
            # Bound cache: normal, hover and disabled for each geometry.
            if len(self._images) >= 6:
                self._images.clear()
            self._images[key] = image
        self.canvas.itemconfigure(self.backdrop, image=image)
        self.canvas.itemconfigure(self.title, fill=COL['muted'] if disabled else self.fg)



class PasswordDialog:
    """Themed modal password dialog rendered on a Canvas."""
    def __init__(self, master, *, title, message, confirm=False, min_length=0):
        self.master = master
        self.confirm = confirm
        self.min_length = min_length
        self.result = None
        self.showing = False
        self.win = tk.Toplevel(master)
        self.win.withdraw()
        self.win.title(APP)
        self.win.transient(master)
        self.win.resizable(False, False)
        self.win.configure(bg=COL['bg'])
        self.win.protocol('WM_DELETE_WINDOW', self.cancel)
        width = 456
        height = 268 if confirm else 220
        self.win.geometry(f'{width}x{height}')
        self.canvas = tk.Canvas(self.win, width=width, height=height, highlightthickness=0, bd=0, bg=COL['bg'])
        self.canvas.pack(fill='both', expand=True)
        self.bg = vertical_gradient_image(self.canvas, width, height, '#102033', '#09111D')
        self.canvas.create_image(0, 0, anchor='nw', image=self.bg)
        self.canvas.create_rectangle(8, 8, width-8, height-8, outline=COL['border'], width=1)
        self.canvas.create_rectangle(16, 16, width-16, height-16, outline='#355B85', width=1)
        self.canvas.create_text(28, 22, text=title, fill=COL['white'], font=('Segoe UI', 15, 'bold'), anchor='nw')
        self.canvas.create_text(28, 50, text=message, fill=COL['muted'], font=('Segoe UI', 9), anchor='nw', width=width-56)
        self.var1 = tk.StringVar()
        self.var2 = tk.StringVar()
        self.error = CanvasLabel(self.canvas, '', fg=COL['red'], font=('Segoe UI', 9), width=width-70)

        def make_entry(var):
            return tk.Entry(self.canvas, textvariable=var, bg=COL['field'], fg=COL['white'],
                            insertbackground=COL['white'], relief='flat', bd=0,
                            highlightthickness=1, highlightbackground=COL['border'],
                            highlightcolor=COL['accent'], font=('Segoe UI', 10), show='•')
        self.entry1 = make_entry(self.var1)
        self.entry2 = make_entry(self.var2)
        self.w_entry1 = self.canvas.create_window(28, 104, window=self.entry1, anchor='nw', width=width-124, height=38)
        self.btn_toggle = CanvasButton(self.canvas, 'HIỆN', self.toggle, bg=COL['raised'], fg=COL['white'], hover=COL['border'], height=38)
        self.btn_toggle.move(width-88, 104, 52, 38)
        y2 = 156
        if confirm:
            self.canvas.create_text(28, 82, text='Mật khẩu mới', fill=COL['soft'], font=('Segoe UI', 9), anchor='nw')
            self.canvas.create_text(28, 134, text='Nhập lại mật khẩu', fill=COL['soft'], font=('Segoe UI', 9), anchor='nw')
            self.canvas.coords(self.w_entry1, 28, 98)
            self.btn_toggle.move(width-88, 98, 52, 38)
            self.w_entry2 = self.canvas.create_window(28, 150, window=self.entry2, anchor='nw', width=width-124, height=38)
            y2 = 204
        else:
            self.canvas.create_text(28, 82, text='Mật khẩu', fill=COL['soft'], font=('Segoe UI', 9), anchor='nw')
            self.w_entry2 = None
        self.error.move(28, y2-2, width-56)
        self.btn_ok = CanvasButton(self.canvas, 'OK', self.submit, bg=COL['accent'], fg=COL['bg'], hover=COL['accent_hover'], height=38)
        self.btn_cancel = CanvasButton(self.canvas, 'HỦY', self.cancel, bg=COL['raised'], fg=COL['white'], hover=COL['border'], height=38)
        self.btn_ok.move(width-180, height-56, 70, 36)
        self.btn_cancel.move(width-98, height-56, 70, 36)
        self.entry1.bind('<Return>', lambda e: self.submit())
        self.entry2.bind('<Return>', lambda e: self.submit())
        self.win.bind('<Escape>', lambda e: self.cancel())

    def toggle(self):
        self.showing = not self.showing
        value = '' if self.showing else '•'
        self.entry1.configure(show=value)
        self.entry2.configure(show=value)
        self.btn_toggle.configure(text='ẨN' if self.showing else 'HIỆN')

    def set_error(self, text):
        self.error.configure(text=text)

    def submit(self):
        pw1 = self.var1.get()
        pw2 = self.var2.get()
        if not pw1:
            self.set_error('Hãy nhập mật khẩu.')
            self.entry1.focus_set()
            return
        if self.min_length and len(pw1) < self.min_length:
            self.set_error(f'Mật khẩu phải có ít nhất {self.min_length} ký tự.')
            self.entry1.focus_set()
            return
        if self.confirm and pw1 != pw2:
            self.set_error('Hai mật khẩu không khớp.')
            self.entry2.focus_set()
            return
        self.result = pw1
        self.win.destroy()

    def cancel(self):
        self.result = None
        self.win.destroy()

    def show(self):
        self.win.update_idletasks()
        parent = self.master
        try:
            px = parent.winfo_rootx(); py = parent.winfo_rooty(); pw = parent.winfo_width(); ph = parent.winfo_height()
            ww = self.win.winfo_width(); wh = self.win.winfo_height()
            x = max(px + (pw-ww)//2, 0); y = max(py + (ph-wh)//2, 0)
            self.win.geometry(f'+{x}+{y}')
        except Exception:
            pass
        self.win.deiconify()
        self.win.grab_set()
        self.entry1.focus_set()
        self.win.wait_window()
        return self.result


class ChangePasswordDialog:
    """Canvas dialog for old password, new password and confirmation."""
    def __init__(self, master):
        self.master = master; self.result = None; self.visible = False
        self.win = tk.Toplevel(master); self.win.withdraw(); self.win.title(APP)
        self.win.transient(master); self.win.resizable(False, False)
        self.win.protocol('WM_DELETE_WINDOW', self.cancel)
        self.width = 480
        cv = self.canvas = tk.Canvas(self.win, width=self.width, highlightthickness=0, bd=0, bg=COL['bg'])
        cv.pack(fill='both', expand=True)
        background = cv.create_image(0, 0, anchor='nw')
        border = cv.create_rectangle(0, 0, 1, 1, outline=COL['border'])
        cv.create_text(26, 24, text='ĐỔI MẬT KHẨU', fill=COL['white'], font=('Segoe UI', 15, 'bold'), anchor='nw')
        message = 'Mật khẩu mới sẽ được dùng cho lần khóa tiếp theo.'
        body = cv.create_text(26, 58, text=message, width=428, fill=COL['muted'], font=('Segoe UI', 10), anchor='nw')
        y = cv.bbox(body)[3] + 16
        self.vars = [tk.StringVar(master=self.win) for _ in range(3)]; self.entries = []
        for label, var in zip(('Mật khẩu hiện tại', 'Mật khẩu mới (ít nhất 8 ký tự)', 'Nhập lại mật khẩu mới'), self.vars):
            item = cv.create_text(26, y, text=label, fill=COL['soft'], font=('Segoe UI', 10), anchor='nw')
            y = cv.bbox(item)[3] + 6
            e = tk.Entry(cv, textvariable=var, bg=COL['field'], fg=COL['white'], insertbackground=COL['white'], relief='flat', bd=0, highlightthickness=1, highlightbackground=COL['border'], highlightcolor=COL['accent'], font=('Segoe UI', 10), show='•')
            cv.create_window(26, y, window=e, anchor='nw', width=428, height=36)
            self.entries.append(e); y += 48
        self.error = CanvasLabel(cv, '', fg=COL['red'], font=('Segoe UI', 9), width=428)
        self.error.move(26, y, 428)
        y += 43
        self.height = y + 62
        cv.configure(height=self.height); self.win.geometry(f'{self.width}x{self.height}')
        self.bg = vertical_gradient_image(cv, self.width, self.height, '#102033', '#09111D')
        cv.itemconfigure(background, image=self.bg); cv.coords(border, 8, 8, self.width-8, self.height-8)
        self.toggle_btn = CanvasButton(cv, 'HIỆN', self.toggle, bg=COL['raised'], fg=COL['white'], hover=COL['border']); self.toggle_btn.move(26,y,78)
        self.ok_btn = CanvasButton(cv, 'ĐỔI MẬT KHẨU', self.submit, bg=COL['accent'], fg=COL['bg'], hover=COL['accent_hover']); self.ok_btn.move(200,y,158)
        self.cancel_btn = CanvasButton(cv, 'HỦY', self.cancel, bg=COL['raised'], fg=COL['white'], hover=COL['border']); self.cancel_btn.move(368,y,86)
        self.win.bind('<Return>', lambda e: self.submit()); self.win.bind('<Escape>', lambda e: self.cancel())
    def toggle(self):
        self.visible = not self.visible
        for e in self.entries: e.configure(show='' if self.visible else '•')
        self.toggle_btn.configure(text='ẨN' if self.visible else 'HIỆN')
    def submit(self):
        old, new, confirm = (v.get() for v in self.vars)
        if not old: msg, i = 'Hãy nhập mật khẩu hiện tại.', 0
        elif len(new)<8: msg, i = 'Mật khẩu mới phải có ít nhất 8 ký tự.', 1
        elif old==new: msg, i = 'Mật khẩu mới phải khác mật khẩu hiện tại.', 1
        elif new!=confirm: msg, i = 'Hai mật khẩu mới không khớp.', 2
        else:
            self.result = (old, new); self.win.destroy(); return
        self.error.configure(text=msg); self.entries[i].focus_set()
    def cancel(self):
        self.result = None; self.win.destroy()
    def show(self):
        self.win.update_idletasks()
        x = self.master.winfo_rootx() + (self.master.winfo_width()-self.width)//2
        y = self.master.winfo_rooty() + (self.master.winfo_height()-self.height)//2
        self.win.geometry(f'{x:+d}{y:+d}'); self.win.deiconify(); self.win.wait_visibility()
        self.win.grab_set(); self.entries[0].focus_set(); self.win.wait_window(); return self.result


class ThemedMessageDialog:
    """Canvas-based modal alert or confirmation using the FileLock palette."""
    def __init__(self, master, *, title, message, tone='accent', button='OK', confirm=False):
        self.master = master
        self.confirm = confirm
        self.result = False
        self.win = tk.Toplevel(master)
        self.win.withdraw()
        self.win.title(APP)
        self.win.transient(master)
        self.win.resizable(False, False)
        self.win.configure(bg=COL['bg'])
        self.win.protocol('WM_DELETE_WINDOW', self.cancel)
        width = 470
        self.canvas = tk.Canvas(self.win, width=width, height=190, highlightthickness=0, bd=0, bg=COL['bg'], takefocus=True)
        self.canvas.pack(fill='both', expand=True)
        background = self.canvas.create_image(0, 0, anchor='nw')
        outer = self.canvas.create_rectangle(0, 0, 1, 1, outline=COL['border'], width=1)
        inner = self.canvas.create_rectangle(0, 0, 1, 1, outline='#355B85', width=1)
        self.canvas.create_text(72, 30, text=title, fill=COL['white'], font=('Segoe UI', 15, 'bold'), anchor='nw', width=width-100)
        tone_color = COL.get(tone, COL['accent'])
        self.canvas.create_oval(28, 34, 56, 62, fill=tone_color, outline=blend_color(tone_color, COL['white'], 0.2), width=1)
        if confirm:
            self.canvas.create_text(42, 48, text='?', fill=COL['bg'], font=('Segoe UI', 15, 'bold'), anchor='center')
        elif tone == 'orange':
            self.canvas.create_text(42, 48, text='!', fill=COL['bg'], font=('Segoe UI', 15, 'bold'), anchor='center')
        elif tone == 'green':
            self.canvas.create_line(35,48,40,53,49,43,fill=COL['bg'],width=3)
        else:
            self.canvas.create_line(36, 42, 48, 54, fill=COL['white'], width=2)
            self.canvas.create_line(48, 42, 36, 54, fill=COL['white'], width=2)
        body = self.canvas.create_text(28, 82, text=message, fill=COL['muted'], font=('Segoe UI', 10), anchor='nw', width=width-56)
        # Measure wrapped text rather than counting explicit line breaks.
        height = max(190, self.canvas.bbox(body)[3] + 80)
        self.width, self.height = width, height
        self.canvas.configure(height=height)
        self.win.geometry(f'{width}x{height}')
        self.bg = vertical_gradient_image(self.canvas, width, height, '#102033', '#09111D')
        self.canvas.itemconfigure(background, image=self.bg)
        self.canvas.coords(outer, 8, 8, width-8, height-8)
        self.canvas.coords(inner, 16, 16, width-16, height-16)
        self.btn_ok = CanvasButton(self.canvas, button, self.accept, bg=COL['orange'] if confirm else COL['accent'], fg=COL['bg'], hover=COL['orange_hover'] if confirm else COL['accent_hover'], height=38)
        if confirm:
            self.btn_ok.move(width-252, height-56, 124, 36)
            self.btn_cancel = CanvasButton(self.canvas, 'HỦY', self.cancel, bg=COL['raised'], fg=COL['white'], hover=COL['border'], height=38)
            self.btn_cancel.move(width-118, height-56, 88, 36)
            # Safe keyboard default: Enter cancels until the user selects XÓA.
            self.focused = self.btn_cancel
            self.canvas.itemconfigure(self.focused.title, underline=0)
            self.win.bind('<Tab>', self.cycle_focus)
            self.win.bind('<Shift-Tab>', self.cycle_focus)
            self.win.bind('<Return>', lambda e: self.focused.invoke())
            self.win.bind('<space>', lambda e: self.focused.invoke())
        else:
            self.btn_ok.move(width-104, height-56, 74, 36)
            self.win.bind('<Return>', lambda e: self.accept())
        self.win.bind('<Escape>', lambda e: self.cancel())

    def cycle_focus(self, _event):
        self.canvas.itemconfigure(self.focused.title, underline=-1)
        self.focused = self.btn_ok if self.focused is self.btn_cancel else self.btn_cancel
        self.canvas.itemconfigure(self.focused.title, underline=0)
        return 'break'

    def accept(self):
        self.result = True
        self.win.destroy()

    def cancel(self):
        self.result = False
        self.win.destroy()

    def show(self):
        self.win.update_idletasks()
        parent = self.master
        x = parent.winfo_rootx() + (parent.winfo_width()-self.width)//2
        y = parent.winfo_rooty() + (parent.winfo_height()-self.height)//2
        self.win.geometry(f'{x:+d}{y:+d}')
        self.win.deiconify()
        self.win.wait_visibility()
        self.win.grab_set()
        self.canvas.focus_set()
        self.win.wait_window()
        return self.result


def pick_lock_from_this_pc(parent):
    """Native Windows file browser with a second action for picking directories."""
    if os.name != 'nt':
        raise OSError('Hộp thoại This PC chỉ có trên Windows.')
    import uuid

    class GUID(ctypes.Structure):
        _fields_ = [('data', ctypes.c_ubyte * 16)]

    class Filter(ctypes.Structure):
        _fields_ = [('name', wintypes.LPCWSTR), ('spec', wintypes.LPCWSTR)]

    def guid(value):
        return GUID.from_buffer_copy(uuid.UUID(value).bytes_le)

    hr_type = ctypes.c_long
    ptr = ctypes.c_void_p
    dword = wintypes.DWORD
    uint = wintypes.UINT
    ulong = wintypes.ULONG
    ole = ctypes.WinDLL('ole32')
    shell = ctypes.WinDLL('shell32')
    user = ctypes.WinDLL('user32')

    def check(hr):
        if hr & 0x80000000:
            raise OSError(f'Windows Shell: 0x{hr & 0xffffffff:08X}')

    def call(obj, index, result, types, *args):
        table = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ptr))).contents
        fn = ctypes.WINFUNCTYPE(result, ptr, *types)(table[index])
        return fn(obj, *args)

    def release(obj):
        if obj.value:
            call(obj, 2, ulong, [])

    def item_path(item):
        name = ptr()
        try:
            check(call(item, 5, hr_type, [dword, ctypes.POINTER(ptr)], 0x80058000, ctypes.byref(name)))
            return ctypes.wstring_at(name.value) if name.value else ''
        finally:
            if name.value:
                ole.CoTaskMemFree(name)

    def selection(index):
        item = ptr()
        try:
            check(call(dialog, index, hr_type, [ctypes.POINTER(ptr)], ctypes.byref(item)))
            return item_path(item) if item.value else ''
        finally:
            release(item)

    def validated(raw, directory):
        if not raw:
            raise ValueError('Hãy chọn một thư mục hoặc tệp .lock trên ổ đĩa.')
        p = Path(raw)
        folder, archive, _ = paths(raw)
        if directory:
            if not p.is_dir() or path_key(folder) != path_key(p):
                raise ValueError('Thư mục không hợp lệ.')
        elif not p.is_file() or reparse(p.lstat()) or path_key(archive) != path_key(p):
            raise ValueError('Hãy chọn một tệp .lock hợp lệ.')
        return str(p)

    ole.CoInitializeEx.argtypes = [ptr, dword]
    ole.CoInitializeEx.restype = hr_type
    ole.CoUninitialize.argtypes = []
    ole.CoUninitialize.restype = None
    ole.CoCreateInstance.argtypes = [ctypes.POINTER(GUID), ptr, dword,
                                      ctypes.POINTER(GUID), ctypes.POINTER(ptr)]
    ole.CoCreateInstance.restype = hr_type
    ole.CoTaskMemFree.argtypes = [ptr]
    ole.CoTaskMemFree.restype = None
    shell.SHGetKnownFolderItem.argtypes = [ctypes.POINTER(GUID), dword,
                                            wintypes.HANDLE, ctypes.POINTER(GUID), ctypes.POINTER(ptr)]
    shell.SHGetKnownFolderItem.restype = hr_type
    user.GetAncestor.argtypes = [wintypes.HWND, uint]
    user.GetAncestor.restype = wintypes.HWND
    user.GetActiveWindow.argtypes = []
    user.GetActiveWindow.restype = wintypes.HWND
    user.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, uint]
    user.MessageBoxW.restype = ctypes.c_int

    check(ole.CoInitializeEx(None, 2))  # STA
    dialog, computer, customize = ptr(), ptr(), ptr()
    cookie = dword()
    advised = False
    chosen = None
    callbacks = []  # Keep COM callbacks/vtables alive until Unadvise and Release.
    tables = []
    interfaces = []
    refs = 1
    FOLDER_BUTTON = 1001
    try:
        clsid = guid('DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7')
        iid_dialog = guid('D57C7288-D4AD-4768-BE02-9D969532D960')
        iid_item = guid('43826D1E-E718-42EE-BC55-A1E261C37BFE')
        computer_id = guid('0AC0837C-BBF8-452A-850D-79D08E667CA7')
        iid_customize = guid('E6FDD21A-163F-4975-9C8C-A69F1BA37034')
        check(ole.CoCreateInstance(ctypes.byref(clsid), None, 1, ctypes.byref(iid_dialog), ctypes.byref(dialog)))
        filters = (Filter * 1)(Filter('FileLock (*.lock)', '*.lock'))
        check(call(dialog, 4, hr_type, [uint, ctypes.POINTER(Filter)], 1, filters))
        flags = dword()
        check(call(dialog, 10, hr_type, [ctypes.POINTER(dword)], ctypes.byref(flags)))
        check(call(dialog, 9, hr_type, [dword], (flags.value | 0x40 | 0x1000 | 0x800 | 0x8) & ~0x20))
        check(call(dialog, 17, hr_type, [wintypes.LPCWSTR], 'FileLock — Chọn thư mục hoặc tệp .lock'))
        check(call(dialog, 18, hr_type, [wintypes.LPCWSTR], 'Chọn tệp .lock'))
        check(shell.SHGetKnownFolderItem(ctypes.byref(computer_id), 0, None, ctypes.byref(iid_item), ctypes.byref(computer)))
        check(call(dialog, 12, hr_type, [ptr], computer))
        check(call(dialog, 0, hr_type, [ctypes.POINTER(GUID), ctypes.POINTER(ptr)], ctypes.byref(iid_customize), ctypes.byref(customize)))
        check(call(customize, 5, hr_type, [dword, wintypes.LPCWSTR], FOLDER_BUTTON, 'Chọn thư mục'))
        parent.update_idletasks()
        hwnd = user.GetAncestor(parent.winfo_id(), 2) or parent.winfo_id()

        def warn(error):
            user.MessageBoxW(user.GetActiveWindow() or hwnd, str(error), APP, 0x30)

        # The same COM object exposes IFileDialogEvents and IFileDialogControlEvents.
        iid_unknown = uuid.UUID('00000000-0000-0000-C000-000000000046').bytes_le
        iid_events = uuid.UUID('973510DB-7D7F-452B-8975-74A85828D354').bytes_le
        iid_controls = uuid.UUID('36116642-D713-4B97-9B83-7484A9D00433').bytes_le
        mapping = {}

        def add_ref(this):
            nonlocal refs
            refs += 1
            return refs

        def drop_ref(this):
            nonlocal refs
            refs = max(0, refs-1)
            return refs

        def query(this, iid, out):
            if not out:
                return -2147467261  # E_POINTER
            out[0] = None
            if not iid:
                return -2147467261
            target = mapping.get(ctypes.string_at(iid, 16))
            if target is None:
                return -2147467262  # E_NOINTERFACE
            out[0] = target
            add_ref(this)
            return 0

        def ok(*args):
            return 0

        def file_ok(this, pfd):
            try:
                # GetResult is valid during OnFileOk, before Show returns.
                validated(selection(20), False)
                return 0
            except Exception as e:
                warn(e)
                return 1  # S_FALSE keeps the browser open.

        def response_default(this, pfd, item, response):
            if response:
                response[0] = 0
            return 0

        def button_clicked(this, pfdc, control):
            nonlocal chosen
            if control != FOLDER_BUTTON:
                return 0
            try:
                try:
                    raw = selection(14)  # Highlighted item, if any.
                except OSError:
                    raw = ''
                if not raw or not Path(raw).is_dir():
                    raw = selection(13)  # Otherwise select the current folder.
                selected = validated(raw, True)
                chosen = selected
                try:
                    check(call(dialog, 23, hr_type, [hr_type], 0))
                except Exception:
                    chosen = None
                    raise
            except Exception as e:
                warn(e)
            return 0

        def interface(methods):
            common = [(hr_type, [ctypes.POINTER(GUID), ctypes.POINTER(ptr)], query),
                      (ulong, [], add_ref), (ulong, [], drop_ref)]
            methods = common + methods
            fns = [ctypes.WINFUNCTYPE(ret, ptr, *args)(fn) for ret,args,fn in methods]
            callbacks.extend(fns)
            table = (ptr * len(fns))(*(ctypes.cast(fn, ptr).value for fn in fns))
            obj = (ptr * 1)(ctypes.cast(table, ptr).value)
            tables.append(table); interfaces.append(obj)
            return ctypes.cast(obj, ptr).value

        events = interface([(hr_type, [ptr], file_ok),
                            (hr_type, [ptr, ptr], ok),
                            (hr_type, [ptr], ok),
                            (hr_type, [ptr], ok),
                            (hr_type, [ptr, ptr, ctypes.POINTER(dword)], response_default),
                            (hr_type, [ptr], ok),
                            (hr_type, [ptr, ptr, ctypes.POINTER(dword)], response_default)])
        controls = interface([(hr_type, [ptr, dword, dword], ok),
                              (hr_type, [ptr, dword], button_clicked),
                              (hr_type, [ptr, dword, wintypes.BOOL], ok),
                              (hr_type, [ptr, dword], ok)])
        mapping.update({iid_unknown: events, iid_events: events, iid_controls: controls})
        check(call(dialog, 7, hr_type, [ptr, ctypes.POINTER(dword)], events, ctypes.byref(cookie)))
        advised = True
        hr = call(dialog, 3, hr_type, [wintypes.HWND], hwnd)
        if (hr & 0xffffffff) == 0x800704C7:
            return ''
        check(hr)
        if chosen is not None:
            return chosen
        return validated(selection(20), False)
    finally:
        if advised:
            call(dialog, 8, hr_type, [dword], cookie.value)
        release(customize)
        release(computer)
        release(dialog)
        ole.CoUninitialize()


class App:
    def __init__(self, root):
        self.root=root; root.title(APP); root.geometry('1060x930'); root.minsize(940,650); root.configure(bg=COL['bg'])
        self.settings=load_settings(); self.settings.setdefault('passwords', {})
        self.protection = WinArchiveProtection() if os.name == 'nt' else None
        self.guard_attempts = set()
        if not isinstance(self.settings['passwords'],dict): self.settings['passwords']={}
        self.folder=tk.StringVar(value=self.settings.get('folder','')); self.profile=tk.StringVar(value=self.settings.get('profile',''))
        self.chrome=tk.StringVar(value=self.settings.get('chrome','')); self.auto=tk.BooleanVar(value=bool(self.settings.get('auto',False)))
        self.password=tk.StringVar(); self.show=False; self.busy=False; self.events=queue.Queue(); self.buttons=[]; self.inputs=[]
        self.canvas=tk.Canvas(root,bg=COL['bg'],highlightthickness=0,bd=0,yscrollincrement=1,takefocus=True); self.canvas.pack(fill='both',expand=True)
        self.size=(0,930); self.last_resize=0; self.last_motion=0; self.layout_job=None; self.particles=[]; self.images={}; self.items={}; self.windows={}; self.art={}
        self.build(); self.canvas.bind('<Configure>',self.resize)
        root.bind('<Configure>',self.moving,add='+'); root.bind_all('<MouseWheel>',self.wheel); root.bind_all('<Button-4>',self.wheel); root.bind_all('<Button-5>',self.wheel)
        self.canvas.bind('<Tab>',self.focus_button); self.canvas.bind('<Shift-Tab>',lambda e:self.focus_button(e,-1)); self.canvas.bind('<Return>',self.invoke_button); self.canvas.bind('<space>',self.invoke_button)
        self.focused=None
        self.folder.trace_add('write',self.path_changed)
        self.refresh(); self.log('Giao diện đã sẵn sàng. Chọn thư mục và bắt đầu.')
        if self.protection is not None:
            self.protection.restore_handles(self.log)
        for journal in (cfg_path().parent/'transactions').glob('*.json'):
            self.log('Giao dịch chưa hoàn tất; kiểm tra thủ công: '+str(journal))
        self.particle_clock=time.monotonic(); root.after(100,self.poll); root.after(20,self.animate); root.protocol('WM_DELETE_WINDOW',self.close)

    def build(self):
        from tkinter import ttk
        cv=self.canvas
        self.back=cv.create_image(0,0,anchor='nw')
        for name in ('status','action','path','password','chrome'):
            self.art[name]=(cv.create_image(0,0,anchor='nw'),cv.create_rectangle(0,0,1,1,outline=COL['border']),cv.create_image(0,0,anchor='nw'))
        rng=random.Random(1728); self.sprites={}
        for _ in range(75):
            x,y=rng.random(),rng.random(); tint=rng.choice([COL['accent'],COL['green']]); level=rng.choice([2,3,3,4]); speed=rng.uniform(.005,.010)
            item=cv.create_image(0,0,anchor='nw',image=self.particle_sprite(tint,0,0,level))
            self.particles.append([item,x,y,tint,level,speed,None])
        # Use the actual application icon in the header when available.
        logo_path = resource_path('FileLock_header.png')
        self.logo_item = None
        if logo_path.is_file():
            try:
                self.images['header_icon'] = tk.PhotoImage(master=cv, file=str(logo_path))
                self.logo_item = cv.create_image(25, 21, anchor='nw', image=self.images['header_icon'])
            except tk.TclError:
                self.logo_item = None
        if self.logo_item is None:
            cv.create_polygon(29,39,29,34,48,34,54,40,76,40,76,69,29,69,fill='#24496B',outline='#6095C3',width=1)
            cv.create_polygon(29,45,81,45,73,72,29,72,fill='#5085BB',outline='#8AB7E0',width=1)
            cv.create_arc(54,39,73,60,start=0,extent=180,style='arc',outline='#C0E2FF',width=3)
            cv.create_rectangle(52,49,75,70,fill='#153657',outline='#87B7E7',width=1); cv.create_oval(61,54,66,59,fill='#D8EBFF',outline=''); cv.create_rectangle(62,58,65,64,fill='#D8EBFF',outline='')
        def label(name,text,size=10,color='white',bold=False):
            result=CanvasLabel(cv,text,fg=COL[color],font=('Segoe UI',size,'bold' if bold else 'normal')); self.items[name]=result; return result
        def button(name,text,callback,bg='raised',fg='white',hover=None):
            b=CanvasButton(cv,text,callback,bg=COL[bg],fg=COL[fg],hover=COL[hover] if hover else COL['border'] if bg=='raised' else None); self.items[name]=b; self.buttons.append(b); return b
        def widget(name,w):
            self.windows[name]=cv.create_window(0,0,window=w,anchor='nw'); return w
        def entry(name,var,secret=False):
            e=tk.Entry(cv,textvariable=var,bg=COL['field'],fg=COL['white'],insertbackground=COL['white'],relief='flat',bd=0,highlightthickness=1,highlightbackground=COL['border'],highlightcolor=COL['accent'],font=('Segoe UI',10),show='•' if secret else '')
            self.inputs.append(e); return widget(name,e)
        self.items['title']=GradientText(cv,'FileLock', colors=('#F3FAFF','#C9EEFF','#62C8FF'), font=('Segoe UI',20,'bold')); label('subtitle','BẢO MẬT THƯ MỤC TRÊN WINDOWS',9,'subtitle',True)
        label('statushead','TRẠNG THÁI THƯ MỤC',9,'soft',True)
        self.status=label('status','● CHƯA CHỌN THƯ MỤC',17,'soft',True)
        self.detail=label('detail','Chọn đường dẫn thư mục cần bảo vệ.',10,'muted'); self.current=label('current','',9,'soft')
        label('actionhead','THAO TÁC THƯ MỤC',12,'white',True); label('actiondesc','Mã hóa và quản lý thư mục được bảo vệ.',9,'muted')
        self.open_btn=button('open','↗  MỞ THƯ MỤC',self.open_folder,'green','bg','green_hover')
        self.lock_btn=button('lock','−  KHÓA THƯ MỤC',self.lock,'orange','bg','orange_hover')
        self.refresh_btn=button('refresh','↻  LÀM MỚI TRẠNG THÁI',self.refresh)
        label('noticehead','Lưu ý',10,'orange',True); label('notice','Đóng Chrome và mọi tệp đang mở trước khi khóa. Hãy giữ bản sao lưu riêng và ghi nhớ mật khẩu để khôi phục dữ liệu.',9,'muted')
        label('loghead','NHẬT KÝ HOẠT ĐỘNG',9,'soft',True); button('clear','Xóa nhật ký',self.clear_log,'panel','accent','raised'); self.footer=label('footer','Sẵn sàng',9,'soft')
        label('pathhead','ĐƯỜNG DẪN THƯ MỤC',12,'white',True); label('pathdesc','Thư mục hoặc tệp .lock',9,'muted'); entry('folder',self.folder)
        button('browsefolder','DUYỆT',self.browse_folder)
        label('pwhead','MỞ KHÓA FILELOCK',12,'white',True); self.saved=label('saved','Chưa lưu mật khẩu',9,'soft'); self.forget_btn=button('forget','XÓA ĐÃ LƯU',self.forget); self.change_btn=button('change','ĐỔI MẬT KHẨU',self.change_password)
        label('pwdesc','Mật khẩu FileLock (nhập khi mở khóa)',9,'muted'); self.pw_entry=entry('password',self.password,True); self.show_btn=button('show','HIỆN',self.toggle_password)
        label('pwhint','Lần khóa tiếp theo tự dùng mật khẩu đã lưu.',9,'soft'); self.unlock_btn=button('unlock','▣  MỞ KHÓA FILELOCK',self.unlock,'accent','bg','accent_hover')
        label('chromehead','CHROME PROFILE',12,'white',True); label('profiledesc','Thư mục lưu Chrome Profile',9,'muted'); entry('profile',self.profile); button('browseprofile','DUYỆT',lambda:self.browse_dir(self.profile))
        label('chromedesc','Ứng dụng Chrome (tự tìm nếu để trống)',9,'muted'); entry('chrome',self.chrome); button('browsechrome','DUYỆT',self.browse_chrome)
        self.check=widget('check',tk.Checkbutton(cv,text='Tự mở Chrome Profile sau khi mở khóa',variable=self.auto,bg='#17283B',fg=COL['white'],activebackground='#17283B',activeforeground=COL['white'],selectcolor=COL['field'],disabledforeground=COL['soft'],font=('Segoe UI',9),anchor='w',highlightthickness=0,bd=0))
        self.cache_btn=button('clean_cache','DỌN CACHE',self.clean_cache,'raised','accent')
        label('chromenote','Lưu ý: Đóng toàn bộ cửa sổ Chrome Profile trước khi khóa.',8,'orange'); self.chrome_btn=button('launch','▶  MỞ CHROME PROFILE',self.launch,'accent','bg','accent_hover')
        self.logs=widget('logs',tk.Text(cv,bg=COL['field'],fg=COL['muted'],relief='flat',bd=0,highlightthickness=1,highlightbackground=COL['border'],font=('Consolas',9),wrap='word',state='disabled',padx=9,pady=8))
        style=ttk.Style(self.root); style.theme_use('clam'); style.configure('FileLock.Vertical.TScrollbar',background=COL['raised'],troughcolor=COL['field'],bordercolor=COL['border'],lightcolor=COL['raised'],darkcolor=COL['raised'],arrowcolor=COL['muted'],arrowsize=9,width=11,relief='flat',borderwidth=0)
        style.map('FileLock.Vertical.TScrollbar',background=[('pressed',COL['accent']),('active',COL['border']),('!active',COL['raised'])]); style.layout('FileLock.Vertical.TScrollbar',[('Vertical.Scrollbar.trough',{'sticky':'ns','children':[('Vertical.Scrollbar.thumb',{'expand':'1','sticky':'nswe'})]})])
        sb=widget('logbar',ttk.Scrollbar(cv,orient='vertical',command=self.logs.yview,style='FileLock.Vertical.TScrollbar')); self.logs.configure(yscrollcommand=sb.set)
        self.lines=[cv.create_line(0,0,1,0,fill=COL['border']) for _ in range(2)]
        self.pw_entry.bind('<Return>',lambda e:self.unlock_btn.invoke())
        self.layout(1060)

    def focus_button(self,event,direction=1):
        enabled=[b for b in self.buttons if b.state=='normal']
        if not enabled: return None
        old=self.focused
        if old: self.canvas.itemconfigure(old.title,underline=-1)
        i=enabled.index(old) if old in enabled else (-1 if direction==1 else len(enabled))
        if not 0<=i+direction<len(enabled): self.focused=None; return None
        self.focused=enabled[i+direction]; self.canvas.itemconfigure(self.focused.title,underline=0); return 'break'
    def invoke_button(self,event):
        if self.focused: self.focused.invoke()
        return 'break'
    def moving(self,event):
        if event.widget==self.root: self.last_motion=time.monotonic()
    def wheel(self,event):
        if event.widget.winfo_toplevel()!=self.root: return None
        if event.widget==self.logs: return None
        n=-1 if getattr(event,'num',None)==4 else 1 if getattr(event,'num',None)==5 else -event.delta/120
        self.canvas.yview_scroll(round(n*60),'units'); self.last_motion=time.monotonic(); return 'break'
    def resize(self,event):
        w=max(940,event.width)
        if w==self.size[0]: return
        self.last_resize=time.monotonic()
        if self.layout_job: self.root.after_cancel(self.layout_job)
        self.layout_job=self.root.after(75,lambda:self.layout(w))
    def layout(self,w):
        self.layout_job=None; self.size=(w,930); cv=self.canvas; lw=int((w-70)*11/21); rw=w-70-lw; x=26; r=x+lw+18
        boxes={'status':(x,101,lw,182),'action':(x,298,lw,611),'path':(r,101,rw,149),'password':(r,265,rw,256),'chrome':(r,536,rw,373)}
        self.images['back']=vertical_gradient_image(cv,w,930,'#101F30','#080F1C'); cv.itemconfigure(self.back,image=self.images['back'])
        colors={'status':('#1C3046','#192B40'),'action':('#1B2E43','#131F31'),'path':('#1C3046','#192C41'),'password':('#1B2F45','#182A3F'),'chrome':('#1A2D43','#15253A')}
        for name,(xx,yy,ww,hh) in boxes.items():
            pic,border,accent=self.art[name]; self.images[name]=vertical_gradient_image(cv,ww,hh,*colors[name]); self.images[name+'accent']=gradient_image(cv,ww,2,'#426C9B','#215B58')
            cv.coords(pic,xx,yy); cv.itemconfigure(pic,image=self.images[name]); cv.coords(border,xx,yy,xx+ww,yy+hh); cv.coords(accent,xx,yy); cv.itemconfigure(accent,image=self.images[name+'accent'])
        def L(name,x,y,wrap=None): self.items[name].move(x,y,wrap)
        def B(name,x,y,w,h=36): self.items[name].move(x,y,w,h)
        def W(name,x,y,w,h): cv.coords(self.windows[name],x,y); cv.itemconfigure(self.windows[name],width=w,height=h)
        L('title',98,23); L('subtitle',98,63); p=x+21; q=r+21
        L('statushead',p,122); L('status',p,162); L('detail',p,205,lw-42); L('current',p,250,lw-42)
        y=298; L('actionhead',p,y+23); L('actiondesc',p,y+54)
        B('open',p-3,y+88,lw-36); B('lock',p-3,y+134,lw-36); B('refresh',p-3,y+180,lw-36)
        cv.coords(self.lines[0],p-3,y+229,x+lw-20,y+229); L('noticehead',p,y+250); L('notice',p,y+279,lw-42)
        cv.coords(self.lines[1],p-3,y+327,x+lw-20,y+327); L('loghead',p,y+345); B('clear',x+lw-116,y+342,96,23)
        W('logs',p-3,y+371,lw-51,193); W('logbar',x+lw-37,y+371,15,193); L('footer',p,y+576,lw-42)
        y=101; L('pathhead',q,y+22); L('pathdesc',q,y+65); W('folder',q,y+90,rw-137,39); B('browsefolder',r+rw-94,y+90,74,39)
        y=265; L('pwhead',q,y+23); L('saved',q,y+64,rw-290); B('change',r+rw-254,y+58,136,31); B('forget',r+rw-110,y+58,90,31); L('pwdesc',q,y+102); W('password',q,y+123,rw-137,37); B('show',r+rw-94,y+123,74,37); L('pwhint',q,y+176,rw-42); B('unlock',q,y+200,rw-42,37)
        y=536; L('chromehead',q,y+23); L('profiledesc',q,y+63); W('profile',q,y+85,rw-137,36); B('browseprofile',r+rw-94,y+85,74,36); L('chromedesc',q,y+140); W('chrome',q,y+162,rw-137,36); B('browsechrome',r+rw-94,y+162,74,36)
        W('check',q,y+211,rw-42,24); B('clean_cache',r+rw-140,y+237,119,27); L('chromenote',q,y+266,rw-42); B('launch',q,y+305,rw-42,37)
        cv.configure(scrollregion=(0,0,w,930)); self.paint_particles(False)
    def particle_sprite(self,tint,fx,fy,level):
        key=(tint,fx,fy,level)
        if key not in self.sprites:
            rgb=bytes.fromhex(tint[1:]); rows=bytearray()
            for y in range(17):
                rows.append(0)
                for x in range(17):
                    d=(x-8-fx/4)**2+(y-8-fy/4)**2
                    rows.extend(rgb); rows.append(round(255*(.52*math.exp(-d/3.2)+.10*math.exp(-d/12.2))*level/4))
            def chunk(kind,data): return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data)&0xffffffff)
            png=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',17,17,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(bytes(rows)))+chunk(b'IEND',b'')
            self.sprites[key]=tk.PhotoImage(master=self.canvas,data=png,format='PNG')
        return self.sprites[key]
    def paint_particles(self,elapsed):
        w,h=self.size
        for part in self.particles:
            item,u,v,tint,level,speed,old=part
            if elapsed: v=(v-speed*elapsed)%1; part[2]=v
            x,y=u*w,v*h; ix,iy=int(x),int(y); fx,fy=int((x-ix)*4),int((y-iy)*4)
            key=(ix,iy,fx,fy)
            if key!=old:
                if old is None or key[:2]!=old[:2]:
                    self.canvas.coords(item,ix-8,iy-8)
                if old is None or key[2:]!=old[2:]:
                    self.canvas.itemconfigure(item,image=self.particle_sprite(tint,fx,fy,level))
                part[6]=key
    def animate(self):
        now=time.monotonic()
        # Time-based motion stays consistent across timer jitter; cap long stalls.
        elapsed=min(.05,max(0.,now-self.particle_clock)); self.particle_clock=now
        if now-max(self.last_resize,self.last_motion)>.25 and self.root.state()!='iconic': self.paint_particles(elapsed)
        self.root.after(20,self.animate)
    def log(self,text):
        self.logs.configure(state='normal'); self.logs.insert('end',f'[{datetime.now():%H:%M:%S}] {text}\n'); self.logs.see('end'); self.logs.configure(state='disabled')
        self.footer.configure(text=text[:48]+('…' if len(text)>48 else ''))
    def clear_log(self): self.logs.configure(state='normal'); self.logs.delete('1.0','end'); self.logs.configure(state='disabled')
    def capture(self):
        return {**self.settings,'folder':self.folder.get(),'profile':self.profile.get(),'chrome':self.chrome.get(),'auto':self.auto.get(),'passwords':dict(self.settings['passwords'])}
    def persist(self):
        self.settings=self.capture(); save_settings(self.settings)
    def path_changed(self,*_): self.password.set(''); self.refresh()
    def browse_dir(self,var):
        p=filedialog.askdirectory(parent=self.root)
        if p: var.set(p)
    def browse_folder(self):
        try:
            p=pick_lock_from_this_pc(self.root)
            if p: self.folder.set(p)
        except (OSError, ValueError) as e:
            messagebox.showerror(APP,str(e),parent=self.root)
    def browse_chrome(self):
        p=filedialog.askopenfilename(parent=self.root,filetypes=[('Chrome','chrome.exe')]);
        if p: self.chrome.set(p)
    def toggle_password(self):
        self.show=not self.show; self.pw_entry.configure(show='' if self.show else '•'); self.show_btn.configure(text='ẨN' if self.show else 'HIỆN')
    def refresh(self):
        state='empty'; saved=False; text='Chọn đường dẫn thư mục cần bảo vệ.'
        try:
            if self.folder.get().strip():
                p,a,r=paths(self.folder.get()); saved=path_key(p) in self.settings['passwords']
                warning = recovery_warning(p)
                if warning:
                    state='conflict'; text=warning
                elif exists(r) or (exists(p) and exists(a)) or (exists(p) and not p.is_dir()) or (exists(a) and (not a.is_file() or reparse(a.lstat()))):
                    state='conflict'; text='Có dữ liệu xung đột hoặc bản phục hồi. Giữ lại tất cả để kiểm tra; app không tự xóa.'
                elif a.is_file(): state='locked'; text='Thư mục đã được mã hóa. Nhập mật khẩu để khôi phục.'
                elif p.is_dir(): state='open'; text='Dữ liệu đang ở trạng thái mở, chưa được mã hóa.'
                else: state='missing'; text='Không tìm thấy thư mục hoặc tệp đã khóa.'
        except (OSError,ValueError) as e: state='missing'; text=str(e)
        self.state=state
        if state == 'locked' and not self.busy and self.protection is not None:
            key = path_key(a)
            if key not in self.guard_attempts:
                self.guard_attempts.add(key)
                try: self.protection.hold(a)
                except Exception as e: self.log('Không giữ được tệp .lock: '+str(e))
        elif state == 'open' and not self.busy and self.protection is not None:
            self.guard_attempts.discard(path_key(a))
        status,color={'empty':('CHƯA CHỌN THƯ MỤC','soft'),'locked':('ĐÃ KHÓA','orange'),'open':('ĐÃ MỞ KHÓA','green'),'conflict':('CẦN KIỂM TRA','red'),'missing':('KHÔNG KHẢ DỤNG','red')}[state]
        self.status.configure(text='● '+status,fg=COL[color]); self.detail.configure(text=text)
        self.saved.configure(text='● Đã lưu mật khẩu khi khóa' if saved else 'Chưa lưu mật khẩu',fg=COL['green'] if saved else COL['soft'])
        selected=self.folder.get().strip(); self.current.configure(text='Đang chọn: '+(selected if len(selected)<=65 else '…'+selected[-64:]) if selected else 'Chưa chọn đường dẫn')
        for b in self.buttons: b.enable(not self.busy)
        for e in self.inputs: e.configure(state='disabled' if self.busy else 'normal',disabledbackground=COL['field'],disabledforeground=COL['soft'])
        self.check.configure(state='disabled' if self.busy else 'normal')
        self.lock_btn.enable(not self.busy and state=='open'); self.unlock_btn.enable(not self.busy and state=='locked'); self.open_btn.enable(not self.busy and state=='open'); self.forget_btn.enable(not self.busy and saved); self.change_btn.enable(not self.busy and saved and state in ('open','locked'))
    def change_password(self):
        try:
            if self.busy: return
            self.refresh()
            p,a,r=paths(self.folder.get()); state=self.state
            saved=self.settings['passwords'].get(path_key(p))
            if not saved or state not in ('open','locked'): return
            if state=='locked':
                ThemedMessageDialog(self.root, title='Yêu cầu mở khóa',
                    message='Thư mục đang được khóa. Vui lòng mở khóa bằng mật khẩu hiện tại trước khi đổi mật khẩu.',
                    tone='orange').show()
                return
            result=ChangePasswordDialog(self.root).show()
            if result is None: return
            old,new=result
            settings=self.capture(); settings['folder']=str(p)
            self.password.set(''); self.busy=True; self.refresh()
            def report(text): self.events.put(('log',text))
            def task():
                try:
                    if not p.is_dir() or exists(a) or exists(r): raise ValueError('Trạng thái thư mục đã thay đổi. Hãy mở khóa trước khi đổi mật khẩu.')
                    if dpapi(base64.b64decode(saved),True).decode('utf-8') != old:
                        raise ValueError('Mật khẩu hiện tại không đúng.')
                    if len(new)<8 or new==old: raise ValueError('Mật khẩu mới phải khác mật khẩu hiện tại và có ít nhất 8 ký tự.')
                    settings['passwords'][path_key(p)]=base64.b64encode(dpapi(new.encode('utf-8'))).decode('ascii')
                    if not p.is_dir() or exists(a) or exists(r): raise ValueError('Trạng thái thư mục đã thay đổi. Hãy mở khóa trước khi đổi mật khẩu.')
                    save_settings(settings)
                    report('Đã đổi mật khẩu cho lần khóa tiếp theo.')
                    self.events.put(('done',('change',None,settings['folder'])))
                except Exception as e:
                    self.events.put(('done',('change',str(e),None)))
            threading.Thread(target=task,daemon=False).start()
        except Exception as e:
            self.busy=False; self.refresh()
            ThemedMessageDialog(self.root,title='Không thể đổi mật khẩu',message=str(e),tone='red').show()
    def forget(self):
        try:
            p,_,_=paths(self.folder.get())
            if ThemedMessageDialog(self.root, title='Xóa mật khẩu đã lưu?', message='Thao tác này chỉ xóa mật khẩu đã lưu trong FileLock, không đổi mật khẩu của tệp đã khóa. Hãy chắc chắn rằng bạn vẫn nhớ mật khẩu.', tone='orange', button='XÓA', confirm=True).show():
                self.settings['passwords'].pop(path_key(p),None); self.persist(); self.refresh(); self.log('Đã xóa mật khẩu đã lưu.')
        except Exception as e: messagebox.showerror(APP,str(e),parent=self.root)
    def lock(self):
        try:
            p,a,r=paths(self.folder.get()); saved=self.settings['passwords'].get(path_key(p)); password=None
            if saved:
                try: password=dpapi(base64.b64decode(saved),True).decode('utf-8')
                except Exception: raise ValueError('Không đọc được mật khẩu đã lưu. Hãy xóa mục mật khẩu đã lưu và thiết lập lại khi thư mục đang mở.')
            else:
                password=PasswordDialog(self.root,title='Tạo mật khẩu mới',message='Thiết lập mật khẩu cho thư mục này. Mật khẩu sẽ được lưu lại để những lần khóa sau không cần nhập lại.',confirm=True,min_length=8).show()
                if password is None: return
            validate_new_password(password)
            self.start('lock',p,a,r,password)
        except Exception as e: messagebox.showerror(APP,str(e),parent=self.root)
    def unlock(self):
        try:
            p,a,r=paths(self.folder.get()); password=self.password.get()
            if not password: password=PasswordDialog(self.root,title='Mở khóa FileLock',message='Nhập mật khẩu để giải mã và khôi phục thư mục.',confirm=False,min_length=1).show()
            if not password: return
            self.start('unlock',p,a,r,password)
        except Exception as e: messagebox.showerror(APP,str(e),parent=self.root)
    def start(self,action,p,a,r,password):
        settings=self.capture(); settings['folder']=str(p); self.password.set(''); self.busy=True; self.refresh()
        def report(text): self.events.put(('log',text))
        def remember():
            settings['passwords'][path_key(p)]=base64.b64encode(dpapi(password.encode('utf-8'))).decode('ascii'); save_settings(settings)
        def ask(title, message, button):
            reply = queue.Queue(maxsize=1)
            self.events.put(('conflict', (title, message, button, reply)))
            return reply.get()
        def task():
            try:
                if action=='lock': lock_with_conflict_management(p,a,r,password,remember,report,self.protection,ask)
                else: unlock_folder(p,a,r,password,remember,report,self.protection)
                self.events.put(('done',(action,None,str(a if action=='lock' else p))))
            except LockCancelled: self.events.put(('cancelled',None))
            except InvalidTag: self.events.put(('done',(action,'Mật khẩu không đúng hoặc dữ liệu mã hóa đã bị thay đổi.',None)))
            except Exception as e: self.events.put(('done',(action,str(e),None)))
        threading.Thread(target=task,daemon=False).start()
    def poll(self):
        try:
            while True:
                kind,data=self.events.get_nowait()
                if kind=='log': self.log(data)
                elif kind=='conflict':
                    title,message,button,reply=data
                    accepted=False
                    try: accepted=ThemedMessageDialog(self.root,title=title,message=message,tone='orange',button=button,confirm=True).show()
                    except Exception as e: self.log('Không thể hiển thị xác nhận: '+str(e))
                    finally: reply.put(accepted)
                elif kind=='chrome_done':
                    self.busy=False; self.refresh()
                    if data:
                        self.log('Không thể mở Chrome: '+data)
                        ThemedMessageDialog(self.root,title='Không thể mở Chrome Profile',message=data,tone='red').show()
                    else: self.log('Đã gửi lệnh mở Chrome Profile.')
                elif kind=='cache_done':
                    result,error=data; self.busy=False; self.refresh()
                    if error:
                        self.log('Dừng dọn cache: '+error)
                        ThemedMessageDialog(self.root,title='Dừng dọn cache',message=error+'\n\nMột phần cache có thể đã được dọn trước khi dừng.',tone='orange').show()
                    else:
                        files,size,cleaned,skipped=result
                        message=f'Đã dọn {files:,} tệp cache ({size/1024**2:,.2f} MiB).'
                        if skipped: message+=f'\n{len(skipped)} thư mục cache không dọn hết; xem nhật ký.'
                        self.log(message)
                        ThemedMessageDialog(self.root,title='Dọn cache hoàn tất' if not skipped else 'Dọn cache một phần',message=message,tone='green' if not skipped else 'orange').show()
                elif kind=='cache_cancelled':
                    self.busy=False; self.refresh(); self.log('Đã hủy dọn cache.')
                elif kind=='cancelled':
                    self.busy=False; self.refresh(); self.log('Đã hủy khóa do xung đột truy cập.')
                else:
                    action,error,result_path=data; self.busy=False; self.settings=load_settings() or self.settings; self.settings.setdefault('passwords',{})
                    if error is not None:
                        self.refresh()
                        self.log('Lỗi: '+error); ThemedMessageDialog(self.root, title={'change':'Không thể hoàn tất đổi mật khẩu','lock':'Không thể khóa','unlock':'Không thể mở khóa'}.get(action,'Lỗi FileLock'), message=error+'\n\nNếu còn bản .lock-recovery hoặc cả thư mục và tệp mã hóa, hãy giữ lại tất cả để kiểm tra.', tone='red').show()
                    else:
                        # Only publish the new path after the worker has completed successfully.
                        self.folder.set(result_path)  # path_changed refreshes status and selected path.
                        try: self.persist()
                        except OSError as e: self.log('Không lưu được đường dẫn mới: '+str(e))
                        if action=='unlock' and self.auto.get(): self.launch()
        except queue.Empty: pass
        self.root.after(100,self.poll)
    def open_folder(self):
        try: os.startfile(str(paths(self.folder.get())[0]))
        except Exception as e: messagebox.showerror(APP,str(e),parent=self.root)
    def clean_cache(self):
        if self.busy: return
        text=self.profile.get()
        try:
            scope=cache_scope(text)
            root,profiles,shared=scope
            desc=f'Dọn cache có thể tái tạo trong:\n{root}\n\n'
            desc+=f'Phạm vi: {len(profiles)} hồ sơ Chrome'+(' và cache đồ họa dùng chung.' if shared else '.')
            desc+='\nKhông xóa cookie, mật khẩu, lịch sử, extension hoặc dữ liệu website ngoại tuyến. Lần tải trang kế tiếp có thể chậm hơn.'
            if not ThemedMessageDialog(self.root,title='Dọn cache Chrome?',message=desc,tone='orange',button='DỌN CACHE',confirm=True).show(): return
        except Exception as e:
            ThemedMessageDialog(self.root,title='Không thể dọn cache',message=str(e),tone='orange').show(); return
        self.busy=True; self.refresh(); self.log('Đang dọn cache Chrome có thể tái tạo…')
        def ask(title, message, button):
            reply=queue.Queue(maxsize=1)
            self.events.put(('conflict',(title,message,button,reply)))
            return reply.get()
        def task():
            try:
                result=clean_chrome_cache(text,lambda msg:self.events.put(('log',msg)),scope,ask)
                self.events.put(('cache_done',(result,None)))
            except LockCancelled: self.events.put(('cache_cancelled',None))
            except Exception as e: self.events.put(('cache_done',(None,str(e))))
        threading.Thread(target=task,daemon=False).start()

    def launch(self):
        if self.busy: return
        try:
            exe=find_chrome(self.chrome.get()); profile=self.profile.get()
            chrome_args(exe,profile); self.persist()
        except Exception as e:
            ThemedMessageDialog(self.root,title='Không thể mở Chrome Profile',message=str(e),tone='red').show(); return
        self.busy=True; self.refresh()
        def task():
            try:
                with trusted_chrome(exe) as verified:
                    subprocess.Popen(chrome_args(verified,profile))
                self.events.put(('chrome_done',None))
            except Exception as e: self.events.put(('chrome_done',str(e)))
        threading.Thread(target=task,daemon=False).start()
    def close(self):
        if self.busy: messagebox.showinfo(APP,'Đang xử lý dữ liệu. Không đóng ứng dụng lúc này.',parent=self.root); return
        try: self.persist()
        except Exception as e:
            if not messagebox.askyesno(APP,f'Không lưu được cấu hình: {e}\nVẫn thoát?',parent=self.root): return
        if self.protection is not None: self.protection.close()
        self.root.destroy()


def main():
    root=tk.Tk(); root.withdraw()
    if os.name!='nt': messagebox.showerror(APP,'FileLock được thiết kế cho Windows 10/11.',parent=root); root.destroy(); return
    # Use the bundled icon for the main window and inherited dialog icons.
    icon = resource_path('FileLock.ico')
    if icon.is_file():
        try: root.iconbitmap(default=str(icon))
        except tk.TclError: pass  # Keep running if the icon cannot be loaded.
    if Cipher is None: messagebox.showerror(APP,'Thiếu thư viện cryptography. Chạy: python -m pip install cryptography',parent=root); root.destroy(); return
    # Single instance to prevent overlapping transactions and configuration writes.
    import msvcrt
    p=cfg_path().parent; p.mkdir(parents=True,exist_ok=True); handle=(p/'instance.lock').open('a+b')
    try:
        handle.seek(0); msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
    except OSError:
        messagebox.showinfo(APP,'FileLock đang chạy.',parent=root); root.destroy(); handle.close(); return
    try:
        root.deiconify(); App(root); root.mainloop()
    finally: handle.close()


if __name__=='__main__': main()
