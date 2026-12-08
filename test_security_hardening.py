"""Regression tests using synthetic data. Windows API behavior requires NTFS tests."""
import base64
import ctypes
import struct
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest import mock
import FileLock as f
import Build_EXE as b


@unittest.skipIf(os.name=='nt','Portable core test only; use the NTFS acceptance checklist on Windows.')
class SecurityHardening(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.folder=self.root/'profile'; self.folder.mkdir()
        self.archive=self.root/'profile.lock'; self.recovery=self.root/'profile.lock-recovery'
        self.cfg=mock.patch.object(f,'cfg_path',return_value=self.root/'config/settings.json'); self.cfg.start(); self.addCleanup(self.cfg.stop)
        (self.folder/'empty').mkdir(); (self.folder/'多').mkdir()
        (self.folder/'多'/'a.txt').write_bytes(b'abc'*30000); (self.folder/'b').write_bytes(b'\0'*1000)
        (self.folder/'zero').touch()
        self.original=self.contents(self.folder)
        self.password='StrongPass!1234'; self.report=lambda x:None
    @staticmethod
    def contents(root):
        return {str(p.relative_to(root)):None if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*')}
    def lock(self):
        f.lock_folder(self.folder,self.archive,self.recovery,self.password,lambda:None,self.report)
    def unlock(self,password=None):
        f.unlock_folder(self.folder,self.archive,self.recovery,password or self.password,lambda:None,self.report)
    def test_roundtrip(self):
        self.lock(); self.assertTrue(self.archive.is_file()); self.assertFalse(self.folder.exists()); self.unlock()
        self.assertEqual(self.contents(self.folder),self.original); self.assertFalse(self.archive.exists()); self.assertFalse(f.restore_journal(self.folder).exists())
    def test_exact_original_folder_name(self):
        target=self.root/'Tien Profile test'; self.folder.rename(target); self.folder=target
        self.archive=self.root/(target.name+'.lock'); self.recovery=self.root/(target.name+'.lock-recovery')
        self.lock(); self.unlock()
        self.assertEqual(self.contents(target),self.original)
        self.assertFalse(self.archive.exists()); self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith('Tien Profile')],['Tien Profile test'])
    def test_wrong_published_name_preserves_archive_and_journal(self):
        self.lock(); original=self.archive.read_bytes(); move=f.move_new
        wrong=self.root/(self.folder.name+'t32')
        def wrong_name(src,dest): move(src,wrong if dest==self.folder else dest)
        with mock.patch.object(f,'move_new',side_effect=wrong_name):
            with self.assertRaisesRegex(RuntimeError,'Không xác nhận được thư mục'):
                self.unlock()
        self.assertEqual(self.archive.read_bytes(),original)
        self.assertEqual(self.contents(wrong),self.original)
        self.assertTrue(f.restore_journal(self.folder).exists())
    def test_destination_collision_keeps_existing_and_archive(self):
        self.lock(); original=self.archive.read_bytes()
        create=f.private_stage
        def collision(path):
            create(path); self.folder.mkdir(); (self.folder/'existing').write_text('keep')
        with mock.patch.object(f,'private_stage',side_effect=collision):
            self.assertRaises(FileExistsError,self.unlock)
        self.assertEqual((self.folder/'existing').read_text(),'keep')
        self.assertEqual(self.archive.read_bytes(),original)
    def test_short_new_password_rejected(self):
        self.password='short'; self.assertRaises(ValueError,self.lock); self.assertEqual(self.contents(self.folder),self.original); self.assertFalse(self.archive.exists())
    def test_final_ciphertext_corruption_preserves_source(self):
        orig=f.move_new
        def tamper(src,dest):
            orig(src,dest)
            if dest==self.archive:
                with dest.open('r+b') as stream: stream.seek(-1,2); data=stream.read(1); stream.seek(-1,2); stream.write(bytes([data[0]^1]))
        with mock.patch.object(f,'move_new',side_effect=tamper): self.assertRaises(f.InvalidTag,self.lock)
        self.assertEqual(self.contents(self.folder),self.original); self.assertTrue(self.archive.is_file())
    def test_wrong_password_no_plaintext(self):
        self.lock(); self.assertRaises(f.InvalidTag,self.unlock,'wrong'); self.assertFalse(self.folder.exists()); self.assertFalse(list(self.root.glob('.lock-restore-*'))); self.assertFalse(f.restore_journal(self.folder).exists())
    def test_new_file_after_snapshot_is_preserved(self):
        orig=f.snapshot
        def mutate(root,*a,**kw):
            result=orig(root,*a,**kw)
            if root==self.recovery: (root/'new').write_text('late')
            return result
        with mock.patch.object(f,'snapshot',side_effect=mutate): self.assertRaises(RuntimeError,self.lock)
        self.assertEqual((self.recovery/'new').read_text(),'late'); self.assertTrue(self.archive.exists())
    def test_late_changed_file_not_deleted(self):
        orig=f.snapshot
        def mutate(root,*a,**kw):
            result=orig(root,*a,**kw)
            if root==self.recovery: (root/'zero').write_bytes(b'late change')
            return result
        with mock.patch.object(f,'snapshot',side_effect=mutate): self.assertRaises(RuntimeError,self.lock)
        self.assertEqual((self.recovery/'zero').read_bytes(),b'late change'); self.assertTrue(self.archive.exists())
    def test_restore_journal_precedes_plaintext(self):
        self.lock(); orig=f.private_stage
        def check(stage):
            j=f.restore_journal(self.folder); self.assertTrue(j.exists()); self.assertEqual(json.loads(j.read_text())['stage'],str(stage)); orig(stage)
            self.assertEqual(stage.stat().st_mode&0o777,0o700)
        with mock.patch.object(f,'private_stage',side_effect=check): self.unlock()
        self.assertEqual(self.contents(self.folder),self.original)
    def test_interrupted_journal_blocks_unlock(self):
        self.lock(); j=f.restore_journal(self.folder); j.parent.mkdir(parents=True); j.write_text('{}')
        self.assertRaises(RuntimeError,self.unlock); self.assertTrue(j.exists()); self.assertTrue(self.archive.exists())
    def test_legacy_orphan_blocks_unlock_and_preserves_data(self):
        self.lock(); p=self.root/'.lock-restore-old'; p.mkdir(); (p/'plain').write_text('do not remove')
        self.assertRaises(RuntimeError,self.unlock); self.assertEqual((p/'plain').read_text(),'do not remove')
    def test_restore_io_failure_preserves_archive(self):
        self.lock(); original=self.archive.read_bytes()
        with mock.patch.object(f.RestoreQueue,'write_batch',side_effect=OSError('simulated write failure')), mock.patch.object(f,'restore_settings',return_value=(2,f.BLOCK,f.RESTORE_RAM)):
            self.assertRaises(OSError,self.unlock)
        self.assertEqual(self.archive.read_bytes(),original); self.assertFalse(self.folder.exists()); self.assertFalse(list(self.root.glob('.lock-restore-*')))
    def test_private_stage_failed_before_decryption(self):
        self.lock(); original=self.archive.read_bytes()
        with mock.patch.object(f,'private_stage',side_effect=PermissionError('DACL')): self.assertRaises(PermissionError,self.unlock)
        self.assertEqual(self.archive.read_bytes(),original); self.assertFalse(self.folder.exists())
    def test_chrome_no_path_fallback(self):
        with mock.patch.dict(os.environ,{},clear=True), mock.patch.object(f.shutil,'which',return_value='malicious/chrome.exe'):
            self.assertRaises(ValueError,f.find_chrome,'')
    def test_chrome_root_auto_acl_consent(self):
        (self.folder/'Local State').write_text('{}')
        profile=self.folder/'Default'; profile.mkdir()
        (profile/'Preferences').write_text('{}')
        expected=self.contents(self.folder); ask=mock.Mock(side_effect=AssertionError('unexpected popup'))
        with mock.patch.object(f,'source_acl_warning',return_value=True):
            f.lock_folder(self.folder,self.archive,self.recovery,self.password,lambda:None,self.report,ask=ask)
        ask.assert_not_called(); self.unlock(); self.assertEqual(self.contents(self.folder),expected)
    def test_individual_chrome_profile_auto_acl_consent(self):
        (self.root/'Local State').write_text('{}')
        (self.folder/'Preferences').write_text('{}')
        ask=mock.Mock(side_effect=AssertionError('unexpected popup'))
        with mock.patch.object(f,'source_acl_warning',return_value=True):
            f.lock_folder(self.folder,self.archive,self.recovery,self.password,lambda:None,self.report,ask=ask)
        ask.assert_not_called(); self.assertTrue(self.archive.is_file())
    def test_regular_folder_auto_acl_consent(self):
        ask=mock.Mock(side_effect=AssertionError('unexpected popup')); log=mock.Mock()
        with mock.patch.object(f,'source_acl_warning',return_value=True) as check:
            f.lock_folder(self.folder,self.archive,self.recovery,self.password,lambda:None,log,ask=ask)
        check.assert_called_once(); ask.assert_not_called()
        self.assertTrue(any('Tự động chấp thuận' in call.args[0] for call in log.call_args_list))
        self.unlock(); self.assertEqual(self.contents(self.folder),self.original)
    def test_auto_acl_consent_without_callback(self):
        with mock.patch.object(f,'source_acl_warning',return_value=True):
            self.lock()
        self.unlock(); self.assertEqual(self.contents(self.folder),self.original)
    def test_source_acl_inspection_failure_still_blocks_lock(self):
        ask=mock.Mock(side_effect=AssertionError('unexpected popup'))
        with mock.patch.object(f,'source_acl_warning',side_effect=PermissionError('ACL inspection denied')):
            with self.assertRaises(PermissionError):
                f.lock_folder(self.folder,self.archive,self.recovery,self.password,lambda:None,self.report,ask=ask)
        ask.assert_not_called(); self.assertEqual(self.contents(self.folder),self.original)
        self.assertFalse(self.archive.exists()); self.assertFalse(self.recovery.exists())
    def test_private_acl_no_consent_popup(self):
        ask=mock.Mock(side_effect=AssertionError('unexpected popup')); log=mock.Mock()
        with mock.patch.object(f,'source_acl_warning',return_value=False):
            f.lock_folder(self.folder,self.archive,self.recovery,self.password,lambda:None,log,ask=ask)
        ask.assert_not_called(); self.assertFalse(any('Tự động chấp thuận' in call.args[0] for call in log.call_args_list))
        self.unlock(); self.assertEqual(self.contents(self.folder),self.original)
    def test_invalid_chrome_markers_rejected_for_cache_cleanup(self):
        (self.folder/'Local State').write_text('invalid JSON')
        profile=self.folder/'Default'; profile.mkdir(); (profile/'Preferences').write_text('{}')
        with self.assertRaises(ValueError): f.cache_scope(str(self.folder))
        (self.folder/'Local State').write_text('{}'); (profile/'Preferences').write_text('[]')
        with self.assertRaises(ValueError): f.cache_scope(str(self.folder))
    def test_chrome_marker_link_rejected_for_cache_cleanup(self):
        marker=self.root/'marker'; marker.write_text('{}'); (self.folder/'Local State').symlink_to(marker)
        profile=self.folder/'Default'; profile.mkdir(); (profile/'Preferences').write_text('{}')
        with self.assertRaises(ValueError): f.cache_scope(str(self.folder))
    def test_chrome_marker_access_failure_blocks_cache_cleanup(self):
        with mock.patch.object(f,'cache_marker',side_effect=PermissionError('marker denied')):
            with self.assertRaises(PermissionError): f.cache_scope(str(self.folder))
    def test_cache_allowlist_unchanged(self):
        self.assertEqual(f.PROFILE_CACHES,('Cache','Code Cache','GPUCache','Media Cache','DawnGraphiteCache','DawnWebGPUCache'))
        self.assertNotIn('GPUPersistentCache',f.ROOT_CACHES)

class RenameBufferTests(unittest.TestCase):
    def test_utf16_buffer_with_terminator(self):
        for name in (r'C:\Users\Admin\Documents\Tien Profile test',r'C:\test\Tiến 🗂️',r'C:\x'):
            with self.subTest(name=name):
                raw=f.rename_info_buffer(name).raw
                length_offset=16 if ctypes.sizeof(ctypes.c_void_p)==8 else 8
                name_offset=length_offset+4
                expected=name.encode('utf-16-le')
                self.assertEqual(struct.unpack_from('<I',raw,length_offset)[0],len(expected))
                self.assertEqual(raw[name_offset:name_offset+len(expected)+2],expected+b'\0\0')
                self.assertEqual(raw[:length_offset],b'\0'*length_offset)
    def test_actual_handle_name_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'Tien Profile test'; p.mkdir()
            with mock.patch.object(f,'held_directory_path',return_value=r'C:\test\Tien Profile testt32'):
                self.assertRaisesRegex(RuntimeError,'Tên thư mục sau giải mã không đúng',f.verify_published_directory,p,p.lstat(),123)

class BuildLockTests(unittest.TestCase):
    @staticmethod
    def make_wheel(directory, name='setuptools', version='84.2.1', *, nested=True,
                   root=True, extra_root=False, mismatch=False):
        filename = directory / f'{name}-{version}-py3-none-any.whl'
        with zipfile.ZipFile(filename, 'w') as z:
            if root:
                z.writestr(f'{name}-{version}.dist-info/METADATA',
                           f'Metadata-Version: 2.1\nName: {"wrong" if mismatch else name}\nVersion: {version}\n')
            if nested:
                z.writestr(f'{name}/_vendor/packaging-25.0.dist-info/METADATA',
                           'Name: packaging\nVersion: 25.0\n')
            if extra_root:
                z.writestr('other-1.0.dist-info/METADATA', 'Name: other\nVersion: 1.0\n')
        return filename

    def test_wheel_metadata_ignores_vendored_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            wheel = self.make_wheel(Path(tmp))
            self.assertEqual(b.wheel_metadata(wheel), ('setuptools', '84.2.1'))

    def test_wheel_metadata_rejects_missing_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            wheel = self.make_wheel(Path(tmp), root=False)
            self.assertRaises(RuntimeError, b.wheel_metadata, wheel)

    def test_wheel_metadata_rejects_multiple_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            wheel = self.make_wheel(Path(tmp), extra_root=True)
            self.assertRaises(RuntimeError, b.wheel_metadata, wheel)

    def test_wheel_metadata_rejects_identity_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            wheel = self.make_wheel(Path(tmp), mismatch=True)
            self.assertRaises(RuntimeError, b.wheel_metadata, wheel)

    def test_prepare_with_vendored_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); wheels = root/'wheels'; candidate = root/'candidate'; lock = root/'lock'
            def download(cmd):
                directory = Path(cmd[cmd.index('--dest')+1])
                for name, version in [('cryptography', '50.0.0'), ('pyinstaller', '6.0.0'), ('setuptools', '84.2.1')]:
                    self.make_wheel(directory, name, version, nested=name=='setuptools')
            with mock.patch.multiple(b, ROOT=root, WHEELS=wheels, CANDIDATE=candidate, APPROVED=lock), mock.patch.object(b.subprocess, 'check_call', side_effect=download):
                b.prepare()
                self.assertFalse(lock.exists())
                self.assertEqual(len(candidate.read_text().splitlines()), 3)
                self.assertIn('setuptools==84.2.1 --hash=sha256:', candidate.read_text())
                lock.write_text(candidate.read_text())
                b.approved_lock()

    def test_build_rejects_unapproved_or_mismatching_wheel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); wheels=root/'wheels'; wheels.mkdir(); lock=root/'lock'
            with mock.patch.object(b,'APPROVED',lock), mock.patch.object(b,'WHEELS',wheels):
                self.assertRaises(RuntimeError,b.approved_lock)
                (wheels/'a.whl').write_bytes(b'a'); (wheels/'b.whl').write_bytes(b'b')
                lock.write_text('cryptography==1 --hash=sha256:'+b.sha256(wheels/'a.whl')+'\npyinstaller==2 --hash=sha256:'+b.sha256(wheels/'b.whl')+'\n')
                b.approved_lock(); (wheels/'a.whl').write_bytes(b'evil'); self.assertRaises(RuntimeError,b.approved_lock)

class OneClickBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.wheels = self.root/'wheels'; self.candidate = self.root/'candidate'; self.lock = self.root/'lock'
        patch = mock.patch.multiple(b, ROOT=self.root, WHEELS=self.wheels, CANDIDATE=self.candidate, APPROVED=self.lock)
        patch.start(); self.addCleanup(patch.stop)

    def prepare_fake(self):
        self.wheels.mkdir()
        rows = []
        for name in ('cryptography','pyinstaller'):
            wheel = BuildLockTests.make_wheel(self.wheels, name, '1.0')
            rows.append(f'{name}==1.0 --hash=sha256:{b.sha256(wheel)}')
        self.candidate.write_text('\n'.join(rows)+'\n', encoding='utf-8')

    def test_first_run_prepares_and_builds_after_approval(self):
        def approve(candidate):
            self.assertFalse(self.lock.exists()); self.assertEqual(candidate,self.candidate.read_text()); return True
        with mock.patch.object(b,'prepare',side_effect=self.prepare_fake) as prep, mock.patch.object(b,'build',side_effect=b.approved_lock) as build:
            self.assertTrue(b.one_click(approve)); prep.assert_called_once(); build.assert_called_once()
        self.assertEqual(self.lock.read_text(),self.candidate.read_text())

    def test_cancel_preserves_wheels_without_build(self):
        self.prepare_fake()
        with mock.patch.object(b,'build') as build:
            self.assertFalse(b.one_click(lambda _:False)); build.assert_not_called()
        self.assertFalse(self.lock.exists()); self.assertTrue(self.wheels.exists())

    def test_subsequent_build_skips_preparation_and_approval(self):
        self.prepare_fake(); self.lock.write_text(self.candidate.read_text())
        approve=mock.Mock()
        with mock.patch.object(b,'prepare') as prep, mock.patch.object(b,'build') as build:
            self.assertTrue(b.one_click(approve)); prep.assert_not_called(); build.assert_called_once(); approve.assert_not_called()

    def test_modified_approved_wheel_blocks_build(self):
        self.prepare_fake(); self.lock.write_text(self.candidate.read_text()); original=self.lock.read_bytes()
        next(self.wheels.glob('*.whl')).write_bytes(b'tampered')
        with mock.patch.object(b,'build') as build, mock.patch.object(b,'prepare') as prep:
            self.assertRaises(RuntimeError,b.one_click,lambda _:True); build.assert_not_called(); prep.assert_not_called()
        self.assertEqual(self.lock.read_bytes(),original)

    def test_candidate_change_during_review_blocks_approval(self):
        self.prepare_fake()
        def approve(_):
            self.candidate.write_text('changed'); return True
        with mock.patch.object(b,'build') as build:
            self.assertRaises(RuntimeError,b.one_click,approve); build.assert_not_called()
        self.assertFalse(self.lock.exists())

    def test_wheel_change_during_review_blocks_approval(self):
        self.prepare_fake()
        def approve(_):
            next(self.wheels.glob('*.whl')).write_bytes(b'tampered'); return True
        with mock.patch.object(b,'build') as build:
            self.assertRaises(RuntimeError,b.one_click,approve); build.assert_not_called()
        self.assertFalse(self.lock.exists())

    def test_incomplete_wheelhouse_not_overwritten(self):
        self.wheels.mkdir()
        with mock.patch.object(b,'prepare') as prep, mock.patch.object(b,'build') as build:
            self.assertRaises(RuntimeError,b.one_click,lambda _:True); prep.assert_not_called(); build.assert_not_called()
        self.assertTrue(self.wheels.exists())

if __name__=='__main__': unittest.main(verbosity=2)
