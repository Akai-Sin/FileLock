"""Optional Windows acceptance smoke test. Only synthetic files in a new temp dir.
Run on Windows/NTFS: python -m unittest -v test_windows_ntfs
A failed test leaves its directory for investigation instead of discarding evidence.
"""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch, Mock
import FileLock as f


@unittest.skipUnless(os.name=='nt','Requires real Windows/NTFS')
class WindowsNTFS(unittest.TestCase):
    def test_protected_roundtrip(self):
        root=Path(tempfile.mkdtemp(prefix='FileLock-NTFS-test-')).absolute()
        folder=root/'Tien Profile test'; folder.mkdir(); (folder/'empty').mkdir()
        (folder/'small').write_bytes(b'hello')
        (folder/'large').write_bytes(b'abc'*3*1024*1024)
        archive=root/(folder.name+'.lock'); recovery=root/(folder.name+'.lock-recovery')
        expected={p.name:hashlib.sha256(p.read_bytes()).digest() for p in folder.iterdir() if p.is_file()}
        guard=None; passed=False
        try:
            with patch.object(f,'cfg_path',return_value=root/'config/settings.json'):
                guard=f.WinArchiveProtection(); pw='SyntheticStrongPass!'
                ask=Mock(side_effect=AssertionError('unexpected ACL popup'))
                f.lock_folder(folder,archive,recovery,pw,lambda:None,print,guard,ask)
                ask.assert_not_called()
                self.assertFalse(folder.exists()); self.assertFalse(recovery.exists()); self.assertTrue(archive.is_file())
                with self.assertRaises(f.InvalidTag):
                    f.unlock_folder(folder,archive,recovery,'incorrect',lambda:None,print,guard)
                self.assertFalse(list(root.glob('.lock-restore-*')))
                f.unlock_folder(folder,archive,recovery,pw,lambda:None,print,guard)
                self.assertEqual(expected,{p.name:hashlib.sha256(p.read_bytes()).digest() for p in folder.iterdir() if p.is_file()})
                self.assertTrue((folder/'empty').is_dir()); self.assertFalse(archive.exists())
                self.assertEqual([p.name for p in root.iterdir() if p.name.startswith('Tien Profile')], ['Tien Profile test'])
                self.assertFalse(f.restore_journal(folder).exists()); passed=True
        finally:
            if guard is not None: guard.close()
            if passed: shutil.rmtree(root)
            else: print('Synthetic test evidence preserved at:',root)

if __name__=='__main__': unittest.main(verbosity=2)
