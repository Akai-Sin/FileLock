"""Test-only bridge to the *unmodified* legacy FileLock.py in the ZIP.

Only public test fixture bytes are passed over stdin/stdout. No app settings,
user folders, password database or protection APIs are touched.
"""
import hashlib
import io
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / 'legacy' / 'FileLock-legacy.zip'
FIXTURE = ROOT / 'tests' / 'fixtures' / 'python-v1.tar'
PASS = 'Fixture-mật-khẩu-2026'
sys.path.insert(0, str(ARCHIVE) + '/FileLock')
import FileLock as legacy

if not str(legacy.__file__).startswith(str(ARCHIVE)):
    raise RuntimeError('Unexpected legacy module origin')
if legacy.Cipher is None:
    raise RuntimeError('Missing cryptography test dependency')


def main():
    expected = FIXTURE.read_bytes()
    if sys.argv[1:] == ['encode']:
        with tempfile.TemporaryFile('w+b') as output:
            with legacy.EncryptedWriter(output, PASS) as writer:
                writer.write(expected)
                if writer.finish() != hashlib.sha256(expected).digest():
                    raise RuntimeError('Legacy writer digest mismatch')
            output.seek(0)
            sys.stdout.buffer.write(output.read())
    elif sys.argv[1:] == ['decode']:
        archive = sys.stdin.buffer.read(len(expected) + legacy.HEADER_SIZE + 17)
        if len(archive) != len(expected) + legacy.HEADER_SIZE + 16:
            raise ValueError('Unexpected fixture length')
        with legacy.EncryptedReader(io.BytesIO(archive), PASS) as reader:
            decoded = reader.read()
            if not reader.done or decoded != expected:
                raise ValueError('Legacy reader did not authenticate expected TAR')
        sys.stdout.buffer.write(decoded)
    else:
        raise SystemExit('Usage: legacy_interop.py encode|decode')


if __name__ == '__main__':
    main()
