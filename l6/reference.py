"""Validate the external ANSI application before comparing it with local builds."""
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build import DIGEST, SIZE, ROOT, sha, check


def original(path):
    if not path.is_file():
        raise SystemExit('Supply the original ANSI 1.0.23.6 application with REF=/path/to/archive.zip or REF=/path/to/application.bin')
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            files = [f for f in archive.infolist() if f.filename.lower().endswith('.bin')]
            check(len(files) == 1 and files[0].file_size == SIZE, 'Unexpected input archive')
            data = archive.read(files[0])
    else:
        check(path.stat().st_size == SIZE, 'Wrong reference size')
        data = path.read_bytes()
    check(len(data) == SIZE and sha(data) == DIGEST, 'Wrong reference SHA-256. Need stock ANSI 1.0.23.6.')
    return data


if __name__ == '__main__':
    data = original(Path(sys.argv[1] if len(sys.argv) == 2 else ''))
    output = ROOT / 'build' / 'reference.bin'
    output.parent.mkdir(exist_ok=True)
    output.write_bytes(data)
    print('Verified reference', len(data), sha(data))
