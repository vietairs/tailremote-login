"""Run codec contracts against generated release payloads and malformed inputs.

  test_package_payload.py [<test_lzma_bcj.exe>]

Without the test program, which exists on Windows only, it tests only `unpack`.
"""
import io
from pathlib import Path
import lzma
import random
import struct
import subprocess
import sys
import tarfile
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / 'package_payload.py'
sys.path.insert(0, str(SCRIPT.parent))
from package_payload import FILTER, encode, payload, pdata_region, portable_zip

RCDATA, PAYLOAD = 10, 201


def setup_file(resources, code=b''):
    """A small x64 program with these resources: (type, number, language, bytes). `code` is outside of them."""
    code = code.ljust(512, b'\0')
    code += bytes(-len(code) % 512)
    rva = 0x1000 + (len(code) + 0xfff) // 0x1000 * 0x1000
    tree = {}
    for kind, number, language, data in resources:
        tree.setdefault(kind, {}).setdefault(number, []).append((language, data))

    # Three levels of folders (type, number, language), then the places of the data, then the data.
    folders, entries, blobs = [], [], []
    size = 16 + 8 * len(tree) + sum(16 + 8 * len(numbers) for numbers in tree.values()) \
        + sum(16 + 8 * len(rows) for numbers in tree.values() for rows in numbers.values())
    data_at = size + 16 * len(resources)

    def folder(rows):
        return struct.pack('<IIHHHH', 0, 0, 0, 0, 0, len(rows)) + b''.join(struct.pack('<II', *row) for row in rows)

    second = 16 + 8 * len(tree)
    third = second + sum(16 + 8 * len(numbers) for numbers in tree.values())
    folders.append(folder([(kind, 0x80000000 | (second + sum(16 + 8 * len(n) for n in list(tree.values())[:i])))
                           for i, kind in enumerate(tree)]))
    lowest = []
    for numbers in tree.values():
        rows = []
        for number, languages in numbers.items():
            rows.append((number, 0x80000000 | third))
            third += 16 + 8 * len(languages)
            here = []
            for language, data in languages:
                here.append((language, size + 16 * len(entries)))
                entries.append(struct.pack('<IIII', rva + data_at + sum(map(len, blobs)), len(data), 0, 0))
                blobs.append(data + bytes(-len(data) % 8))
            lowest.append(folder(here))
        folders.append(folder(rows))
    section = b''.join(folders + lowest + entries + blobs)
    raw = section + bytes(-len(section) % 512)

    head = bytearray(1024)
    head[:2] = b'MZ'
    struct.pack_into('<I', head, 60, 64)
    head[64:70] = b'PE\0\0\x64\x86'
    struct.pack_into('<HH', head, 70, 2, 0)
    struct.pack_into('<H', head, 84, 240)
    struct.pack_into('<H', head, 88, 0x20b)
    struct.pack_into('<I', head, 88 + 108, 16)
    if resources:
        struct.pack_into('<II', head, 88 + 112 + 16, rva, len(section))
    head[328:336] = b'.text\0\0\0'
    struct.pack_into('<IIII', head, 336, len(code), 0x1000, len(code), 1024)
    head[368:376] = b'.rsrc\0\0\0'
    struct.pack_into('<IIII', head, 376, len(section), rva, len(raw), 1024 + len(code))
    return bytes(head) + code + raw


def example_program():
    """A program with a table that `payload` packs in its own way."""
    pe = bytearray(1024)
    pe[:2] = b'MZ'
    struct.pack_into('<I', pe, 60, 64)
    pe[64:70] = b'PE\0\0\x64\x86'
    struct.pack_into('<H', pe, 70, 1)
    struct.pack_into('<H', pe, 84, 240)
    struct.pack_into('<H', pe, 88, 0x20b)
    struct.pack_into('<I', pe, 196, 16)
    struct.pack_into('<II', pe, 224, 0x1000, 36)
    pe[328:336] = b'.pdata\0\0'
    struct.pack_into('<III', pe, 340, 0x1000, 512, 512)
    for at, entry in enumerate(((100, 150, 0xfffffff0), (150, 270, 32), (300, 310, 16))):
        struct.pack_into('<III', pe, 512 + at * 12, *entry)
    return pe


def tar_of(members):
    """A tar file with these members: (name, bytes) or a finished TarInfo."""
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in members:
            info = name if isinstance(name, tarfile.TarInfo) else tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return tar.getvalue()


def packed_tar(members):
    return encode(tar_of(members))


def test_unpack():
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        bundle = root / 'in' / 'TailRemote'
        (bundle / 'Web').mkdir(parents=True)
        calls = b''.join(b'\x90\xe8' + struct.pack('<i', -6 - i * 12) + b'\x0f\x85' + struct.pack('<i', -12 - i * 12)
                         for i in range(150))
        (bundle / 'TailRemote.exe').write_bytes(bytes(example_program()) + calls)
        (bundle / 'tailremote.com').write_bytes(calls)
        (bundle / 'Web' / 'index.html').write_text('<p>page</p>', encoding='utf-8')
        payload(bundle, root / 'payload')
        good = (root / 'payload').read_bytes()
        assert good[:4] == b'TRL2' and struct.unpack_from('<I', good, 49)[0] == 1, 'the example has one table'
        other = packed_tar([('TailRemote/other.txt', b'another part')])
        count = 0

        def unpack(data, prepare=None):
            nonlocal count
            count += 1
            setup, target = root / f'setup-{count}.exe', root / f'out-{count}'
            setup.write_bytes(data)
            if prepare:
                prepare(target)
            result = subprocess.run([sys.executable, str(SCRIPT), 'unpack', str(setup), str(target)],
                                    capture_output=True, text=True, encoding='utf-8', errors='replace')
            files = {path.relative_to(target).as_posix(): path.read_bytes()
                     for path in target.rglob('*') if path.is_file()} if target.is_dir() else {}
            return result, files

        def accepts(name, data, prepare=None):
            result, files = unpack(data, prepare)
            wanted = {path.relative_to(bundle.parent).as_posix(): path.read_bytes()
                      for path in bundle.rglob('*') if path.is_file()}
            assert result.returncode == 0, f'{name}: {result.stderr}'
            assert files == wanted, f'{name}: other files came out: {sorted(files)}'

        def refuses(name, text, data, prepare=None):
            result, files = unpack(data, prepare)
            assert result.returncode != 0, f'{name}: it was accepted'
            assert text in result.stderr and 'Traceback' not in result.stderr, f'{name}: {result.stderr}'
            assert not files or prepare, f'{name}: files were written: {sorted(files)}'

        accepts('good setup file', setup_file([(RCDATA, PAYLOAD, 0, good)]))
        accepts('empty folder is there', setup_file([(RCDATA, PAYLOAD, 0, good)]), lambda target: target.mkdir())
        accepts('another packed part in front of it', setup_file(
            [(RCDATA, 7, 0, other), (RCDATA, PAYLOAD, 0, good), (24, 1, 1033, b'<xml/>'), (24, PAYLOAD, 0, other)], other))

        for at in (4, 5, 9, 17, 29, 45, 49, 53, 70, len(good) // 2, len(good) - 1):
            changed = bytearray(good)
            changed[at] ^= 1
            refuses(f'byte {at} changed', 'Error: ', setup_file([(RCDATA, PAYLOAD, 0, bytes(changed))]))
        refuses('last byte is missing', 'Error: ', setup_file([(RCDATA, PAYLOAD, 0, good[:-1])]))
        refuses('one byte more', 'Error: ', setup_file([(RCDATA, PAYLOAD, 0, good + b'\0')]))
        refuses('start alone', 'Error: ', setup_file([(RCDATA, PAYLOAD, 0, good[:20])]))
        refuses('no resources', 'no packed part', setup_file([], good))
        refuses('another number', 'no packed part', setup_file([(RCDATA, 202, 0, good)], good))
        refuses('another type', 'no packed part', setup_file([(24, PAYLOAD, 0, good)], good))
        refuses('two languages', 'more than one', setup_file([(RCDATA, PAYLOAD, 0, good), (RCDATA, PAYLOAD, 1033, other)]))
        refuses('another start', 'TRL2', setup_file([(RCDATA, PAYLOAD, 0, b'TRL1' + good[4:])]))
        refuses('no program', 'no 64-bit Windows program', good)
        whole = setup_file([(RCDATA, PAYLOAD, 0, good)])
        for cut in (0, 1, 63, 80, 200, 340, 1024, 1600, len(whole) // 2):
            refuses(f'cut after {cut} bytes', 'Error: ', whole[:cut])

        for name in ('../out.txt', 'TailRemote/../../out.txt', '/out.txt', 'C:/out.txt', '..\\out.txt', 'a/./b', 'a//b'):
            refuses(f'path {name}', 'path', setup_file([(RCDATA, PAYLOAD, 0, packed_tar([(name, b'x')]))]))
        refuses('one path two times', 'path', setup_file([(RCDATA, PAYLOAD, 0, packed_tar([('a/B', b'x'), ('a/b', b'y')]))]))
        link = tarfile.TarInfo('TailRemote/link')
        link.type, link.linkname = tarfile.SYMTYPE, '../../out.txt'
        refuses('link', 'normal file', setup_file([(RCDATA, PAYLOAD, 0, packed_tar([(link, b'')]))]))

        # The reader of tar files stops without a word at such places. So nobody would look at the rest.
        two = tar_of([('TailRemote/a.txt', b'x'), ('TailRemote/b.txt', b'y')])
        damaged = bytearray(two)
        damaged[1024] ^= 1
        refuses('damaged name of the second file', 'after the last file', setup_file([(RCDATA, PAYLOAD, 0, encode(bytes(damaged)))]))
        refuses('files after the end', 'after the last file', setup_file([(RCDATA, PAYLOAD, 0, encode(two + two))]))

        def full(target):
            target.mkdir()
            (target / 'old.txt').write_text('old')
        refuses('folder with a file', 'not empty', setup_file([(RCDATA, PAYLOAD, 0, good)]), full)
    print('PASS: unpack takes the packed part that Windows takes, and refuses damaged ones')


def main():
    test_unpack()
    if len(sys.argv) < 2:
        print('Not tested: the codec contracts. They need the path of test_lzma_bcj.exe')
        return
    harness = sys.argv[1]
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        pe = example_program()
        assert pdata_region(pe) == (512, 3)
        for cut in range(len(pe)):
            region = pdata_region(pe[:cut])
            assert region is None or region == (512, 3)
        invalid = bytearray(pe)
        struct.pack_into('<I', invalid, 524, 99)
        assert pdata_region(invalid) is None
        rng = random.Random(912)
        cases = [(b'x', ()), (b'\x0f\x80\xe8\xe9' * 45, ()),
                 (bytes(pe), ((512, 3),)), (rng.randbytes(900), ())]
        code = b''.join(b'\x90\xe8' + struct.pack('<i', -6 - i * 12) +
                        b'\x0f\x85' + struct.pack('<i', -12 - i * 12) for i in range(150))
        cases.append((code, ()))
        for index, (raw, records) in enumerate(cases):
            rawpath, payload = root / 'raw', root / 'payload'
            rawpath.write_bytes(raw)
            payload.write_bytes(encode(raw, records))
            subprocess.run([harness, '--verify-trl2', str(payload), str(rawpath)], check=True)
            filters = [dict(id=lzma.FILTER_X86), FILTER]
            payload.write_bytes(struct.pack('<4sBIQ', b'TRL1', 48, FILTER['dict_size'], len(raw)) +
                                lzma.compress(raw, format=lzma.FORMAT_RAW, filters=filters))
            subprocess.run([harness, '--verify-trl1', str(payload), str(rawpath)], check=True)
        bundle = root / 'TailRemote'
        bundle.mkdir()
        (bundle / 'TailRemote.exe').write_bytes(pe)
        (bundle / '测试.txt').write_bytes(code)
        portable_zip(bundle, root / 'portable.zip')
        print('PASS: TRL2, TRL1, pdata, fuzz and Zopfli ZIP contracts')


if __name__ == '__main__':
    main()
