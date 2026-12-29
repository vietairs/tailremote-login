"""TRL2 installer payload and standard Deflate ZIP release packaging.

  package_payload.py payload <bundle folder> <packed file>
  package_payload.py zip <bundle folder> <zip file>
  package_payload.py unpack <setup.exe> <empty folder>    takes the files out of a finished installer
"""
import io
import lzma
from pathlib import Path
import struct
import sys
import tarfile
import zipfile
import zlib

MASK = 0xffffffff
MAX_SIZE = 128 * 1024 * 1024
HEADER = '<4sBIQ9I'
PROPERTIES = 48  # lc, lp and pb of FILTER in one byte
RT_RCDATA, PAYLOAD_RESOURCE = 10, 201  # as in SetupBootstrap.c and release.ps1
FILTER = dict(id=lzma.FILTER_LZMA1, preset=9 | lzma.PRESET_EXTREME,
              dict_size=16 * 1024 * 1024, lc=3, lp=0, pb=1,
              mf=lzma.MF_BT2, nice_len=80, depth=64)


class RangeEncoder:
    def __init__(self):
        self.low, self.range, self.cache, self.pending = 0, MASK, 0, 1
        self.data = bytearray()
        self.probs = [1024] * 258

    def shift(self):
        lo, carry = self.low & MASK, self.low >> 32
        if lo < 0xff000000 or carry:
            self.data.append((self.cache + carry) & 255)
            self.data.extend(bytes([(255 + carry) & 255]) * (self.pending - 1))
            self.cache, self.pending = lo >> 24, 0
        self.pending += 1
        self.low = (lo << 8) & MASK

    def bit(self, model, bit):
        p = self.probs[model]
        bound = (self.range >> 11) * p
        if bit:
            self.low += bound
            self.range -= bound
            self.probs[model] -= p >> 5
        else:
            self.range = bound
            self.probs[model] += (2048 - p) >> 5
        if self.range < 1 << 24:
            self.range <<= 8
            self.shift()

    def finish(self):
        for _ in range(5):
            self.shift()
        return bytes(self.data)


def bcj2_split(data):
    main, call, jump = bytearray(), bytearray(), bytearray()
    rc = RangeEncoder()
    pos, prev = 0, 0
    while pos < len(data):
        b = data[pos]
        main.append(b)
        pos += 1
        if b in (0xe8, 0xe9) or (prev == 0x0f and b & 0xf0 == 0x80):
            model = prev + 2 if b == 0xe8 else int(b == 0xe9)
            convert = False
            if pos + 4 <= len(data):
                rel = struct.unpack_from('<i', data, pos)[0]
                target = pos + 4 + rel
                convert = 0 <= target < len(data) and -(1 << 27) <= rel < (1 << 27)
            rc.bit(model, int(convert))
            if convert:
                (call if b == 0xe8 else jump).extend(struct.pack('>I', target & MASK))
                prev = data[pos + 3]
                pos += 4
                continue
        prev = b
    return bytes(main), bytes(call), bytes(jump), rc.finish()


def bcj2_join(streams):
    main, call, jump, selector = streams
    pos = [0, 0]
    out = bytearray()
    code, ran, at, prev = int.from_bytes(selector[1:5], 'big'), MASK, 5, 0
    probs = [1024] * 258
    for b in main:
        out.append(b)
        if b in (0xe8, 0xe9) or (prev == 0x0f and b & 0xf0 == 0x80):
            model = prev + 2 if b == 0xe8 else int(b == 0xe9)
            bound = (ran >> 11) * probs[model]
            bit = code >= bound
            if bit:
                ran -= bound
                code -= bound
                probs[model] -= probs[model] >> 5
            else:
                ran = bound
                probs[model] += (2048 - probs[model]) >> 5
            if ran < 1 << 24:
                ran <<= 8
                code = ((code << 8) | selector[at]) & MASK
                at += 1
            if bit:
                st = int(b != 0xe8)
                v = int.from_bytes((call, jump)[st][pos[st]:pos[st] + 4], 'big')
                pos[st] += 4
                v = (v - len(out) - 4) & MASK
                out.extend(struct.pack('<I', v))
                prev = v >> 24
                continue
        prev = b
    assert pos == [len(call), len(jump)] and at == len(selector) and code == 0
    return out


def pdata_region(data):
    """Accept only a complete sorted x64 PE exception table in .pdata."""
    if len(data) < 64 or data[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', data, 60)[0]
    if pe > len(data) - 24 or data[pe:pe + 6] != b'PE\0\0\x64\x86':
        return None
    sections, opt = struct.unpack_from('<H', data, pe + 6)[0], pe + 24
    optsize = struct.unpack_from('<H', data, pe + 20)[0]
    table = opt + optsize
    if optsize < 144 or table > len(data) or sections > (len(data) - table) // 40:
        return None
    if data[opt:opt + 2] != b'\x0b\x02' or struct.unpack_from('<I', data, opt + 108)[0] < 4:
        return None
    rva, size = struct.unpack_from('<II', data, opt + 136)
    if not size or size % 12:
        return None
    for i in range(sections):
        sec = table + 40 * i
        if data[sec:sec + 8].rstrip(b'\0') != b'.pdata':
            continue
        va, rawsize, offset = struct.unpack_from('<III', data, sec + 12)
        if rva < va or rva - va > rawsize or size > rawsize - (rva - va):
            return None
        offset += rva - va
        if offset > len(data) or size > len(data) - offset:
            return None
        last = -1
        for at in range(offset, offset + size, 12):
            begin, end, unwind = struct.unpack_from('<III', data, at)
            if begin <= last or end <= begin or not unwind:
                return None
            last = begin
        return offset, size // 12
    return None


def pdata_apply(data, records, restore=False):
    for offset, count in records:
        prev, unwind = 0, 0
        for at in range(offset, offset + count * 12, 12):
            a, b, c = struct.unpack_from('<III', data, at)
            if restore:
                prev, unwind = (prev + a) & MASK, (unwind + c) & MASK
                values = prev, (prev + b) & MASK, unwind
            else:
                values = (a - prev) & MASK, (b - a) & MASK, (c - unwind) & MASK
                prev, unwind = a, c
            struct.pack_into('<III', data, at, *values)


def encode(raw, records=()):
    if not 0 < len(raw) <= MAX_SIZE:
        raise ValueError('Payload size exceeds format limit')
    filtered = bytearray(raw)
    pdata_apply(filtered, records)
    streams = bcj2_split(filtered)
    packed = [lzma.compress(s, format=lzma.FORMAT_RAW, filters=[FILTER]) for s in streams[:3]]
    packed.append(streams[3])
    check = bcj2_join(tuple(lzma.decompress(s, format=lzma.FORMAT_RAW, filters=[FILTER])
                            for s in packed[:3]) + (packed[3],))
    pdata_apply(check, records, restore=True)
    if check != raw:
        raise ValueError('TRL2 round trip failed')
    header = struct.pack(HEADER, b'TRL2', PROPERTIES, FILTER['dict_size'], len(raw),
                         *(len(s) for s in streams[:3]), *(len(s) for s in packed),
                         zlib.crc32(raw), len(records))
    return header + b''.join(struct.pack('<II', *r) for r in records) + b''.join(packed)


def decode(packed):
    """Undoes `encode`. Raises ValueError for everything that `encode` did not write."""
    size = struct.calcsize(HEADER)
    if packed[:4] != b'TRL2':
        raise ValueError('The packed part does not begin with TRL2')
    if len(packed) < size:
        raise ValueError('The packed part is too short')
    _, properties, dict_size, raw_size, *numbers = struct.unpack_from(HEADER, packed)
    stream_sizes, packed_sizes, crc, count = numbers[:3], numbers[3:7], numbers[7], numbers[8]
    if (properties, dict_size) != (PROPERTIES, FILTER['dict_size']) or not 0 < raw_size <= MAX_SIZE:
        raise ValueError('The packed part has another form')
    at = size + 8 * count
    if sum(stream_sizes) != raw_size or at + sum(packed_sizes) != len(packed):
        raise ValueError('The sizes in the packed part do not fit')
    records, end = [], 0
    for place in range(size, at, 8):
        offset, entries = struct.unpack_from('<II', packed, place)
        if not entries or offset < end or offset + entries * 12 > raw_size:
            raise ValueError('A table in the packed part is in a wrong place')
        records.append((offset, entries))
        end = offset + entries * 12

    parts = []
    for length in packed_sizes:
        parts.append(packed[at:at + length])
        at += length
    streams = []
    for part, length in zip(parts[:3], stream_sizes):
        # One byte more than wanted shows a part that is too long, without unpacking all of it.
        stream = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[FILTER]).decompress(part, length + 1)
        if len(stream) != length:
            raise ValueError('A packed part has another length')
        streams.append(stream)
    raw = bcj2_join((*streams, parts[3]))
    if len(raw) != raw_size:
        raise ValueError('The unpacked files have another length')
    pdata_apply(raw, records, restore=True)
    if zlib.crc32(raw) != crc:
        raise ValueError('The checksum of the unpacked files is wrong')
    return bytes(raw)


def installer_payload(data):
    """The packed part that Windows takes from an installer: resource 201 of type 10.

    A search for the letters TRL2 is not enough. The unpacking code has them too, and another
    packed part can be in front of the right one."""
    if len(data) < 64 or data[:2] != b'MZ':
        raise ValueError('This is no 64-bit Windows program')
    pe = struct.unpack_from('<I', data, 60)[0]
    if data[pe:pe + 6] != b'PE\0\0\x64\x86' or data[pe + 24:pe + 26] != b'\x0b\x02':
        raise ValueError('This is no 64-bit Windows program')
    count, opt = struct.unpack_from('<H', data, pe + 6)[0], pe + 24
    table = opt + struct.unpack_from('<H', data, pe + 20)[0]
    has_resources = struct.unpack_from('<I', data, opt + 108)[0] > 2
    root, size = struct.unpack_from('<II', data, opt + 128) if has_resources else (0, 0)
    sections = [struct.unpack_from('<III', data, table + 40 * i + 12) for i in range(count)]

    def read(rva, length):
        for start, stored, offset in sections:
            if start <= rva and length <= stored - (rva - start):
                part = data[offset + rva - start:offset + rva - start + length]
                if len(part) == length:
                    return part
        raise ValueError('A resource is outside of the file')

    def rows(folder, number=None):
        named, numbered = struct.unpack('<HH', read(root + folder + 12, 4))
        table = read(root + folder + 16, 8 * (named + numbered))
        for key, value in struct.iter_unpack('<II', table[8 * named:]):
            if number is None or key == number:
                yield value

    found = []
    if root and size:
        for numbers in rows(0, RT_RCDATA):
            for languages in rows(numbers & 0x7fffffff, PAYLOAD_RESOURCE):
                found += rows(languages & 0x7fffffff)
    if not found:
        raise ValueError('The installer has no packed part in resource 201')
    if len(found) > 1:
        raise ValueError('The installer has more than one packed part in resource 201')
    if found[0] & 0x80000000:
        raise ValueError('Resource 201 has another form')
    return read(*struct.unpack('<II', read(root + found[0], 8)))


def unpack(setup, folder):
    raw = decode(installer_payload(setup.read_bytes()))
    if folder.exists() and any(folder.iterdir()):
        raise ValueError(f'The folder is not empty: {folder}')
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        for member in archive:
            name = member.name
            if not member.isreg():
                raise ValueError(f'Not a normal file: {name!r}')
            parts = name.split('/')
            if any(part in ('', '.', '..') for part in parts) or any(sign in name for sign in '\\:\0'):
                raise ValueError(f'A path leaves the folder or has another form: {name!r}')
            if name.lower() in files:
                raise ValueError(f'Two files have the same path: {name!r}')
            files[name.lower()] = parts, archive.extractfile(member).read()
        # The reader also stops at a damaged entry, and says nothing.
        if raw[archive.offset:].strip(b'\0'):
            raise ValueError('There is something after the last file, or a damaged entry')
    if not files:
        raise ValueError('The installer has no files')
    for parts, data in files.values():
        path = folder.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as out:
            out.write(data)


def files_in(bundle):
    return sorted((p for p in bundle.rglob('*') if p.is_file()),
                  key=lambda p: (p.suffix.lower() not in ('.exe', '.com', '.dll'),
                                 p.suffix.lower(), p.as_posix()))


def payload(bundle, dst):
    tar = io.BytesIO()
    records = []
    with tarfile.open(fileobj=tar, mode='w', format=tarfile.USTAR_FORMAT) as tf:
        for path in files_in(bundle):
            arc = path.relative_to(bundle.parent).as_posix()
            if len(arc.encode('utf-8')) >= 100:
                raise ValueError(f'Tar path exceeds 99 bytes: {arc}')
            data = path.read_bytes()
            region = pdata_region(data)
            if region:
                records.append((tf.offset + 512 + region[0], region[1]))
            ti = tarfile.TarInfo(arc)
            ti.size, ti.mode = len(data), 0o644
            tf.addfile(ti, io.BytesIO(data))
    dst.write_bytes(encode(tar.getvalue(), records))


def portable_zip(bundle, dst):
    import zopfli.zlib
    entries = []
    with dst.open('wb') as out:
        for path in files_in(bundle):
            data = path.read_bytes()
            arc = path.relative_to(bundle.parent).as_posix()
            zi = zipfile.ZipInfo.from_file(path, arc)
            zi.compress_type, zi.CRC, zi.file_size = 8, zlib.crc32(data), len(data)
            comp = zopfli.zlib.compress(data, numiterations=15, blocksplittingmax=0)[2:-4]
            zi.compress_size, zi.header_offset = len(comp), out.tell()
            out.write(zi.FileHeader(zip64=False))
            out.write(comp)
            entries.append(zi)
        offset = out.tell()
        for zi in entries:
            dt = zi.date_time
            date = (dt[0] - 1980) << 9 | dt[1] << 5 | dt[2]
            time = dt[3] << 11 | dt[4] << 5 | dt[5] // 2
            # FileHeader chooses UTF-8 for names outside CP437.
            name, flags = zi._encodeFilenameFlags()
            out.write(struct.pack('<4s6H3I5H2I', b'PK\x01\x02',
                                  zi.create_system << 8 | zi.create_version, zi.extract_version,
                                  flags, 8, time, date, zi.CRC, zi.compress_size, zi.file_size,
                                  len(name), 0, 0, 0, zi.internal_attr, zi.external_attr, zi.header_offset))
            out.write(name)
        size = out.tell() - offset
        out.write(struct.pack('<4s4H2IH', b'PK\x05\x06', 0, 0, len(entries), len(entries), size, offset, 0))
    with zipfile.ZipFile(dst) as archive:
        for path in files_in(bundle):
            if archive.read(path.relative_to(bundle.parent).as_posix()) != path.read_bytes():
                raise ValueError(f'ZIP round trip failed: {path.name}')


if __name__ == '__main__':
    command = {'payload': payload, 'zip': portable_zip, 'unpack': unpack}[sys.argv[1]]
    if command is not unpack:
        command(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        try:
            unpack(Path(sys.argv[2]), Path(sys.argv[3]))
        except (ValueError, OSError, AssertionError, IndexError, struct.error, lzma.LZMAError, tarfile.TarError) as error:
            sys.exit(f'Error: {sys.argv[2]}: {error or type(error).__name__}')
