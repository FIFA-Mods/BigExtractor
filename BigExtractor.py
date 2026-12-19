"""EA BIG Extractor. Windows, Python 3.8+ and PyQt5."""
from __future__ import annotations
from contextlib import ExitStack
import ctypes as ct
import fnmatch
import hashlib
import io
import lzma
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile
import threading
import time
import zlib
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache

APP_DIR = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
DEFAULT_CATALOG = APP_DIR / "FCO4-Hashes.ini"
MiB = 1024 * 1024
BITS = ct.sizeof(ct.c_void_p)*8
OODLE_NAME = f"oo2core_{9 if BITS == 64 else 4}_win{BITS}.dll"
LIMIT = (1024 if BITS == 64 else 256) * MiB
REF = (b'\x10\xfb', b'\x90\xfb', b'\x11\xfb', b'\x91\xfb')
# Profiles from FIFA-Mods/EASF (datax), using the original tool's game mapping.
PROFILES = {
    "FIFA 15 / FIFA 16": bytes.fromhex("249bf27af5d7487b1578d833f2de39b5"),
    "FIFA Online 4 / FC Online 4": bytes.fromhex("3e52bd9af8a1c429f7b63c867e4c51da"),
    "Other games (EASF default)": bytes.fromhex("249185e3707bd883cea5c511f5d467f2"),
}
AUTO = "Automatic (check known profiles)"


class Cancelled(Exception):
    pass


class MissingOodle(ValueError):
    pass


def checked(data, expected, label):
    if len(data) != expected:
        raise ValueError(f"{label} produced {len(data):,} bytes, expected {expected:,}")
    return data


def check_limit(n):
    if n > LIMIT:
        raise ValueError(f"Single in-memory layer exceeds the {LIMIT//MiB} MiB safety limit")


def aes_decrypt(data, key):
    """Decrypt a datax buffer using the Windows CNG AES provider, CBC + PKCS#7."""
    dll = ct.WinDLL("bcrypt.dll")
    alg, handle = ct.c_void_p(), ct.c_void_p()

    def ok(status):
        if status:
            raise ValueError(f"Windows AES error 0x{status & 0xffffffff:08X}")

    ok(dll.BCryptOpenAlgorithmProvider(ct.byref(alg), "AES", None, 0))
    try:
        mode = ct.create_unicode_buffer("ChainingModeCBC")
        ok(dll.BCryptSetProperty(alg, "ChainingMode", mode, ct.sizeof(mode), 0))
        ok(dll.BCryptGenerateSymmetricKey(alg, ct.byref(handle), None, 0, key, len(key), 0))
        result = ct.create_string_buffer(len(data))
        size = ct.c_ulong()
        iv = ct.create_string_buffer(key, 16)
        status = dll.BCryptDecrypt(handle, data, len(data), None, iv, 16, result,
                                   len(data), ct.byref(size), 1)
        if status == -1073741762:  # STATUS_DATA_ERROR (invalid padding)
            return None
        ok(status)
        return result[:size.value]
    finally:
        if handle:
            dll.BCryptDestroyKey(handle)
        dll.BCryptCloseAlgorithmProvider(alg, 0)


def easf(data, profile):
    if len(data) < 64 or len(data) % 16 or data[8:16] != b'datax   ':
        raise ValueError("Invalid or unsupported EASF header (expected datax)")
    size = int.from_bytes(data[4:8], 'big')
    for name in (PROFILES if profile == AUTO else [profile]):
        plain = aes_decrypt(data[48:], PROFILES[name])
        if plain is None or len(plain) < size:
            continue
        plain = plain[:size]
        if hashlib.sha256(plain[:32]).digest() == data[16:48]:
            return plain
    raise ValueError("EASF decryption or digest check failed. Check the game profile and archive.")


def copy_match(out, distance, length):
    if not 0 < distance <= len(out):
        raise ValueError("Invalid back-reference")
    start = len(out) - distance
    if length <= distance:
        out.extend(out[start:start+length])
    else:
        out.extend((out[start:] * ((length + distance - 1) // distance))[:length])


def refpack(data, expected=None):
    if data.startswith(REF):
        w = 4 if data[0] & 128 else 3
        i = 2 + (data[0] & 1) * w
        size = int.from_bytes(data[i:i+w], 'big')
        i += w
        if expected is not None and size != expected:
            raise ValueError("RefPack and chunk sizes disagree")
    elif expected is not None:
        i, size = 0, expected
    else:
        raise ValueError("Missing RefPack header")
    check_limit(size)
    out = bytearray()
    while i < len(data):
        cmd = data[i]
        i += 1
        if cmd >= 0xe0:
            end = cmd >= 0xfc
            literals = (cmd & 3) if end else ((cmd & 31) + 1) * 4
            out.extend(data[i:i+literals])
            i += literals
            if end or len(out) > size:
                break
            continue
        if cmd < 0x80:
            literals = cmd & 3
            length = ((cmd >> 2) & 7) + 3
            distance = ((cmd & 0x60) << 3) + data[i] + 1
            i += 1
        elif cmd < 0xc0:
            literals = data[i] >> 6
            length = (cmd & 63) + 4
            distance = ((data[i] & 63) << 8) + data[i+1] + 1
            i += 2
        else:
            literals = cmd & 3
            length = ((cmd & 12) << 6) + data[i+2] + 5
            distance = ((cmd & 16) << 12) + (data[i] << 8) + data[i+1] + 1
            i += 3
        out.extend(data[i:i+literals])
        i += literals
        copy_match(out, distance, length)
        if len(out) > size:
            break
    if i > len(data):
        raise ValueError("Truncated RefPack data")
    return bytes(checked(out, size, "RefPack"))


def lz4_block(data, expected):
    i, out = 0, bytearray()

    def run(n):
        nonlocal i
        if n == 15:
            while True:
                v = data[i]
                i += 1
                n += v
                if v < 255:
                    break
        return n

    while i < len(data):
        token = data[i]
        i += 1
        n = run(token >> 4)
        if i+n > len(data) or len(out)+n > expected:
            raise ValueError("Invalid LZ4 literal")
        out.extend(data[i:i+n])
        i += n
        if i == len(data):
            break
        dist = data[i] + (data[i+1] << 8)
        i += 2
        n = 4 + run(token & 15)
        if len(out)+n > expected:
            raise ValueError("Invalid LZ4 length")
        copy_match(out, dist, n)
    return bytes(checked(out, expected, "LZ4"))


def xmem(data, expected):
    """Wrap Xbox LZX frames as a single in-memory CAB for Windows FDI."""
    frames = bytearray()
    p = total = count = 0
    while total < expected:
        if data[p] == 255:
            plain, packed = struct.unpack_from(">HH", data, p+1)
            p += 5
        else:
            plain, packed = 32768, struct.unpack_from(">H", data, p)[0]
            p += 2
        if not packed or not 0 < plain <= 32768 or p+packed > len(data):
            raise ValueError("Invalid XMem frame")
        frames.extend(struct.pack("<IHH", 0, packed, plain))
        frames.extend(data[p:p+packed])
        p += packed
        total += plain
        count += 1
    if total != expected or count > 65535:
        raise ValueError("Incorrect XMem frame count or size")

    # Header, one folder, one file ("x") and CFDATA records.
    header = struct.pack("<4sIIIII BBHHHHH", b"MSCF", 0, 62+len(frames), 0,
                         44, 0, 3, 1, 1, 1, 0, 1, 0)
    entry = struct.pack("<IIHHHH2s", total, 0, 0, 0, 0, 0, b"x\0")
    ptr, num, uint, ip = ct.c_void_p, ct.c_int, ct.c_uint, ct.c_ssize_t
    cab, crt = ct.CDLL("cabinet.dll", winmode=0x800), ct.CDLL("msvcrt.dll", winmode=0x800)
    create = cab.FDICreate
    create.restype = ptr
    create.argtypes = [ptr]*7 + [num, ptr]
    cab.FDICopy.argtypes = [ptr, ct.c_char_p, ct.c_char_p, num, ptr, ptr, ptr]
    cab.FDIDestroy.argtypes = [ptr]

    @ct.CFUNCTYPE(ip, ct.c_char_p, num, num)
    def open_file(name, flags, mode):
        src.seek(0)
        return 1

    @ct.CFUNCTYPE(uint, ip, ptr, uint)
    def read_file(handle, buf, size):
        part = src.read(size)
        ct.memmove(buf, part, len(part))
        return len(part)

    @ct.CFUNCTYPE(uint, ip, ptr, uint)
    def write_file(handle, buf, size):
        if dst.tell()+size > expected:
            return 0xffffffff
        return dst.write(ct.string_at(buf, size))

    @ct.CFUNCTYPE(num, ip)
    def close_file(handle):
        return 0

    @ct.CFUNCTYPE(num, ip, num, num)
    def seek_file(handle, offset, origin):
        return src.seek(offset, origin)

    @ct.CFUNCTYPE(ip, num, ptr)
    def notify(kind, info):
        return 2 if kind == 2 else int(kind == 3)

    for bits in (17, 16, 18, 15, 19, 20, 21):
        folder = struct.pack("<IHH", 62, count, (bits << 8) | 3)
        src = io.BytesIO(header + folder + entry + frames)
        dst = io.BytesIO()
        err = (num * 3)()
        ctx = create(crt.malloc, crt.free, open_file, read_file, write_file,
                     close_file, seek_file, -1, err)
        if not ctx:
            raise ValueError("Windows FDI unavailable")
        try:
            if cab.FDICopy(ctx, b"x.cab", b"", 0, notify, None, None) and dst.tell() == total:
                return dst.getvalue()
        finally:
            cab.FDIDestroy(ctx)
    raise ValueError(f"Windows could not decode XMem LZX (FDI {err[0]})")

@lru_cache(maxsize=1)
def oodle_library():
    choices = []
    for file in APP_DIR.glob(f"oo2core_*_win{BITS}.dll"):
        match = re.fullmatch(rf"oo2core_(\d+)_win{BITS}\.dll", file.name, re.I)
        if match:
            choices.append((int(match[1]), file))
    if not choices:
        raise MissingOodle(f"Oodle compressed data needs {OODLE_NAME} or a compatible "
                           f"oo2core_*_win{BITS}.dll. Place a trusted copy beside the EXE or .py and retry.")
    try:
        dll = ct.WinDLL(str(max(choices)[1]))
        try:
            func = dll.OodleLZ_Decompress
        except AttributeError:
            if BITS == 64:
                raise
            func = getattr(dll, "_OodleLZ_Decompress@56")
    except (OSError, AttributeError) as exc:
        raise MissingOodle(f"Cannot load the Oodle {BITS}-bit DLL: {exc}") from exc
    p, s, i = ct.c_void_p, ct.c_ssize_t, ct.c_int
    func.argtypes = [p, s, p, s, i, i, i, p, s, p, p, p, s, i]
    func.restype = s
    return func


def oodle(data, expected):
    decode = oodle_library()
    out = ct.create_string_buffer(expected + 64)
    n = decode(data, len(data), out, expected, 1, 0, 0, None, 0, None, None, None, 0, 3)
    if n != expected:
        raise ValueError("Oodle decoding failed. Check the file and DLL version.")
    return out[:n]


def unlzma(data, size):
    # FIFA 16 uses raw LZMA1 without a properties header or end marker.
    options = [(0, 0x5d)]
    if len(data) > 5 and data[0] < 225:
        options.extend([(5, data[0]), (13, data[0])])
    for skip, prop in options:
        try:
            filters = [dict(id=lzma.FILTER_LZMA1, dict_size=max(4096, size),
                            lc=prop % 9, lp=prop // 9 % 5, pb=prop // 45)]
            obj = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
            result = obj.decompress(data[skip:], max_length=size)
            if len(result) == size:
                return result
        except (ValueError, lzma.LZMAError):
            pass
    raise ValueError("Invalid or unsupported LZMA chunk")


def unzstd(data, size):
    try:
        from compression import zstd
    except ImportError:
        import zstandard
        return zstandard.ZstdDecompressor().decompress(data, max_output_size=size)
    dec = zstd.ZstdDecompressor()
    out = dec.decompress(data, max_length=size+1)
    if not dec.eof:
        raise ValueError("Incomplete Zstandard chunk")
    return out


def inflate(data, size):
    dec = zlib.decompressobj(-15)
    out = dec.decompress(data, size+1)
    if not dec.eof:
        raise ValueError("Incomplete DEFLATE chunk")
    return out


DECODERS = {
    b'chunkzip': inflate, b'chunklzx': xmem, b'chunlzma': unlzma,
    b'chunkref': refpack, b'chunkunc': lambda data, size: data,
    b'chunklz4': lz4_block, b'chunzstd': unzstd, b'chunoodl': oodle,
}


def read_exact(stream, n):
    return checked(stream.read(n), n, "Read")


def chunks(stream, length, stop):
    start = stream.tell()

    def read(n):
        if stream.tell() - start + n > length:
            raise ValueError("Truncated chunk container")
        return read_exact(stream, n)

    tag, v, first = struct.unpack(">8sII", read(16))
    modern = v <= 2
    if modern:
        total = first
        block, count, align, _, _ = struct.unpack(">5I", read(20))
        if not align:
            align = 16
        if align & (align-1) or align > MiB:
            raise ValueError("Invalid chunk alignment")
    else:
        total, block = v, first
    if not block:
        raise ValueError("Zero chunk size")
    left = total
    while left:
        if stop():
            raise Cancelled()
        if modern:
            read((start - stream.tell() - 8) % align)
            packed, mode = struct.unpack(">II", read(8))
        else:
            packed, mode = struct.unpack(">I", read(4))[0], None
        size = min(left, block)
        check_limit(max(packed, size))
        data = read(packed)
        if mode != 4:
            data = DECODERS[tag](data, size)
        yield checked(data, size, tag.decode())
        left -= size


def wrapper(head):
    if head.startswith(REF):
        return "RefPack"
    if head.startswith(b'EASF'):
        return "EASF"
    if head[:8] in DECODERS:
        return head[:8].decode()
    if re.fullmatch(rb"chun[a-z0-9]{4}", head[:8]) and head[8:11] == bytes(3):
        raise ValueError(f"Unknown chunk compression {head[:8]!r}")
    return None


def unwrap(src, length, profile, stop, stats, stack):
    """Return a seekable stream positioned at the payload, keeping temporaries in stack."""
    for depth in range(9):
        if stop():
            raise Cancelled()
        start = src.tell()
        kind = wrapper(read_exact(src, min(16, length)))
        src.seek(start)
        if not kind:
            return src, length
        if depth == 8:
            raise ValueError("Too many nested compression layers")
        if kind.startswith("chun"):
            dest = stack.enter_context(tempfile.SpooledTemporaryFile(max_size=8*MiB))
            for block in chunks(src, length, stop):
                dest.write(block)
            length = dest.tell()
            dest.seek(0)
        else:
            check_limit(length)
            buf = read_exact(src, length)
            plain = easf(buf, profile) if kind == "EASF" else refpack(buf)
            dest = stack.enter_context(io.BytesIO(plain))
            length = len(plain)
            del buf, plain
        stats[kind] += 1
        src = dest
    raise AssertionError


@dataclass(frozen=True)
class Entry:
    name: str
    offset: int
    size: int
    file_id: int | None = None


def entries(src, length):
    src.seek(0)
    h = read_exact(src, min(length, 16))
    if h.startswith(b'\xc0\xfb') and len(h) >= 6:
        base, width = 6, 3
        end, count = struct.unpack_from(">HH", h, 2)
        end += 4
        label = "C0FB"
    elif len(h) == 16 and re.fullmatch(rb"BIG[F0-9]", h[:4]):
        label = h[:4].decode()
        base = 16
        width = 4 if label in ("BIGF", "BIG0") else int(label[3])
        count, end = struct.unpack_from(">II", h, 8)
    else:
        raise ValueError(f"Unsupported archive header {h[:8]!r}")
    ls = min(width, 4)
    if (not base <= end <= length or end > 256*MiB or count > 2_000_000
            or count*(width+ls+2) > end-base):
        raise ValueError("Invalid or oversized BIG table of contents")
    src.seek(base)
    toc = read_exact(src, end-base)
    pos, items = 0, []
    for index in range(count):
        off = int.from_bytes(toc[pos:pos+width], 'big')
        pos += width
        size = int.from_bytes(toc[pos:pos+ls], 'big')
        pos += ls
        boundary = toc.find(b'\0', pos, pos+32768)
        if boundary <= pos:
            raise ValueError(f"Invalid filename at entry {index+1}")
        raw = toc[pos:boundary]
        pos = boundary+1
        try:
            name = raw.decode('utf-8')
        except UnicodeDecodeError:
            name = raw.decode('cp1252', errors='replace')
        items.append(Entry(name.replace('\\', '/'), off, size))
    return label, items


# FC Online uses external ViV4 indexes. DJB2 here identifies archive paths.
def filename_id(name):
    result = 5381
    for byte in name.replace('\\', '/').lower().encode('utf-8'):
        result = (result*33 + byte) & 0xffffffffffffffff
    return result


def read_bh(data, payload_length=None):
    if len(data) < 16 or data[:4] != b'ViV4':
        raise ValueError("Expected an FC Online ViV4 directory")
    count, end = struct.unpack_from(">II", data, 8)
    if count > 2_000_000 or not 16 + 20*count <= end <= len(data):
        raise ValueError("Invalid ViV4 directory length or count")
    rows = list(struct.iter_unpack('>IIIQ', data[16:16+20*count]))
    if payload_length is not None:
        for pos, size, _, _ in rows:
            if size and (pos < 32 or pos+size > payload_length):
                raise ValueError("BH offsets do not fit this BIG. Check the region and game version.")
    return sorted(rows)


def load_catalog(log, catalog=DEFAULT_CATALOG):
    names, headers = {}, {}
    line_pattern = re.compile(r'([0-9a-fA-F]{16})\s*[:=]\s*(.+)')

    def add(file):
        target = names
        invalid = 0
        with file.open('r', encoding='utf-8-sig') as src:
            for raw in src:
                line = raw.strip()
                if not line or line.startswith((';', '#')):
                    continue
                if line.lower() in ('[bh]', '[files]'):
                    target = headers if line.lower() == '[bh]' else names
                    continue
                match = line_pattern.fullmatch(line)
                if match:
                    key, value = match.groups()
                    target[int(key, 16)] = value.replace('\\', '/')
                else:
                    invalid += 1
        if invalid:
            log(f"FC Online  |  Ignored {invalid:,} invalid lines in {file.name}")

    if catalog is None:
        log("FC Online  |  No INI selected. Files will use hexadecimal IDs.")
    elif not catalog.is_file():
        raise ValueError(f"Filename catalog not found: {catalog}. Choose an INI or clear the field.")
    else:
        try:
            add(catalog)
        except UnicodeDecodeError as exc:
            raise ValueError(f"Save {catalog.name} as a UTF-8 INI and try again.") from exc
        if not names and not headers:
            raise ValueError(f"No valid mappings in {catalog.name}. Expected 16 hex digits, a colon and a path.")
        log(f"FC Online  |  {len(names):,} file mappings from {catalog}")
    return names, headers


def online_entries(rows, names, is_index, log):
    result, used = [], set()
    counts = Counter()
    for pos, size, _, key in rows:
        name = names.get(key)
        if name and name.casefold() not in used:
            counts['verified' if filename_id(name) == key else 'aliases'] += 1
        else:
            counts['unknown'] += 1
            name = f"_unknown/0x{key:016X}" + ('.bh' if is_index else '.bin')
            if name.casefold() in used:
                name = f"_unknown/0x{key:016X}_{pos:X}_{len(result)}" + ('.bh' if is_index else '.bin')
        used.add(name.casefold())
        result.append(Entry(name, pos, size, key))
    log(f"Names  |  {counts['verified']:,} verified   {counts['aliases']:,} aliases   "
        f"{counts['unknown']:,} unknown")
    return result


class OnlineReader:
    def __init__(self, job, log, stop, protected):
        self.job, self.log, self.stop = job, log, stop
        self.protected = protected
        self.catalog = None
        self.masters = {}

    def decode_index(self, path, offset=0, length=None):
        self.protected.add(path.resolve())
        with path.open('rb') as stream, ExitStack() as tmp:
            stream.seek(offset)
            if length is None:
                length = os.fstat(stream.fileno()).st_size
            if length > 64*MiB:
                raise ValueError("Oversized FC Online index")
            plain, n = unwrap(stream, length, self.job.profile, self.stop, Counter(), tmp)
            if n > 64*MiB:
                raise ValueError("Oversized decoded FC Online index")
            return read_exact(plain, n)

    def master(self, first):
        if first not in self.masters:
            second = first.with_name('data_second'+first.name[len('data_first'):])
            if not second.is_file():
                raise ValueError(f"{first.name} requires the matching {second.name} in the same folder")
            rows = read_bh(self.decode_index(second), first.stat().st_size)
            self.masters[first] = rows
        return self.masters[first]

    def pairs(self, path):
        first_re = r'data_first(?:_[a-z0-9]+)?\.big'
        selected = [p for p in self.job.sources if re.fullmatch(first_re, p.name, re.I)]
        local = [p for p in path.parent.glob('data_first*.big') if re.fullmatch(first_re, p.name, re.I)]
        return list(dict.fromkeys(selected or sorted(local)))

    def directory(self, path, stream, length):
        stream.seek(0)
        magic = stream.read(4)
        stream.seek(0)
        if magic.startswith((b'BIG', b'\xc0\xfb')):
            return entries(stream, length)
        if magic == b'ViV4' and re.fullmatch(r'data_second(?:_[a-z0-9]+)?\.big', path.name, re.I):
            if length > 64*MiB:
                raise ValueError("Oversized master directory")
            n = len(read_bh(read_exact(stream, length)))
            name = 'data_first'+path.stem[len('data_second'):]+'.bh'
            self.log(f"FC Online  |  Decrypted master index with {n:,} BH records")
            return "ViV4", [Entry(name, 0, length)]

        sidecar = path.with_suffix('.bh')
        is_index = bool(re.fullmatch(r'data_first(?:_[a-z0-9]+)?\.big', path.name, re.I))
        if sidecar != path and sidecar.is_file():
            rows = read_bh(self.decode_index(sidecar), length)
            self.log(f"FC Online  |  Sidecar {sidecar.name}")
        elif is_index:
            rows = self.master(path)
            self.log(f"FC Online  |  {path.name} contains BH directories")
        else:
            pairs = self.pairs(path)
            if not pairs:
                raise ValueError(f"Unsupported header {magic!r}. For FC Online, place the matching "
                                 "data_first and data_second BIGs or a .bh sidecar beside this file.")
            if len(pairs) > 1:
                raise ValueError("Multiple FC Online regions. Include just the matching data_first "
                                 "file in the input list with the payload, or provide its .bh sidecar.")
            first = pairs[0]
            lookup = 'data/' + sidecar.name.lower()
            key = filename_id(lookup)
            match = [r for r in self.master(first) if r[3] == key]
            if len(match) != 1:
                raise ValueError(f"No unique {lookup} in {first.name}. Check the archive name and region.")
            pos, size, _, _ = match[0]
            rows = read_bh(self.decode_index(first, pos, size), length)
            self.log(f"FC Online  |  {first.name}  →  {lookup}  →  {path.name}")
        if self.catalog is None:
            self.catalog = load_catalog(self.log, self.job.catalog)
        names, headers = self.catalog
        if is_index:
            headers = headers.copy()
            for p in path.parent.glob('*.big'):
                name = 'data/' + p.with_suffix('.bh').name.lower()
                headers[filename_id(name)] = name
        return "ViV4", online_entries(rows, headers if is_index else names, is_index, self.log)



def unquote(s):
    s = s.strip()
    if len(s) >= 2 and s[0] in ("'", '"') and s[-1] == s[0]:
        return s[1:-1]
    return s


def paths(lines):
    return list(dict.fromkeys(Path(s).expanduser().absolute() for line in lines.splitlines()
                              if (s := unquote(line))))


def make_filter(lines):
    tests = []
    for i, line in enumerate(lines.splitlines(), 1):
        f = unquote(line)
        if not f:
            continue
        if f.lower().startswith("re:"):
            try:
                if not f[3:]:
                    raise ValueError("empty expression")
                tests.append(('regex', re.compile(f[3:], re.I).search))
            except (ValueError, re.error) as ex:
                raise ValueError(f"Filter line {i}: {ex}") from ex
        else:
            f = f.replace('\\', '/').casefold()
            if any(c in f for c in '*?['):
                tests.append(('path' if '/' in f else 'name', re.compile(fnmatch.translate(f)).match))
            else:
                tests.append(('plain', f))

    def matches(name):
        if not tests:
            return True
        full = name.replace('\\', '/')
        lower = full.casefold()
        base = lower.rsplit('/', 1)[-1]
        for mode, test in tests:
            if mode == 'regex':
                if test(full) or test(full.rsplit('/', 1)[-1]):
                    return True
            elif mode == 'plain':
                if test in (lower if '/' in test else base):
                    return True
            else:
                target = lower if mode == 'path' else base
                if test(target) or test(os.path.splitext(target)[0]):
                    return True
        return False
    matches.hashes = {int(t, 16) for mode, t in tests
                      if mode == 'plain' and re.fullmatch(r'(?:0x)?[0-9a-f]{16}', t)}
    return matches


def safe_target(root, relative, inputs):
    parts = relative.replace('\\', '/').split('/')
    for part in parts:
        if (not part or part.endswith((' ', '.')) or re.search(r'[\x00-\x1f<>:"|?*]', part)
                or re.fullmatch(r'CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]',
                                part.split('.')[0].rstrip(), re.I)):
            raise ValueError("Unsafe or invalid Windows path")
    target = root
    for part in parts:
        target /= part
        try:
            info = target.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError("Output crosses a link or junction")
    if target in inputs or (target.parent == APP_DIR and target.suffix.lower() in
                            ('.exe', '.dll', '.py', '.pyd', '.pyw')):
        raise ValueError("Refusing to overwrite an input or write code into the tool folder")
    return target


def save_file(stream, size, target, replace, stop):
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix='.big-', suffix='.tmp',
                                     delete=False) as dst:
        temp = Path(dst.name)
        try:
            while size:
                if stop():
                    raise Cancelled()
                block = read_exact(stream, min(size, 2*MiB))
                dst.write(block)
                size -= len(block)
            dst.close()
            if stop():
                raise Cancelled()
            if replace:
                temp.replace(target)
            else:
                temp.rename(target)  # Windows fails if the destination already exists.
        finally:
            dst.close()
            temp.unlink(missing_ok=True)


@dataclass
class Job:
    sources: list
    output: Path | None
    separate: bool
    replace: bool
    profile: str
    match: object
    catalog: Path | None = DEFAULT_CATALOG if DEFAULT_CATALOG.is_file() else None


def run_job(job, log, progress, stop):
    preview = job.output is None
    root = None if preview else job.output.resolve()
    protected = {p.resolve() for p in job.sources}
    if job.catalog is not None:
        protected.add(job.catalog.resolve())
    count = Counter()
    online = OnlineReader(job, log, stop, protected)
    total = len(job.sources)
    last = 0
    shown = 0

    def failure(name, exc):
        count['errors'] += 1
        if isinstance(exc, MissingOodle):
            count['oodle'] += 1
            if count['oodle'] > 1:
                return
        if count['errors'] <= 100 or isinstance(exc, MissingOodle):
            log(f"Error  |  {name}  —  {str(exc) or type(exc).__name__}")
        elif count['errors'] == 101:
            log("Further errors are counted but hidden.")

    try:
        for i, path in enumerate(job.sources):
            if stop():
                raise Cancelled()
            stats = Counter()
            log(f"Opening  {path}")
            progress(i, total, f"Reading {path.name}")
            try:
                with ExitStack() as stack:
                    src = stack.enter_context(path.open("rb"))
                    archive, length = unwrap(src, os.fstat(src.fileno()).st_size,
                                             job.profile, stop, stats, stack)
                    label, listing = online.directory(path, archive, length)
                    hashes = getattr(job.match, 'hashes', set())
                    selected = [e for e in listing if e.file_id in hashes or job.match(e.name)]
                    count['archives'] += 1
                    count['matches'] += len(selected)
                    log(f"{label}  |  {len(selected):,} of {len(listing):,} entries match")
                    if not preview and job.separate:
                        safe_target(root, path.stem, protected).mkdir(parents=True, exist_ok=True)
                    names = []
                    for j, item in enumerate(selected):
                        if stop():
                            raise Cancelled()
                        if preview:
                            if shown < 500:
                                code = f"0x{item.file_id:016X}  " if item.file_id is not None else ""
                                names.append(f"  {code}{item.name}   ({item.size:,} bytes stored)")
                                shown += 1
                            continue
                        now = time.monotonic()
                        if now - last > 0.08:
                            progress(i+j/len(selected), total, f"{i+1}/{total}   {path.name}   ·   "
                                     f"{j+1:,}/{len(selected):,}   {item.name.rsplit('/',1)[-1]}")
                            last = now
                        try:
                            name = (path.stem + '/' if job.separate else '') + item.name
                            dest = safe_target(root, name, protected)
                            if dest.is_file() and not job.replace:
                                count['skipped'] += 1
                                continue
                            if item.size and item.offset+item.size > length:
                                raise ValueError("Entry extends beyond the end of the archive")
                            archive.seek(item.offset if item.size else 0)
                            with ExitStack() as temp:
                                plain, size = unwrap(archive, item.size, job.profile, stop, stats, temp)
                                save_file(plain, size, dest, job.replace, stop)
                            count['written'] += 1
                            count['bytes'] += size
                        except Cancelled:
                            raise
                        except Exception as ex:
                            failure(item.name, ex)
                    if names:
                        log('\n'.join(names))
                    if stats:
                        log("Decoded  |  " + "   ".join(f"{k} × {v:,}" for k,v in stats.items()))
            except Cancelled:
                raise
            except Exception as ex:
                failure(path.name, ex)
            progress(i+1, total, path.name)
    except Cancelled:
        count['cancelled'] = 1
    if preview and count['matches'] > shown:
        log(f"Preview limited to {shown:,} names. All matches count toward the total.")
    return count


def summary(count, preview):
    state = "Cancelled" if count['cancelled'] else ("Preview" if preview else "Finished")
    result = f"{state}   ·   {count['matches']:,} matched"
    if not preview:
        result += f"   ·   {count['written']:,} written   ·   {count['skipped']:,} skipped"
    return result + f"   ·   {count['errors']:,} errors"

from PyQt5.QtCore import Qt, QThread, pyqtSignal, QPointF
from PyQt5.QtGui import QColor, QIcon, QPainter, QPixmap, QPolygonF
from PyQt5.QtWidgets import (QApplication, QCheckBox, QComboBox, QFileDialog,
                             QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit,
                             QProgressBar, QPushButton, QVBoxLayout, QWidget)


def icon_pixmap():
    pix = QPixmap(256, 256)
    pix.fill(Qt.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(4, 4)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor('#124b9a'))
    p.drawRoundedRect(1, 1, 62, 62, 14, 14)
    for y, color in [(39, '#74b0f8'), (30, '#a7ddff'), (21, '#ffffff')]:
        p.setBrush(QColor(color))
        p.drawPolygon(QPolygonF([QPointF(10,y), QPointF(32,y-11),
                                 QPointF(54,y), QPointF(32,y+11)]))
    p.end()
    return pix


class ArchiveBox(QPlainTextEdit):
    def canInsertFromMimeData(self, mime):
        return mime.hasUrls() or super().canInsertFromMimeData(mime)

    def insertFromMimeData(self, mime):
        if mime.hasUrls():
            files = [u.toLocalFile() for u in mime.urls() if u.isLocalFile()]
            if files:
                self.appendPlainText('\n'.join(files))
        else:
            super().insertFromMimeData(mime)


class Worker(QThread):
    message = pyqtSignal(str)
    update = pyqtSignal(int, str)

    def __init__(self, job, parent):
        super().__init__(parent)
        self.job = job
        self.stop = threading.Event()
        self.result = Counter()

    def progress(self, current, total, name):
        self.update.emit(int(1000*current/total), name)

    def run(self):
        try:
            self.result = run_job(self.job, self.message.emit, self.progress, self.stop.is_set)
        except Exception as exc:
            self.result['errors'] += 1
            self.message.emit(f"Error  |  {exc}")


STYLE = """
QWidget { color: #1a2a42; font: 10pt "Segoe UI"; }
QWidget#window { background: #f5f7fb; }
QLabel#title { font: 600 16pt "Segoe UI"; }
QLabel#label { font-weight: 600; }
QLabel#hint { color: #516581; font-size: 9pt; }
QLabel#count { color: #1658aa; font-size: 9pt; }
QPlainTextEdit, QLineEdit, QComboBox {
    background: white; border: 1px solid #c3cfdf; border-radius: 6px;
    padding: 6px; selection-background-color: #1d5ab2; selection-color: white;
}
QComboBox, QLineEdit { min-height: 20px; padding-left: 9px; }
QPlainTextEdit:focus, QComboBox:focus, QLineEdit:focus { border-color: #2365bc; }
QPlainTextEdit#log { background: #eaf0f7; border-color: #d6e0ec; color: #344b67;
                      font: 9pt "Consolas"; }
QPushButton { background: white; border: 1px solid #c3cfdf; border-radius: 6px;
              min-height: 20px; padding: 6px 15px; font-weight: 600; }
QPushButton:hover { background: #eaf1fb; border-color: #8aa9cf; }
QPushButton:pressed { background: #d4e3fa; }
QPushButton:focus { border-color: #1d60c1; }
QPushButton#extract { background: #195bb5; color: white; border-color: #195bb5; min-width: 88px; }
QPushButton#extract:hover { background: #104992; }
QPushButton:disabled, QPushButton#extract:disabled { color: #8898ad; background: #e9eef5; border-color: #d6e0ec; }
QCheckBox { spacing: 6px; }
QProgressBar { background: #dce4ed; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; }
QProgressBar::chunk { border-radius: 3px; background: #1c65c6; }
"""


class Window(QWidget):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.setObjectName('window')
        self.setWindowTitle(f"EA BIG Extractor ({BITS}-bit)")
        self.setWindowIcon(QIcon(icon_pixmap()))
        self.setStyleSheet(STYLE)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 17, 22, 18)
        layout.setSpacing(8)

        def label(text, style='label'):
            obj = QLabel(text)
            obj.setObjectName(style)
            return obj

        def row(*widgets):
            box = QHBoxLayout()
            box.setSpacing(10)
            for widget in widgets:
                if widget is None:
                    box.addStretch(1)
                else:
                    box.addWidget(widget)
            layout.addLayout(box)
            return box

        self.form = []

        def button(text, action):
            obj = QPushButton(text)
            obj.clicked.connect(action)
            obj.setCursor(Qt.PointingHandCursor)
            self.form.append(obj)
            return obj

        mark = QLabel()
        mark.setPixmap(icon_pixmap().scaled(32, 32, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        row(mark, label("EA BIG Extractor", 'title'), None, label("BIG   /   VIV   /   GOB   /   DAT", 'hint'))
        layout.addSpacing(3)
        self.game = QComboBox()
        self.game.addItems([AUTO, *PROFILES])
        self.game.setToolTip("For FC Online, select the payload BIG. Keep its data_first and "
                             "data_second companions together in the same folder.")
        game_label = label("Game / encryption")
        catalog_label = label("Filename catalog")
        label_width = max(game_label.sizeHint().width(), catalog_label.sizeHint().width())
        for field_label in (game_label, catalog_label):
            field_label.setMinimumWidth(label_width)
        row(game_label, self.game).setStretch(1, 1)
        self.catalog = QLineEdit()
        self.catalog.setClearButtonEnabled(True)
        self.catalog.setPlaceholderText("FC Online INI (optional)  ·  Blank uses hash IDs")
        self.catalog.setToolTip("Select a UTF-8 filename catalog for FC Online. Clear to use hexadecimal IDs.")
        if DEFAULT_CATALOG.is_file():
            self.catalog.setText(str(DEFAULT_CATALOG))
            self.catalog.setCursorPosition(len(self.catalog.text()))
        self.browse_catalog = button("Browse…", self.pick_catalog)
        row(catalog_label, self.catalog, self.browse_catalog).setStretch(1, 1)
        layout.addSpacing(4)
        self.counter = label("0 files", 'count')
        self.inputs = ArchiveBox()
        self.inputs.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.inputs.setPlaceholderText('Paste or drop one archive per line, with or without quotes.')
        self.inputs.setMinimumHeight(72)
        self.inputs.textChanged.connect(self.update_count)
        self.browse_in = button("Browse…", self.pick_files)
        self.browse_in.setToolTip("Replace the list with one or more archives")
        row(label("Input archives"), self.counter, None, self.browse_in)
        layout.addWidget(self.inputs, 4)
        layout.addWidget(label("Output folder"))
        self.output = QLineEdit()
        self.output.setPlaceholderText("Choose a destination for extracted files")
        self.browse_out = button("Browse…", self.pick_folder)
        row(self.output, self.browse_out).setStretch(0, 1)
        self.separate = QCheckBox("Create a folder for each .big")
        self.separate.setChecked(True)
        self.replace = QCheckBox("Overwrite existing files")
        row(self.separate, None, self.replace)
        layout.addSpacing(5)
        row(label("Filter"), None, label("One rule per line  ·  Leave blank for all files", 'hint'))
        self.filters = QPlainTextEdit()
        self.filters.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.filters.setMinimumHeight(64)
        self.filters.setToolTip("For FC Online you can also paste a 16-digit hexadecimal file ID from Preview.")
        self.filters.setPlaceholderText("kit_\nkit_*_0\nre:^kit_[0-9]+_0_0\\.rx3$")
        layout.addWidget(self.filters, 3)
        layout.addWidget(label("Mix text, wildcards (* and ?) and re: expressions. Any matching rule includes the file.", 'hint'))
        layout.addSpacing(4)
        self.status = label("Ready")
        self.status.setTextFormat(Qt.PlainText)
        self.status.setMinimumWidth(0)
        layout.addWidget(self.status)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setTextVisible(False)
        self.bar.setValue(0)
        layout.addWidget(self.bar)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setObjectName('log')
        self.log.setMaximumBlockCount(2000)
        self.log.setPlaceholderText("Preview lists matching entries without writing files.")
        self.log.setMinimumHeight(70)
        layout.addWidget(self.log, 4)
        self.preview = button("Preview", lambda: self.start(True))
        self.extract = button("Extract", lambda: self.start(False))
        self.extract.setObjectName('extract')
        self.cancel = QPushButton("Cancel")
        self.cancel.clicked.connect(self.cancel_job)
        self.cancel.setEnabled(False)
        row(self.preview, None, self.cancel, self.extract)
        self.form += [self.inputs, self.output, self.separate, self.replace, self.filters, self.game, self.catalog]
        for box in (self.inputs, self.filters):
            box.setTabChangesFocus(True)
        self.resize(720, min(795, QApplication.primaryScreen().availableGeometry().height()-60))

    def update_count(self):
        n = sum(bool(unquote(s)) for s in self.inputs.toPlainText().splitlines())
        self.counter.setText(f"{n} file" + ("" if n == 1 else "s"))

    def pick_files(self):
        selected, _ = QFileDialog.getOpenFileNames(self, "Choose EA archives", "",
                            "EA archives (*.big *.viv *.gob *.dat);;All files (*)")
        if selected:
            self.inputs.setPlainText('\n'.join(os.path.normpath(p) for p in selected))

    def pick_catalog(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Choose FC Online filename catalog", unquote(self.catalog.text()) or str(APP_DIR),
            "Filename catalogs (*.ini);;All files (*)")
        if path:
            self.catalog.setText(os.path.normpath(path))
            self.catalog.setCursorPosition(len(self.catalog.text()))

    def pick_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Choose output folder", unquote(self.output.text()))
        if path:
            self.output.setText(os.path.normpath(path))

    def start(self, preview):
        if self.worker:
            return
        try:
            sources = paths(self.inputs.toPlainText())
            if not sources:
                raise ValueError("Add at least one input archive.")
            output = unquote(self.output.text())
            if not preview and not output:
                raise ValueError("Choose an output folder.")
            dest = None if preview else Path(output).expanduser().absolute()
            if dest is not None and dest.is_file():
                raise ValueError("The selected output path is a file.")
            catalog = unquote(self.catalog.text())
            job = Job(sources, dest, self.separate.isChecked(), self.replace.isChecked(),
                      self.game.currentText(), make_filter(self.filters.toPlainText()),
                      Path(catalog).expanduser().absolute() if catalog else None)
        except (ValueError, OSError, RuntimeError) as exc:
            QMessageBox.warning(self, "Check settings", str(exc))
            return
        self.log.clear()
        for widget in self.form:
            widget.setEnabled(False)
        self.cancel.setEnabled(True)
        self.progress(0, "Starting…")
        self.worker = Worker(job, self)
        self.worker.message.connect(self.log.appendPlainText)
        self.worker.update.connect(self.progress)
        self.worker.finished.connect(self.done)
        self.worker.start()

    def progress(self, value, text):
        self.bar.setValue(value)
        self.status.setText(self.status.fontMetrics().elidedText(text, Qt.ElideMiddle, self.width()-50))

    def done(self):
        worker, self.worker = self.worker, None
        result = worker.result
        worker.deleteLater()
        for widget in self.form:
            widget.setEnabled(True)
        self.cancel.setEnabled(False)
        text = summary(result, worker.job.output is None)
        self.status.setText(self.status.fontMetrics().elidedText(text, Qt.ElideMiddle, self.width()-50))
        self.log.appendPlainText(text)
        if result['oodle']:
            QMessageBox.warning(self, "Oodle DLL required",
                f"{result['oodle']:,} item(s) could not be decoded. Place a compatible {BITS}-bit Oodle core DLL "
                f"(for example {OODLE_NAME}) in this folder and retry:\n\n{APP_DIR}")

    def cancel_job(self):
        if self.worker:
            self.worker.stop.set()
            self.cancel.setEnabled(False)
            self.status.setText("Cancelling…")

    def closeEvent(self, event):
        if self.worker:
            self.cancel_job()
            event.ignore()
            self.worker.finished.connect(self.close)
        else:
            event.accept()


def main():
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling)
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    app.setPalette(app.style().standardPalette())
    window = Window()
    if len(sys.argv) > 1:
        window.inputs.setPlainText('\n'.join(sys.argv[1:]))
    window.show()
    sys.exit(app.exec_())


if __name__ == '__main__':
    main()

