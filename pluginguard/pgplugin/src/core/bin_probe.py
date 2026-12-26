import ast
import base64
import binascii
import bz2
import hashlib
import io
import json
import lzma
import re
import struct
import zipfile
import zlib
from typing import Any, Dict, List, Optional, Set, Tuple
from .ast_walk import walk

MAX_DECOMP = 24 * 1024 * 1024
MAX_ENV_BYTES = 16 * 1024 * 1024
_B64_SET = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-')
_B64_BYTES = frozenset(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_- \t\n\r\x0b\x0c\x1c\x1d\x1e\x1f')
_HEX_SET = frozenset('0123456789abcdefABCDEF')
_B85_SET = frozenset('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~')
_A85_SET = frozenset(chr(c) for c in range(33, 118)) | {'y', 'z', '<', '~', '>'}
_B32_SET = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=')
_WS_RE = re.compile(r'\s+')
_HEX_STRIP_RE = re.compile(r'(?:\\x|0[xX]|[\s,;:])+')
_SVG_PATH_RE = re.compile(r'^[MLHVCSQTAZmlhvcsqtaz0-9.,\-\s]+$')
_COMMENT_RE = re.compile(r'^[ \t]*#(.*)$', re.MULTILINE)
_MARKER_TAG_RE = re.compile(r'^_{1,2}[A-Za-z0-9_]+_{1,2}:?$')
_DECODER_NAMES = frozenset(('b64decode', 'urlsafe_b64decode', 'b85decode', 'a85decode', 'b32decode', 'b16decode', 'fromhex', 'unhexlify', 'decompress'))
_XOR_TBL = tuple(bytes(i ^ k for i in range(256)) for k in range(256))
_KPA_PREFIXES = (
    b'dex\n035\x00', b'dex\n037\x00', b'dex\n038\x00', b'dex\n039\x00',
    b'dex\n040\x00', b'dex\n041\x00', b'cdex001\x00', b'dex\n', b'cdex',
    b'\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00',
    b'\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00',
    b'\x7fELF', b'\x1f\x8b\x08\x00',
    b'\x78\x9c', b'\x78\xda', b'\x78\x01', b'\x78\x5e', b'\x1f\x8b\x08',
)
_KPA_PARTS = tuple(dict.fromkeys(t[:n] for t in _KPA_PREFIXES for n in (1, 2, 4, 8, 16) if n <= len(t)))
_LOTTIE_KEYS = (b'"v":', b'"fr":', b'"layers":', b'"assets":', b'"ip":', b'"op":', b'"tgs":')
_LOTTIE_TXT_KEYS = ('"v":', '"fr":', '"layers":', '"assets":', '"ip":', '"op":', '"tgs":')
_ELF_MACHINES = frozenset((3, 8, 20, 40, 62, 183, 243))


def valid_dex(b: bytes) -> bool:
    if not isinstance(b, (bytes, bytearray)) or len(b) < 112:
        return False
    m = b[:4]
    if m not in (b'dex\n', b'cdex'):
        return False
    if not (48 <= b[4] <= 57 and 48 <= b[5] <= 57 and 48 <= b[6] <= 57 and b[7] == 0):
        return False
    if len(b) < 44:
        return False
    tag_le = struct.unpack_from('<I', b, 40)[0]
    if tag_le == 0x12345678:
        end = '<'
    elif struct.unpack_from('>I', b, 40)[0] == 0x12345678:
        end = '>'
    else:
        return False
    fsize, hsize = struct.unpack_from(end + 'II', b, 32)
    if hsize != 0x70 or fsize < 112 or fsize > len(b):
        return False
    tbl = struct.unpack_from(end + '14I', b, 56)
    str_cnt, str_off = tbl[0], tbl[1]
    sizes = (4, 4, 12, 8, 8, 32)
    for idx in range(6):
        cnt, off = tbl[idx * 2], tbl[idx * 2 + 1]
        if cnt:
            if cnt > 200000 or off < 0x70 or off + cnt * sizes[idx] > fsize:
                return False
    dsize, doff = tbl[12], tbl[13]
    if m == b'dex\n' and dsize:
        if doff < 0x70 or doff + dsize > fsize:
            return False
    if str_cnt:
        s0 = struct.unpack_from(end + 'I', b, str_off)[0]
        if s0 < 0x70 or s0 >= fsize:
            return False
    return True


def dex_len(b: bytes) -> int:
    if not valid_dex(b):
        return len(b)
    end = '<' if struct.unpack_from('<I', b, 40)[0] == 0x12345678 else '>'
    return struct.unpack_from(end + 'I', b, 32)[0]


def valid_elf(b: bytes) -> bool:
    n = len(b) if isinstance(b, (bytes, bytearray)) else 0
    if n < 52 or b[:4] != b'\x7fELF':
        return False
    ei_cls, ei_dat, ei_ver = b[4], b[5], b[6]
    if ei_cls not in (1, 2) or ei_dat not in (1, 2) or ei_ver != 1:
        return False
    end = '<' if ei_dat == 1 else '>'
    e_type, e_mach, e_ver = struct.unpack_from(end + 'HHI', b, 16)
    if e_type not in (1, 2, 3) or e_mach not in _ELF_MACHINES or e_ver != 1:
        return False
    if ei_cls == 2:
        if n < 64:
            return False
        phoff, shoff = struct.unpack_from(end + 'QQ', b, 32)
        phent, phnum, shent, shnum = struct.unpack_from(end + 'HHHH', b, 54)
        min_ph, min_sh, min_off = 56, 64, 64
        ph_fmt = end + 'IIQQQQQQ'
    else:
        phoff, shoff = struct.unpack_from(end + 'II', b, 28)
        phent, phnum, shent, shnum = struct.unpack_from(end + 'HHHH', b, 42)
        min_ph, min_sh, min_off = 32, 40, 52
        ph_fmt = end + 'IIIIIIII'
    if phnum > 0:
        if phent < min_ph or phnum > 256 or phoff < min_off or phoff + phnum * phent > n:
            return False
        has_load = False
        for i in range(phnum):
            fields = struct.unpack_from(ph_fmt, b, phoff + i * phent)
            if fields[0] == 1:
                p_off = fields[1] if ei_cls == 1 else fields[2]
                p_fsz = fields[4]
                if p_off <= n and p_fsz <= n - p_off:
                    has_load = True
                    break
        if has_load:
            return True
        if e_type == 1 and shnum > 0 and shent >= min_sh and shoff >= min_off and shoff + shnum * shent <= n:
            return True
        return False
    if e_type == 1 and shnum > 0 and shent >= min_sh and shnum <= 4096 and shoff >= min_off and shoff + shnum * shent <= n:
        return True
    return False


def _is_lottie_bytes(b: bytes) -> bool:
    head = b.lstrip()[:512]
    if not head.startswith(b'{'):
        return False
    hits = sum(1 for k in _LOTTIE_KEYS if k in head)
    if hits < 2:
        return False
    if len(b) <= 2097152:
        try:
            obj = json.loads(b.decode('utf-8', 'strict'))
            return isinstance(obj, dict) and any(k in obj for k in ('layers', 'v', 'fr', 'assets'))
        except Exception:
            return False
    return b.rstrip().endswith(b'}')


def _is_image_bytes(b: bytes) -> bool:
    n = len(b)
    if n >= 24 and b[:8] == b'\x89PNG\r\n\x1a\n' and b[12:16] == b'IHDR':
        return True
    if n >= 32 and b[:3] == b'\xff\xd8\xff' and b[3] >= 0xc0:
        return True
    if n >= 24 and (b[:6] == b'GIF87a' or b[:6] == b'GIF89a'):
        return True
    if n >= 20 and b[:4] == b'RIFF' and b[8:12] in (b'WEBP', b'WAVE', b'AVI '):
        r_sz = struct.unpack_from('<I', b, 4)[0]
        if 12 <= r_sz + 8 <= n + 16:
            return True
    return False


def _decompress_bounded(kind: str, b: bytes, max_out: int = MAX_DECOMP) -> bytes:
    if kind == 'zlib':
        d = zlib.decompressobj()
    elif kind == 'deflate':
        d = zlib.decompressobj(-zlib.MAX_WBITS)
    elif kind == 'gzip':
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif kind == 'bz2':
        d = bz2.BZ2Decompressor()
    elif kind == 'lzma':
        d = lzma.LZMADecompressor()
    else:
        return b''
    out = d.decompress(b, max_out + 1)
    if len(out) > max_out:
        return b''
    if hasattr(d, 'flush'):
        tail = d.flush()
        if tail:
            if len(out) + len(tail) > max_out:
                return b''
            out += tail
    return out


def _fast_decomp_head(b: bytes) -> bytes:
    if len(b) < 8:
        return b''
    if (b[0] & 0x0F == 8) and ((b[0] * 256 + b[1]) % 31 == 0):
        try:
            res = zlib.decompressobj().decompress(b[:256], 256)
            if res:
                return res
        except Exception:
            pass
    if b[:3] == b'\x1f\x8b\x08':
        try:
            res = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(b[:256], 256)
            if res:
                return res
        except Exception:
            pass
    if b[:3] == b'BZh':
        try:
            res = bz2.BZ2Decompressor().decompress(b[:512], 256)
            if res:
                return res
        except Exception:
            pass
    if b[:6] == b'\xfd7zXZ\x00' or (len(b) >= 5 and b[0] == 0x5d and b[1:4] == b'\x00\x00\x80'):
        try:
            res = lzma.LZMADecompressor().decompress(b[:512], 256)
            if res:
                return res
        except Exception:
            pass
    return b''


def _has_magic_prefix(b: bytes, allow_assets: bool = False) -> bool:
    if len(b) < 4:
        return False
    if b[:4] in (b'dex\n', b'cdex', b'\x7fELF'):
        return True
    head = b[:256]
    if b'dex\n' in head or b'cdex' in head or b'\x7fELF' in head:
        return True
    if b[:4] == b'PK\x03\x04':
        return True
    if (b[0] & 0x0F == 8) and ((b[0] * 256 + b[1]) % 31 == 0):
        return True
    if b[:3] == b'\x1f\x8b\x08' or b[:3] == b'BZh':
        return True
    if b[:6] == b'\xfd7zXZ\x00' or (len(b) >= 5 and b[0] == 0x5d and b[1:4] == b'\x00\x00\x80'):
        return True
    if allow_assets and _is_image_bytes(b):
        return True
    if allow_assets:
        h = b.lstrip()[:128]
        if h.startswith(b'{') and any(k in h for k in _LOTTIE_KEYS):
            return True
    return False


def _xor_apply(raw: bytes, key: bytes) -> bytes:
    klen = len(key)
    if klen == 1:
        return raw.translate(_XOR_TBL[key[0]])
    size = len(raw)
    if klen >= 4 and (size <= 256 or (size <= 512 and klen >= 8)):
        mask = (key * ((size + klen - 1) // klen))[:size]
        value = int.from_bytes(raw, 'little') ^ int.from_bytes(mask, 'little')
        return value.to_bytes(size, 'little')
    out = bytearray(raw)
    for i in range(klen):
        out[i::klen] = raw[i::klen].translate(_XOR_TBL[key[i]])
    return bytes(out)


def _kpa_probe(raw: bytes, extra_keys: Optional[List[bytes]] = None) -> List[bytes]:
    if len(raw) < 52:
        return []
    seen = set()
    hits: List[bytes] = []
    keys: List[bytes] = []
    head = raw[:512]
    if extra_keys:
        for ek in extra_keys:
            if ek and any(ek) and ek not in seen:
                p_ek = _xor_apply(head, ek)
                if (
                    p_ek.startswith((b'dex\n', b'cdex', b'\x7fELF'))
                    or (len(p_ek) >= 2 and (p_ek[0] & 0x0F == 8) and ((p_ek[0] * 256 + p_ek[1]) % 31 == 0) and _fast_decomp_head(p_ek))
                    or (p_ek.startswith(b'\x1f\x8b\x08') and _fast_decomp_head(p_ek))
                ):
                    seen.add(ek)
                    keys.append(ek)
    for part in _KPA_PARTS:
        cand = bytes(head[i] ^ c for i, c in enumerate(part))
        if not any(cand) or cand in seen:
            continue
        p_dec = _xor_apply(head, cand)
        ok = False
        if p_dec.startswith((b'dex\n', b'cdex')):
            if len(raw) >= 112 and p_dec[7] == 0 and p_dec[36:44] == b'\x70\x00\x00\x00\x78\x56\x34\x12':
                ok = True
        elif p_dec.startswith(b'\x7fELF') and len(p_dec) >= 24:
            if p_dec[4] in (1, 2) and p_dec[5] in (1, 2) and p_dec[6] == 1:
                ok = True
        elif (p_dec[0] & 0x0F == 8) and ((p_dec[0] * 256 + p_dec[1]) % 31 == 0):
            d_h = _fast_decomp_head(p_dec)
            if d_h.startswith((b'dex\n', b'cdex', b'\x7fELF')):
                ok = True
        elif p_dec.startswith(b'\x1f\x8b\x08'):
            d_h = _fast_decomp_head(p_dec)
            if d_h.startswith((b'dex\n', b'cdex', b'\x7fELF')):
                ok = True
        if ok:
            seen.add(cand)
            keys.append(cand)
    for k in keys:
        if len(keys) <= 16:
            hits.append(_xor_apply(raw, k))
    return hits


def _probe_json(txt: str, *, allow_kpa: bool, extra_keys: Optional[List[bytes]], depth: int) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    if depth >= 6 or not txt or len(txt) > MAX_DECOMP:
        return hits
    try:
        obj = json.loads(txt)
    except Exception:
        return hits
    q = [obj]
    visited = 0
    while q and visited < 2048:
        cur = q.pop()
        visited += 1
        if isinstance(cur, str):
            if len(cur) >= 48:
                thits = probe_text(cur, allow_assets=False, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth + 1)
                for h in thits:
                    if not h['spoof'] and h['kind'] in ('dex', 'elf'):
                        h['codec'] = f'json->{h["codec"]}'
                        hits.append(h)
        elif isinstance(cur, dict):
            for v in cur.values():
                q.append(v)
        elif isinstance(cur, list):
            if cur and all(isinstance(x, str) for x in cur) and sum(len(x) for x in cur) >= 48:
                joined_j = ''.join(cur)
                thits = probe_text(joined_j, allow_assets=False, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth + 1)
                for h in thits:
                    if not h['spoof'] and h['kind'] in ('dex', 'elf'):
                        h['codec'] = f'json_list->{h["codec"]}'
                        hits.append(h)
            else:
                for v in cur:
                    q.append(v)
    return hits


def _scan_offsets(buf: bytes, allow_assets: bool = False) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    n = len(buf)
    for sig, kind in ((b'dex\n', 'dex'), (b'cdex', 'dex'), (b'\x7fELF', 'elf')):
        pos = buf.find(sig, 1)
        seen_pos = 0
        while pos != -1 and seen_pos < 4 and n - pos >= 52:
            sub = buf[pos:]
            if kind == 'dex' and valid_dex(sub):
                dlen = dex_len(sub)
                hits.append({'kind': 'dex', 'data': sub[:dlen], 'xor': False, 'spoof': False, 'codec': f'offset:{pos}'})
                break
            elif kind == 'elf' and valid_elf(sub):
                hits.append({'kind': 'elf', 'data': sub, 'xor': False, 'spoof': False, 'codec': f'offset:{pos}'})
                break
            pos = buf.find(sig, pos + 4)
            seen_pos += 1
    return hits


def _extract_media_polyglot_tails(raw_b: bytes) -> List[bytes]:
    tails: List[bytes] = []
    n = len(raw_b)
    if n < 24:
        return tails
    if raw_b[:8] == b'\x89PNG\r\n\x1a\n':
        pos = 8
        iend_end = -1
        while pos + 12 <= n:
            c_len = struct.unpack_from('>I', raw_b, pos)[0]
            c_type = raw_b[pos + 4:pos + 8]
            nxt = pos + 12 + c_len
            if nxt > n or nxt < pos + 12:
                break
            if c_type in (b'tEXt', b'zTXt', b'iTXt') and c_len > 256:
                tails.append(raw_b[pos + 8:pos + 8 + c_len])
            if c_type == b'IEND':
                iend_end = nxt
                break
            pos = nxt
        if 0 < iend_end and n - iend_end > 16:
            tails.append(raw_b[iend_end:])
    elif raw_b[:3] == b'\xff\xd8\xff':
        eoi = raw_b.rfind(b'\xff\xd9')
        if eoi != -1 and n - (eoi + 2) > 16:
            tails.append(raw_b[eoi + 2:])
    elif raw_b[:2] == b'\x1f\x8b':
        try:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            dec.decompress(raw_b, 4 * 1024 * 1024)
            if dec.unused_data and len(dec.unused_data) > 16:
                tails.append(dec.unused_data)
        except Exception:
            pass
    return tails

def probe_bytes(raw: bytes, *, allow_assets: bool = False, allow_kpa: bool = False, extra_keys: Optional[List[bytes]] = None, depth: int = 0) -> List[Dict[str, Any]]:
    if not isinstance(raw, (bytes, bytearray)) or depth > 8:
        return []
    raw_b = raw if type(raw) is bytes else bytes(raw)
    n = len(raw_b)
    if n < 20:
        return []
    hits: List[Dict[str, Any]] = []
    if raw_b[:4] in (b'dex\n', b'cdex'):
        if valid_dex(raw_b):
            dlen = dex_len(raw_b)
            hits.append({'kind': 'dex', 'data': raw_b[:dlen], 'xor': False, 'spoof': False, 'codec': 'raw'})
            return hits
        hits.append({'kind': 'dex', 'data': raw_b, 'xor': False, 'spoof': True, 'codec': 'raw'})
        return hits
    if raw_b[:4] == b'\x7fELF':
        if valid_elf(raw_b):
            hits.append({'kind': 'elf', 'data': raw_b, 'xor': False, 'spoof': False, 'codec': 'raw'})
            return hits
        hits.append({'kind': 'elf', 'data': raw_b, 'xor': False, 'spoof': True, 'codec': 'raw'})
        return hits
    if allow_assets and (_is_image_bytes(raw_b) or _is_lottie_bytes(raw_b)):
        poly_hits: List[Dict[str, Any]] = []
        for tail in _extract_media_polyglot_tails(raw_b):
            sub_h = probe_bytes(tail, allow_assets=False, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth + 1)
            if sub_h:
                poly_hits.extend(sub_h)
        if poly_hits:
            return poly_hits
        hits.append({'kind': 'asset', 'data': raw_b, 'xor': False, 'spoof': False, 'codec': 'asset'})
        return hits

    if raw_b[:4] == b'PK\x03\x04' and n <= 32 * 1024 * 1024:
        try:
            with zipfile.ZipFile(io.BytesIO(raw_b)) as zf:
                tot = 0
                for info in zf.infolist()[:64]:
                    if info.is_dir() or info.file_size <= 0 or info.file_size > MAX_DECOMP:
                        continue
                    tot += info.file_size
                    if tot > 32 * 1024 * 1024:
                        break
                    edata = zf.read(info.filename)
                    sub_hits = probe_bytes(edata, allow_assets=allow_assets, allow_kpa=False, depth=depth + 1)
                    for h in sub_hits:
                        if not h['spoof']:
                            h['codec'] = f'zip:{info.filename}'
                            hits.append(h)
                if hits:
                    return hits
        except Exception:
            pass

    decomp_cands: List[Tuple[str, bytes]] = []
    if (raw_b[0] & 0x0F == 8) and ((raw_b[0] * 256 + raw_b[1]) % 31 == 0):
        try:
            d = _decompress_bounded('zlib', raw_b)
            if d:
                decomp_cands.append(('zlib', d))
        except Exception:
            pass
    if raw_b[:3] == b'\x1f\x8b\x08':
        try:
            d = _decompress_bounded('gzip', raw_b)
            if d:
                decomp_cands.append(('gzip', d))
        except Exception:
            pass
    if raw_b[:3] == b'BZh':
        try:
            d = _decompress_bounded('bz2', raw_b)
            if d:
                decomp_cands.append(('bz2', d))
        except Exception:
            pass
    if raw_b[:6] == b'\xfd7zXZ\x00' or (n >= 5 and raw_b[0] == 0x5d and raw_b[1:4] == b'\x00\x00\x80'):
        try:
            d = _decompress_bounded('lzma', raw_b)
            if d:
                decomp_cands.append(('lzma', d))
        except Exception:
            pass
    if not decomp_cands and n >= 48:
        try:
            h_def = zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw_b[:256], 256)
            if h_def and (_has_magic_prefix(h_def, allow_assets=allow_assets) or len(h_def) >= 48):
                d = _decompress_bounded('deflate', raw_b)
                if d:
                    decomp_cands.append(('deflate', d))
        except Exception:
            pass

    for cname, dbuf in decomp_cands:
        sub_hits = probe_bytes(dbuf, allow_assets=allow_assets, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth + 1)
        if sub_hits:
            for h in sub_hits:
                h['codec'] = f'{cname}->{h["codec"]}'
            return sub_hits

    if depth < 3 and 64 <= n <= MAX_DECOMP:
        b_last = raw_b[-1]
        if (b_last & 15 == 8) or b_last in (100, 99, 127, 31, 66):
            rev_b = raw_b[::-1]
            if rev_b[:4] in (b'dex\n', b'cdex', b'\x7fELF') or (rev_b[0] & 0x0F == 8 and (rev_b[0] * 256 + rev_b[1]) % 31 == 0) or rev_b[:3] in (b'\x1f\x8b\x08', b'BZh'):
                sub_hits = probe_bytes(rev_b, allow_assets=allow_assets, allow_kpa=False, depth=depth + 1)
                for h in sub_hits:
                    if not h['spoof']:
                        h['codec'] = f'rev->{h["codec"]}'
                        hits.append(h)
                if hits:
                    return hits

    if depth < 6 and 64 <= n <= MAX_DECOMP and raw_b[0] in (123, 91, 32, 9, 10, 13, 11, 12) and raw_b.lstrip()[:1] in (b'{', b'['):
        try:
            j_hits = _probe_json(raw_b.decode('utf-8', 'strict'), allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth)
            if j_hits:
                return j_hits
        except Exception:
            pass

    if depth < 4 and 64 <= n <= MAX_DECOMP and _B64_BYTES.issuperset(raw_b[:256]):
        try:
            txt = raw_b.decode('ascii', 'ignore')
            thits = probe_text(txt, allow_assets=allow_assets, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth + 1)
            if thits:
                return thits
        except Exception:
            pass

    if n >= 120:
        off_hits = _scan_offsets(raw_b, allow_assets=allow_assets)
        if off_hits:
            return off_hits

    if allow_kpa and depth < 2:
        for kdec in _kpa_probe(raw_b, extra_keys=extra_keys):
            khits = probe_bytes(kdec, allow_assets=False, allow_kpa=False, depth=depth + 1)
            for h in khits:
                if not h['spoof'] and h['kind'] in ('dex', 'elf'):
                    h['xor'] = True
                    h['codec'] = f'xor->{h["codec"]}'
                    hits.append(h)
            if hits:
                return hits
    return hits


def _norm_b64_decode(clean: str) -> bytes:
    if '-' in clean or '_' in clean:
        clean = clean.replace('-', '+').replace('_', '/')
    rem = len(clean) & 3
    if rem == 1:
        return b''
    if rem:
        clean = clean + ('=' * (4 - rem))
    return base64.b64decode(clean, validate=False)


def _norm_b32_decode(clean: str) -> bytes:
    rem = len(clean) & 7
    if rem:
        clean = clean + ('=' * (8 - rem))
    return base64.b32decode(clean, casefold=False)


def _prefix_raw_gate(b: bytes, allow_assets: bool, allow_kpa: bool, extra_keys: Optional[List[bytes]] = None) -> bool:
    if not b:
        return False
    if _has_magic_prefix(b, allow_assets=allow_assets):
        return True
    if _fast_decomp_head(b):
        return True
    if len(b) >= 32:
        try:
            d_def = zlib.decompressobj(-zlib.MAX_WBITS).decompress(b[:128], 128)
            if d_def and _has_magic_prefix(d_def, allow_assets=allow_assets):
                return True
        except Exception:
            pass
    try:
        hs = _WS_RE.sub('', b[:128].decode('ascii', 'strict'))
        if len(hs) >= 16 and (set(hs) <= _B64_SET or set(hs) <= _HEX_SET or set(hs) <= _B85_SET):
            return True
    except Exception:
        pass
    if allow_kpa and len(b) >= 8:
        head = b[:128]
        if extra_keys:
            for ek in extra_keys:
                if ek and any(ek):
                    p = _xor_apply(head, ek)
                    if p.startswith((b'dex\n', b'cdex', b'\x7fELF')) or _fast_decomp_head(p):
                        return True
        for part in _KPA_PARTS:
            if len(part) > len(head):
                continue
            cand = bytes(head[i] ^ c for i, c in enumerate(part))
            if any(cand):
                p = _xor_apply(head, cand)
                if p.startswith((b'dex\n', b'cdex', b'\x7fELF')) or _fast_decomp_head(p):
                    return True
    return False


def probe_text(s: str, *, allow_assets: bool = False, allow_kpa: bool = False, extra_keys: Optional[List[bytes]] = None, depth: int = 0) -> List[Dict[str, Any]]:
    if not isinstance(s, str) or depth > 8:
        return []
    st = s.strip()
    if len(st) < 48:
        return []
    if allow_assets:
        if len(st) > 60 and st[0] == 'M' and any(k in st for k in (' C', ' L', ' Z', 'c', 'l', 'z')) and _SVG_PATH_RE.match(st[:200]):
            return [{'kind': 'asset', 'data': st[:200].encode('utf-8', 'ignore'), 'xor': False, 'spoof': False, 'codec': 'svg'}]
        if len(st) > 60 and st[0] == '{' and sum(1 for k in _LOTTIE_TXT_KEYS if k in st[:512]) >= 2:
            b_st = st.encode('utf-8', 'ignore')
            if _is_lottie_bytes(b_st):
                return [{'kind': 'asset', 'data': b_st, 'xor': False, 'spoof': False, 'codec': 'lottie'}]

    if 'base64,' in st[:96] and st[:16].lower().startswith('data:'):
        st = st.split('base64,', 1)[1].strip()
        if len(st) < 48:
            return []

    if depth < 6 and len(st) >= 64 and st[0] in ('{', '['):
        j_hits = _probe_json(st, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth)
        if j_hits:
            return j_hits

    head_raw_str = st[:16]
    if '\x7fELF' in head_raw_str or 'dex\n' in head_raw_str or 'cdex' in head_raw_str:
        try:
            raw_l1 = st.encode('latin-1', 'strict')
            hits = probe_bytes(raw_l1, allow_assets=allow_assets, allow_kpa=False, depth=depth + 1)
            if hits:
                return hits
        except Exception:
            pass

    h_clean = _WS_RE.sub('', st[:512])
    t_clean = _WS_RE.sub('', st[-512:])
    if len(h_clean) < 24:
        return []

    h_set = set(h_clean)
    t_set = set(t_clean)
    tried_full: Set[str] = set()
    clean_cache: List[str] = []

    def _get_clean() -> str:
        if not clean_cache:
            clean_cache.append(_WS_RE.sub('', st))
        return clean_cache[0]

    def _try_codec(tag: str, head_part: str, dec_fn, charset: frozenset, is_rev: bool) -> List[Dict[str, Any]]:
        try:
            hb = dec_fn(head_part)
        except Exception:
            return []
        allow_long_scan = len(st) >= 512 and tag in ('b64', 'hex', 'b85', 'a85')
        if tag == 'b64' and h_set <= _HEX_SET:
            allow_long_scan = False
        if not _prefix_raw_gate(hb, allow_assets=allow_assets, allow_kpa=allow_kpa, extra_keys=extra_keys):
            if not allow_long_scan:
                return []
            if len(st) > 16 * 1024 * 1024:
                return []
        full_s = _get_clean()
        if len(full_s) < 48:
            return []
        if charset and not (set(full_s) <= charset):
            return []
        if is_rev:
            full_s = full_s[::-1]
        key = f'{tag}:{is_rev}'
        if key in tried_full:
            return []
        tried_full.add(key)
        try:
            full_b = dec_fn(full_s)
        except Exception:
            return []
        if not full_b:
            return []
        res = probe_bytes(full_b, allow_assets=allow_assets, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth + 1)
        for h in res:
            h['codec'] = f'{tag}{"-rev" if is_rev else ""}->{h["codec"]}'
        return res

    if h_set <= _B64_SET:
        p = h_clean[:(len(h_clean) // 4) * 4][:256]
        if p:
            res = _try_codec('b64', p, _norm_b64_decode, _B64_SET, False)
            if res:
                return res
    if t_set <= _B64_SET:
        p_rev = t_clean[::-1]
        p_rev = p_rev[:(len(p_rev) // 4) * 4][:256]
        if p_rev:
            res = _try_codec('b64', p_rev, _norm_b64_decode, _B64_SET, True)
            if res:
                return res

    hx_h = _HEX_STRIP_RE.sub('', st[:512])
    if len(hx_h) >= 40 and set(hx_h) <= _HEX_SET:
        p_hex = hx_h[:(len(hx_h) // 2) * 2][:256]
        def _hex_dec(x: str) -> bytes:
            xc = _HEX_STRIP_RE.sub('', x)
            return binascii.unhexlify(xc) if (len(xc) & 1) == 0 else b''
        res = _try_codec('hex', p_hex, _hex_dec, frozenset(), False)
        if res:
            return res
    hx_t = _HEX_STRIP_RE.sub('', st[-512:])[::-1]
    if len(hx_t) >= 40 and set(hx_t) <= _HEX_SET:
        p_hex_r = hx_t[:(len(hx_t) // 2) * 2][:256]
        res = _try_codec('hex', p_hex_r, lambda x: binascii.unhexlify(_HEX_STRIP_RE.sub('', x)), frozenset(), True)
        if res:
            return res

    if h_set <= _B32_SET:
        p32 = h_clean[:(len(h_clean) // 8) * 8][:256]
        if p32:
            res = _try_codec('b32', p32, _norm_b32_decode, _B32_SET, False)
            if res:
                return res

    if h_set <= _B85_SET:
        p85 = h_clean[:(len(h_clean) // 5) * 5][:250]
        if p85:
            res = _try_codec('b85', p85, base64.b85decode, _B85_SET, False)
            if res:
                return res
    if t_set <= _B85_SET:
        p85r = t_clean[::-1]
        p85r = p85r[:(len(p85r) // 5) * 5][:250]
        if p85r:
            res = _try_codec('b85', p85r, base64.b85decode, _B85_SET, True)
            if res:
                return res

    if h_clean.startswith('<~') or h_set <= _A85_SET:
        pa85 = h_clean[:250]
        if pa85.startswith('<~'):
            pa85 = pa85[2:]
        pa85 = pa85[:(len(pa85) // 5) * 5]
        if pa85:
            def _a85_dec(x: str) -> bytes:
                ad = x.startswith('<~') and x.endswith('~>')
                return base64.a85decode(x, adobe=ad)
            res = _try_codec('a85', pa85, lambda x: base64.a85decode(x, adobe=False), _A85_SET, False)
            if res:
                return res
            if h_clean.startswith('<~'):
                full_s = _get_clean()
                if full_s.startswith('<~') and full_s.endswith('~>'):
                    try:
                        b_a85 = _a85_dec(full_s)
                        res = probe_bytes(b_a85, allow_assets=allow_assets, allow_kpa=allow_kpa, extra_keys=extra_keys, depth=depth + 1)
                        if res:
                            return res
                    except Exception:
                        pass
    return []


def is_binary_asset(val: Any) -> bool:
    if isinstance(val, (bytes, bytearray)):
        return any(not h['spoof'] for h in probe_bytes(bytes(val), allow_assets=True, allow_kpa=False))
    if isinstance(val, str):
        return any(not h['spoof'] for h in probe_text(val, allow_assets=True, allow_kpa=False))
    return False


def _node_span(node: ast.AST) -> Tuple[int, int, int, int]:
    ln = int(getattr(node, 'lineno', 0) or 0)
    col = int(getattr(node, 'col_offset', 0) or 0)
    eln = int(getattr(node, 'end_lineno', ln) or ln)
    ecol = int(getattr(node, 'end_col_offset', col) or col)
    return (ln, col, eln, ecol)


def _node_const_text_or_bytes(node: ast.AST) -> Optional[Any]:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value
    return None


def _try_int_byte_seq(node: ast.AST) -> Optional[bytes]:
    if not isinstance(node, (ast.List, ast.Tuple)) or len(node.elts) < 52 or len(node.elts) > 2000000:
        return None
    for elt in node.elts[:16]:
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, int) and not isinstance(elt.value, bool) and 0 <= elt.value <= 255):
            return None
    out = bytearray()
    for elt in node.elts:
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, int) and not isinstance(elt.value, bool) and 0 <= elt.value <= 255):
            return None
        out.append(elt.value)
    return bytes(out)


def _eval_expr(node: ast.AST, env: Dict[str, Any], list_env: Dict[str, Tuple[List[Any], List[Tuple[int, int, int, int]]]]) -> Optional[Tuple[Any, List[Tuple[int, int, int, int]]]]:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, bytes)):
            return (node.value, [_node_span(node)])
        return None
    if isinstance(node, ast.Name):
        st = env.get(node.id)
        if st is not None:
            parts, spans = st
            val = parts[0] if len(parts) == 1 else (b'' if isinstance(parts[0], bytes) else '').join(parts)
            return (val, list(spans))
        return None
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        spans: List[Tuple[int, int, int, int]] = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
                spans.append(_node_span(v))
            elif isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None:
                res = _eval_expr(v.value, env, list_env)
                if res is None or not isinstance(res[0], str):
                    return None
                parts.append(res[0])
                spans.extend(res[1])
            else:
                return None
        return (''.join(parts), spans)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        lr = _eval_expr(node.left, env, list_env)
        rr = _eval_expr(node.right, env, list_env)
        if lr is not None and rr is not None and type(lr[0]) is type(rr[0]):
            if len(lr[0]) + len(rr[0]) <= MAX_ENV_BYTES:
                return (lr[0] + rr[0], lr[1] + rr[1])
        return None
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        sl = node.slice
        if sl.lower is None and sl.upper is None:
            st_v = sl.step
            is_rev = (isinstance(st_v, ast.Constant) and st_v.value == -1) or (isinstance(st_v, ast.UnaryOp) and isinstance(st_v.op, ast.USub) and isinstance(st_v.operand, ast.Constant) and st_v.operand.value == 1)
            if is_rev:
                ir = _eval_expr(node.value, env, list_env)
                if ir is not None:
                    return (ir[0][::-1], ir[1])
        return None
    if isinstance(node, ast.Call):
        fn = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ''
        if fn == 'join' and isinstance(node.func, ast.Attribute) and len(node.args) == 1:
            sep_r = _eval_expr(node.func.value, env, list_env)
            if sep_r is not None:
                sep = sep_r[0]
                arg0 = node.args[0]
                if isinstance(arg0, (ast.List, ast.Tuple)):
                    pts = []
                    sps = list(sep_r[1])
                    tot = 0
                    for elt in arg0.elts:
                        er = _eval_expr(elt, env, list_env)
                        if er is None or type(er[0]) is not type(sep):
                            return None
                        tot += len(er[0])
                        if tot > MAX_ENV_BYTES:
                            return None
                        pts.append(er[0])
                        sps.extend(er[1])
                    if pts:
                        return (sep.join(pts), sps)
                elif isinstance(arg0, ast.Name) and arg0.id in list_env:
                    l_pts, l_sps = list_env[arg0.id]
                    if l_pts and all(type(x) is type(sep) for x in l_pts):
                        return (sep.join(l_pts), sep_r[1] + list(l_sps))
            return None
        if fn in ('strip', 'lstrip', 'rstrip') and isinstance(node.func, ast.Attribute) and not node.args:
            vr = _eval_expr(node.func.value, env, list_env)
            if vr is not None:
                return (getattr(vr[0], fn)(), vr[1])
        if fn == 'replace' and isinstance(node.func, ast.Attribute) and len(node.args) == 2:
            vr = _eval_expr(node.func.value, env, list_env)
            a0 = _eval_expr(node.args[0], env, list_env)
            a1 = _eval_expr(node.args[1], env, list_env)
            if vr and a0 and a1 and type(vr[0]) is type(a0[0]) is type(a1[0]):
                return (vr[0].replace(a0[0], a1[0]), vr[1])
        if fn in ('encode', 'decode') and isinstance(node.func, ast.Attribute):
            vr = _eval_expr(node.func.value, env, list_env)
            if vr is not None:
                enc = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) else 'utf-8'
                try:
                    if fn == 'encode' and isinstance(vr[0], str):
                        return (vr[0].encode(enc, 'ignore'), vr[1])
                    if fn == 'decode' and isinstance(vr[0], bytes):
                        return (vr[0].decode(enc, 'ignore'), vr[1])
                except Exception:
                    return None
        if fn == 'fromhex' and isinstance(node.func, ast.Attribute) and len(node.args) == 1:
            ar = _eval_expr(node.args[0], env, list_env)
            if ar is not None and isinstance(ar[0], str):
                try:
                    return (bytes.fromhex(ar[0]), ar[1])
                except Exception:
                    return None
        if fn in ('bytes', 'bytearray') and len(node.args) == 1:
            seq = _try_int_byte_seq(node.args[0])
            if seq is not None:
                return (seq, [_node_span(node), _node_span(node.args[0])])
            ar = _eval_expr(node.args[0], env, list_env)
            if ar is not None and isinstance(ar[0], (bytes, bytearray)):
                return (bytes(ar[0]), ar[1])
        if fn in _DECODER_NAMES and len(node.args) >= 1:
            ar = _eval_expr(node.args[0], env, list_env)
            if ar is None:
                return None
            val, sps = ar
            try:
                if fn == 'b64decode' and isinstance(val, (str, bytes)):
                    s_v = val.decode('ascii', 'ignore') if isinstance(val, bytes) else val
                    return (_norm_b64_decode(_WS_RE.sub('', s_v)), sps)
                if fn == 'urlsafe_b64decode' and isinstance(val, (str, bytes)):
                    s_v = val.decode('ascii', 'ignore') if isinstance(val, bytes) else val
                    return (_norm_b64_decode(_WS_RE.sub('', s_v)), sps)
                if fn == 'b85decode' and isinstance(val, (str, bytes)):
                    s_v = val.decode('ascii', 'ignore') if isinstance(val, bytes) else val
                    return (base64.b85decode(_WS_RE.sub('', s_v)), sps)
                if fn == 'a85decode' and isinstance(val, (str, bytes)):
                    s_v = val.decode('ascii', 'ignore') if isinstance(val, bytes) else val
                    return (base64.a85decode(_WS_RE.sub('', s_v), adobe=s_v.strip().startswith('<~')), sps)
                if fn == 'b32decode' and isinstance(val, (str, bytes)):
                    s_v = val.decode('ascii', 'ignore') if isinstance(val, bytes) else val
                    return (_norm_b32_decode(_WS_RE.sub('', s_v)), sps)
                if fn in ('b16decode', 'unhexlify') and isinstance(val, (str, bytes)):
                    s_v = val.decode('ascii', 'ignore') if isinstance(val, bytes) else val
                    return (binascii.unhexlify(_HEX_STRIP_RE.sub('', s_v)), sps)
                if fn == 'decompress' and isinstance(val, (bytes, bytearray)):
                    b_v = bytes(val)
                    mod_obj = node.func.value.id if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) else ''
                    if mod_obj == 'gzip' or b_v[:3] == b'\x1f\x8b\x08':
                        return (_decompress_bounded('gzip', b_v), sps)
                    if mod_obj == 'bz2' or b_v[:3] == b'BZh':
                        return (_decompress_bounded('bz2', b_v), sps)
                    if mod_obj == 'lzma' or b_v[:6] == b'\xfd7zXZ\x00':
                        return (_decompress_bounded('lzma', b_v), sps)
                    wb = 15
                    for kw in getattr(node, 'keywords', ()):
                        if kw.arg == 'wbits':
                            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                                wb = kw.value.value
                            elif isinstance(kw.value, ast.UnaryOp) and isinstance(kw.value.op, ast.USub) and isinstance(kw.value.operand, ast.Constant):
                                wb = -int(kw.value.operand.value)
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, int):
                        wb = node.args[1].value
                    elif len(node.args) >= 2 and isinstance(node.args[1], ast.UnaryOp) and isinstance(node.args[1].op, ast.USub) and isinstance(node.args[1].operand, ast.Constant):
                        wb = -int(node.args[1].operand.value)
                    kind = 'deflate' if wb < 0 else 'gzip' if wb >= 16 else 'zlib'
                    return (_decompress_bounded(kind, b_v), sps)
            except Exception:
                return None
    return None


def _collect_comment_blobs(code_str: str, str_inner_ranges: List[Tuple[int, int]]) -> List[Tuple[List[str], int, int]]:
    def _in_multiline_str(ln: int) -> bool:
        for a, b in str_inner_ranges:
            if a < ln < b:
                return True
        return False

    out: List[Tuple[List[str], int, int]] = []
    lines = code_str.splitlines()
    buf: List[str] = []
    st_ln = 0
    ed_ln = 0

    def _flush():
        nonlocal buf
        if buf:
            if len(_WS_RE.sub('', ''.join(buf))) >= 56:
                out.append((buf, st_ln, ed_ln))
            buf = []

    for idx, line in enumerate(lines, 1):
        ls = line.lstrip()
        if ls.startswith('#') and not _in_multiline_str(idx):
            body = ls[1:].strip()
            body_ns = _WS_RE.sub('', body)
            if _MARKER_TAG_RE.match(body_ns) or (body_ns and len(set(body_ns)) <= 2 and len(body_ns) >= 4):
                _flush()
                continue
            is_enc_chars = bool(body_ns) and (set(body_ns) <= _B64_SET or set(body_ns) <= _HEX_SET or set(body_ns) <= _B85_SET)
            is_dense = (len(body_ns) >= 16 and is_enc_chars) or (bool(buf) and 1 <= len(body_ns) < 16 and is_enc_chars)
            if is_dense:
                if not buf:
                    st_ln = idx
                buf.append(body)
                ed_ln = idx
                continue
        _flush()
    _flush()

    for idx, line in enumerate(lines, 1):
        if len(line) < 72 or '#' not in line:
            continue
        ls = line.lstrip()
        if ls.startswith('#') or _in_multiline_str(idx):
            continue
        q_pos = -1
        in_sq = False
        in_dq = False
        esc = False
        for ci, ch in enumerate(line):
            if esc:
                esc = False
                continue
            if ch == '\\':
                esc = True
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == '#' and not in_sq and not in_dq:
                q_pos = ci
                break
        if q_pos != -1:
            c_body = _WS_RE.sub('', line[q_pos + 1:].strip())
            if len(c_body) >= 56 and (set(c_body) <= _B64_SET or set(c_body) <= _HEX_SET or set(c_body) <= _B85_SET):
                out.append(([c_body], idx, idx))
    return out


def _collect_ast_cands(tree: ast.AST, str_inner_ranges: Optional[List[Tuple[int, int]]] = None) -> List[Tuple[Any, List[Tuple[int, int, int, int]], int]]:
    cands: List[Tuple[Any, List[Tuple[int, int, int, int]], int]] = []
    seen_spans: Set[Tuple[int, Tuple[Tuple[int, int, int, int], ...]]] = set()

    def _emit(val: Any, spans: List[Tuple[int, int, int, int]], ln: int):
        if isinstance(val, (bytes, bytearray)):
            if len(val) < 20:
                return
            val = bytes(val)
        elif isinstance(val, str):
            if len(val) < 48:
                return
        else:
            return
        sp_tup = tuple(spans)
        k = (len(val), sp_tup[:4])
        if k in seen_spans:
            return
        seen_spans.add(k)
        cands.append((val, spans, ln))

    def _flush_var(name: str, env: Dict[str, Any]):
        st = env.get(name)
        if not st:
            return
        parts, spans = st
        if len(parts) > 1 or (parts and len(parts[0]) >= 48):
            joined = (b'' if isinstance(parts[0], bytes) else '').join(parts)
            ln = spans[0][0] if spans else 0
            _emit(joined, list(spans), ln)

    def _walk_stmts(stmts: List[ast.stmt], env: Dict[str, Any], list_env: Dict[str, Tuple[List[Any], List[Tuple[int, int, int, int]]]]):
        dirty_vars: Set[str] = set()
        for stmt in stmts:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                vn = stmt.targets[0].id
                if vn in dirty_vars:
                    _flush_var(vn, env)
                    dirty_vars.discard(vn)
                if isinstance(stmt.value, (ast.List, ast.Tuple)):
                    seq = _try_int_byte_seq(stmt.value)
                    if seq is not None:
                        sp = [_node_span(stmt.value)]
                        env[vn] = ([seq], sp)
                        _emit(seq, sp, getattr(stmt, 'lineno', 0))
                    else:
                        l_pts = []
                        l_sps = []
                        tot = 0
                        ok = True
                        for elt in stmt.value.elts:
                            er = _eval_expr(elt, env, list_env)
                            if er is None or (l_pts and type(er[0]) is not type(l_pts[0])):
                                ok = False
                                break
                            tot += len(er[0])
                            if tot > MAX_ENV_BYTES:
                                ok = False
                                break
                            l_pts.append(er[0])
                            l_sps.extend(er[1])
                        if ok and (l_pts or isinstance(stmt.value, ast.List)):
                            list_env[vn] = (l_pts, l_sps)
                            if l_pts and tot >= 48:
                                joined = (b'' if isinstance(l_pts[0], bytes) else '').join(l_pts)
                                _emit(joined, l_sps, getattr(stmt, 'lineno', 0))
                        else:
                            list_env.pop(vn, None)
                            env.pop(vn, None)
                else:
                    vr = _eval_expr(stmt.value, env, list_env)
                    if vr is not None and len(vr[0]) <= MAX_ENV_BYTES:
                        val, sps = vr
                        env[vn] = ([val], list(sps))
                        _emit(val, list(sps), getattr(stmt, 'lineno', 0))
                    else:
                        env.pop(vn, None)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                vn = stmt.target.id
                vr = _eval_expr(stmt.value, env, list_env)
                if vr is not None and len(vr[0]) <= MAX_ENV_BYTES:
                    val, sps = vr
                    env[vn] = ([val], list(sps))
                    _emit(val, list(sps), getattr(stmt, 'lineno', 0))
                else:
                    env.pop(vn, None)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
                vn = stmt.target.id
                if vn in env:
                    vr = _eval_expr(stmt.value, env, list_env)
                    if vr is not None:
                        parts, spans = env[vn]
                        if parts and type(parts[0]) is type(vr[0]):
                            cur_len = sum(len(p) for p in parts)
                            if cur_len + len(vr[0]) <= MAX_ENV_BYTES:
                                parts.append(vr[0])
                                spans.extend(vr[1])
                                dirty_vars.add(vn)
                            else:
                                _flush_var(vn, env)
                                dirty_vars.discard(vn)
                                env.pop(vn, None)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
                    ln_id = call.func.value.id
                    mname = call.func.attr
                    if ln_id in list_env and mname == 'append' and len(call.args) == 1:
                        er = _eval_expr(call.args[0], env, list_env)
                        if er is not None:
                            l_pts, l_sps = list_env[ln_id]
                            if not l_pts or type(l_pts[0]) is type(er[0]):
                                l_pts.append(er[0])
                                l_sps.extend(er[1])
                    elif ln_id in list_env and mname == 'extend' and len(call.args) == 1 and isinstance(call.args[0], (ast.List, ast.Tuple)):
                        l_pts, l_sps = list_env[ln_id]
                        for elt in call.args[0].elts:
                            er = _eval_expr(elt, env, list_env)
                            if er is not None and (not l_pts or type(l_pts[0]) is type(er[0])):
                                l_pts.append(er[0])
                                l_sps.extend(er[1])
                cr = _eval_expr(call, env, list_env)
                if cr is not None:
                    _emit(cr[0], cr[1], getattr(stmt, 'lineno', 0))
                else:
                    for sub in walk(call):
                        if sub is not call and isinstance(sub, (ast.Call, ast.BinOp, ast.JoinedStr)):
                            sr = _eval_expr(sub, env, list_env)
                            if sr is not None:
                                _emit(sr[0], sr[1], getattr(sub, 'lineno', 0))
            elif isinstance(stmt, ast.Return) and stmt.value is not None:
                for vn in list(dirty_vars):
                    _flush_var(vn, env)
                dirty_vars.clear()
                rr = _eval_expr(stmt.value, env, list_env)
                if rr is not None:
                    _emit(rr[0], rr[1], getattr(stmt, 'lineno', 0))
                else:
                    for sub in walk(stmt.value):
                        if isinstance(sub, (ast.Call, ast.BinOp, ast.JoinedStr)):
                            sr = _eval_expr(sub, env, list_env)
                            if sr is not None:
                                _emit(sr[0], sr[1], getattr(sub, 'lineno', 0))
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _walk_stmts(stmt.body, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
            elif isinstance(stmt, ast.If):
                for vn in list(dirty_vars):
                    _flush_var(vn, env)
                dirty_vars.clear()
                _walk_stmts(stmt.body, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
                if stmt.orelse:
                    _walk_stmts(stmt.orelse, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
            elif isinstance(stmt, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                _walk_stmts(stmt.body, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
            elif isinstance(stmt, ast.Try):
                _walk_stmts(stmt.body, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
                for h in stmt.handlers:
                    _walk_stmts(h.body, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
                if stmt.orelse:
                    _walk_stmts(stmt.orelse, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
                if stmt.finalbody:
                    _walk_stmts(stmt.finalbody, dict(env), {k: (list(v[0]), list(v[1])) for k, v in list_env.items()})
        for vn in dirty_vars:
            _flush_var(vn, env)
        for l_pts, l_sps in list_env.values():
            if l_pts and sum(len(x) for x in l_pts) >= 48:
                joined = (b'' if isinstance(l_pts[0], bytes) else '').join(l_pts)
                _emit(joined, list(l_sps), l_sps[0][0] if l_sps else 0)

    mod_env: Dict[str, Any] = {}
    mod_lists: Dict[str, Tuple[List[Any], List[Tuple[int, int, int, int]]]] = {}
    if isinstance(tree, ast.Module):
        _walk_stmts(tree.body, mod_env, mod_lists)

    for nd in walk(tree):
        if isinstance(nd, ast.Constant):
            if str_inner_ranges is not None and isinstance(nd.value, str):
                s_ln = getattr(nd, 'lineno', 0) or 0
                e_ln = getattr(nd, 'end_lineno', s_ln) or s_ln
                if e_ln > s_ln:
                    str_inner_ranges.append((s_ln, e_ln))
            if isinstance(nd.value, bytes) and len(nd.value) >= 20:
                _emit(nd.value, [_node_span(nd)], getattr(nd, 'lineno', 0))
            elif isinstance(nd.value, str) and len(nd.value) >= 48:
                _emit(nd.value, [_node_span(nd)], getattr(nd, 'lineno', 0))
        elif isinstance(nd, (ast.List, ast.Tuple)):
            seq = _try_int_byte_seq(nd)
            if seq is not None:
                _emit(seq, [_node_span(nd)], getattr(nd, 'lineno', 0))
            elif len(nd.elts) >= 2 and all(isinstance(e, ast.Constant) and isinstance(e.value, (str, bytes)) for e in nd.elts):
                t0 = type(nd.elts[0].value)
                if all(type(e.value) is t0 for e in nd.elts):
                    pts = [e.value for e in nd.elts]
                    if sum(len(p) for p in pts) >= 48:
                        sps = [_node_span(e) for e in nd.elts]
                        _emit((b'' if t0 is bytes else '').join(pts), sps, getattr(nd, 'lineno', 0))
        elif isinstance(nd, (ast.Call, ast.BinOp, ast.JoinedStr)):
            res = _eval_expr(nd, mod_env, mod_lists)
            if res is not None:
                _emit(res[0], res[1], getattr(nd, 'lineno', 0))
    return cands


def scan_code_bins(code_str: str, tree: Optional[ast.AST] = None, *, include_assets: bool = True, allow_kpa: bool = True, extra_xor_keys: Optional[List[bytes]] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        'dex': [],
        'elf': [],
        'spoof': [],
        'asset_lines': set(),
        'asset_spans': [],
        'asset_node_keys': set(),
    }
    if not code_str and tree is None:
        return out
    if tree is None:
        try:
            tree = ast.parse(code_str)
        except Exception:
            tree = None
    seen_dex: Dict[bytes, int] = {}
    seen_elf: Dict[bytes, int] = {}
    seen_spoof: Set[bytes] = set()
    span_set: Set[Tuple[int, int, int, int]] = set()
    line_set: Set[int] = set()

    def _record_hits(hits: List[Dict[str, Any]], spans: List[Tuple[int, int, int, int]], line: int, is_comment: bool = False, c_start: int = 0, c_end: int = 0):
        for h in hits:
            kind = h['kind']
            data = h['data']
            is_xor = bool(h['xor'])
            is_spoof = bool(h['spoof'])
            if is_spoof:
                dh = hashlib.sha256(data).digest()
                if dh not in seen_spoof:
                    seen_spoof.add(dh)
                    out['spoof'].append((kind, data, line))
                continue
            if kind == 'dex':
                dh = hashlib.sha256(data).digest()
                if dh not in seen_dex:
                    seen_dex[dh] = len(out['dex'])
                    out['dex'].append((data, line, is_xor))
                elif not is_xor and out['dex'][seen_dex[dh]][2]:
                    out['dex'][seen_dex[dh]] = (data, line, False)
            elif kind == 'elf':
                dh = hashlib.sha256(data).digest()
                if dh not in seen_elf:
                    seen_elf[dh] = len(out['elf'])
                    out['elf'].append((data, line, is_xor))
                elif not is_xor and out['elf'][seen_elf[dh]][2]:
                    out['elf'][seen_elf[dh]] = (data, line, False)
            if not is_xor:
                if is_comment and c_start > 0 and c_end >= c_start:
                    line_set.update(range(c_start, c_end + 1))
                else:
                    for sp in spans:
                        span_set.add(sp)
                        out['asset_node_keys'].add(sp)

    str_inner_ranges = [] if code_str and '#' in code_str else None
    if tree is not None:
        if allow_kpa:
            auto_keys: List[bytes] = []
            seen_ak: Set[bytes] = set()
            if extra_xor_keys:
                for ek in extra_xor_keys:
                    if ek and ek not in seen_ak:
                        seen_ak.add(ek)
                        auto_keys.append(ek)
            for nd in walk(tree):
                if len(auto_keys) >= 64:
                    break
                if isinstance(nd, ast.Constant):
                    v = nd.value
                    if isinstance(v, (bytes, bytearray)) and 1 <= len(v) <= 64:
                        bv = bytes(v)
                        if any(bv) and bv not in seen_ak:
                            seen_ak.add(bv)
                            auto_keys.append(bv)
                    elif isinstance(v, str) and 1 <= len(v) <= 64 and '\n' not in v:
                        sv = v.strip()
                        if sv:
                            bs = sv.encode('utf-8', 'ignore')[:64]
                            if bs and any(bs) and bs not in seen_ak:
                                seen_ak.add(bs)
                                auto_keys.append(bs)
                            if 8 <= len(sv) <= 64 and (len(sv) & 1) == 0 and set(sv) <= _HEX_SET:
                                try:
                                    hb = binascii.unhexlify(sv)
                                    if any(hb) and hb not in seen_ak:
                                        seen_ak.add(hb)
                                        auto_keys.append(hb)
                                except Exception:
                                    pass
            extra_xor_keys = auto_keys
        cands = _collect_ast_cands(tree, str_inner_ranges)
        for val, spans, ln in cands:
            if isinstance(val, bytes):
                hits = probe_bytes(val, allow_assets=include_assets, allow_kpa=allow_kpa, extra_keys=extra_xor_keys)
            else:
                hits = probe_text(val, allow_assets=include_assets, allow_kpa=allow_kpa, extra_keys=extra_xor_keys)
            if hits:
                _record_hits(hits, spans, ln)

    if str_inner_ranges is not None:
        for c_lines, st_ln, ed_ln in _collect_comment_blobs(code_str, str_inner_ranges):
            hits = probe_text(''.join(c_lines), allow_assets=False, allow_kpa=allow_kpa, extra_keys=extra_xor_keys)
            c_s, c_e = st_ln, ed_ln
            if not hits and len(c_lines) >= 3:
                if len(c_lines[0]) < len(c_lines[1]):
                    hits = probe_text(''.join(c_lines[1:]), allow_assets=False, allow_kpa=allow_kpa, extra_keys=extra_xor_keys)
                    if hits:
                        c_s = st_ln + 1
                if not hits and len(c_lines[-1]) < len(c_lines[-2]):
                    hits = probe_text(''.join(c_lines[:-1]), allow_assets=False, allow_kpa=allow_kpa, extra_keys=extra_xor_keys)
                    if hits:
                        c_e = ed_ln - 1
            if hits:
                _record_hits(hits, [], c_s, is_comment=True, c_start=c_s, c_end=c_e)

    out['asset_lines'] = line_set
    out['asset_spans'] = [list(sp) for sp in sorted(span_set)]
    return out
