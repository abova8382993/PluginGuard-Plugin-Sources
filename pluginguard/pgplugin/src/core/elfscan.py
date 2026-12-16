import struct
import re
from math import log2


def _u16(b, o, e='<'):
    return struct.unpack_from(e + 'H', b, o)[0]


def _u32(b, o, e='<'):
    return struct.unpack_from(e + 'I', b, o)[0]


def _i32(b, o, e='<'):
    return struct.unpack_from(e + 'i', b, o)[0]


def _u64(b, o, e='<'):
    return struct.unpack_from(e + 'Q', b, o)[0]


def _i64(b, o, e='<'):
    return struct.unpack_from(e + 'q', b, o)[0]


def _cstr(b, o, mx=256):
    if o is None or o < 0 or o >= len(b):
        return ''
    e = b.find(b'\0', o, min(len(b), o + mx))
    if e < 0:
        e = min(len(b), o + mx)
    try:
        return b[o:e].decode('utf-8', 'ignore')
    except Exception:
        return ''


def _entropy(b):
    n = len(b)
    if not n:
        return 0.0
    e = 0.0
    for v in range(256):
        c = b.count(bytes((v,)))
        if c:
            p = c / n
            e -= p * log2(p)
    return e


def _gnu_count(b, gh, n, is64=True, end='<'):
    if gh is None or gh + 16 > n:
        return 0
    nb = _u32(b, gh, end)
    symoff = _u32(b, gh + 4, end)
    bsz = _u32(b, gh + 8, end)
    base = gh + 16 + (8 if is64 else 4) * bsz
    if nb < 1 or nb > 100000 or base + 4 * nb > n:
        return 0
    mx = 0
    for i in range(nb):
        v = _u32(b, base + 4 * i, end)
        if v > mx:
            mx = v
    if mx < symoff:
        return symoff
    ch = base + 4 * nb
    j = mx - symoff
    cnt = mx
    while ch + 4 * j + 4 <= n and cnt < 200000:
        if _u32(b, ch + 4 * j, end) & 1:
            return cnt + 1
        j += 1
        cnt += 1
    return cnt


def scan_so(b):
    r = {'ok': False, 'imports': [], 'exports': [], 'needed': [], 'strings': [], 'plt_imports': [], 'entropy_exec': 0.0, 'overlay': 0, 'rwx': False, 'stripped_shdr': False, 'textrel': False, 'arch': ''}
    try:
        n = len(b)
        if n < 52 or b[:4] != b'\x7fELF':
            return r
        if b[4] not in (1, 2) or b[5] not in (1, 2):
            return r
        is64 = b[4] == 2
        if is64 and n < 64:
            return r
        end = '<' if b[5] == 1 else '>'
        machine = _u16(b, 18, end)
        r['arch'] = {183: 'ARM64 (aarch64)', 40: 'ARM32 (armv7)', 62: 'x86_64', 3: 'x86'}.get(machine, f'Arch-{machine}')
        if is64:
            phoff = _u64(b, 32, end)
            shoff = _u64(b, 40, end)
            phent = _u16(b, 54, end) or 56
            phnum = _u16(b, 56, end)
            shent = _u16(b, 58, end) or 64
            shnum = _u16(b, 60, end)
            shstrndx = _u16(b, 62, end)
            min_ph, min_sh = 56, 64
        else:
            phoff = _u32(b, 28, end)
            shoff = _u32(b, 32, end)
            phent = _u16(b, 42, end) or 32
            phnum = _u16(b, 44, end)
            shent = _u16(b, 46, end) or 40
            shnum = _u16(b, 48, end)
            shstrndx = _u16(b, 50, end)
            min_ph, min_sh = 32, 40
        if phnum > 512 or (phnum and (phent < min_ph or phoff + phnum * phent > n)):
            return r
        loads = []
        dyn_off = 0
        dyn_sz = 0
        max_end = 0
        for i in range(phnum):
            o = phoff + i * phent
            pt = _u32(b, o, end)
            if is64:
                pf = _u32(b, o + 4, end)
                poff = _u64(b, o + 8, end)
                pv = _u64(b, o + 16, end)
                pfsz = _u64(b, o + 32, end)
            else:
                poff = _u32(b, o + 4, end)
                pv = _u32(b, o + 8, end)
                pfsz = _u32(b, o + 16, end)
                pf = _u32(b, o + 24, end)
            if pt == 1:
                loads.append((pf, poff, pv, pfsz))
                if pf & 2 and pf & 1:
                    r['rwx'] = True
                if poff + pfsz > max_end and poff + pfsz <= n:
                    max_end = poff + pfsz
            elif pt == 2:
                dyn_off = poff
                dyn_sz = pfsz

        def v2o(v):
            for pf, poff, pv, pfsz in loads:
                if pv <= v < pv + pfsz:
                    return poff + (v - pv)
            return None

        needed_offs = []
        strtab = 0
        strsz = 0
        symtab = 0
        syment = 24 if is64 else 16
        gnuhash = 0
        sysvhash = 0
        jmprel = 0
        pltrelsz = 0
        pltrel = 7 if is64 else 17
        dstep = 16 if is64 else 8
        if dyn_off and dyn_off + dstep <= n:
            limit = min(n, dyn_off + dyn_sz) if dyn_sz else n
            o = dyn_off
            while o + dstep <= limit:
                tag = _i64(b, o, end) if is64 else _i32(b, o, end)
                val = _u64(b, o + 8, end) if is64 else _u32(b, o + 4, end)
                o += dstep
                if tag == 0:
                    break
                if tag == 1:
                    needed_offs.append(val)
                elif tag == 4:
                    sysvhash = val
                elif tag == 5:
                    strtab = val
                elif tag == 6:
                    symtab = val
                elif tag == 10:
                    strsz = val
                elif tag == 11 and val:
                    syment = val
                elif tag == 20:
                    pltrel = val
                elif tag == 23:
                    jmprel = val
                elif tag == 2:
                    pltrelsz = val
                elif tag == 22:
                    r['textrel'] = True
                elif tag == 30 and val & 4:
                    r['textrel'] = True
                elif tag == 0x6FFFFEF6:
                    gnuhash = val
        if syment < (24 if is64 else 16):
            syment = 24 if is64 else 16
        str_o = v2o(strtab) if strtab else None
        if str_o is not None and (strsz < 1 or str_o + strsz > n):
            strsz = max(0, min(strsz if strsz else n - str_o, n - str_o))
        for no in needed_offs[:32]:
            s = _cstr(b, (str_o + no) if str_o is not None and no < strsz else None, 128)
            if s:
                r['needed'].append(s)
        sym_o = v2o(symtab) if symtab else None
        symc = _gnu_count(b, v2o(gnuhash), n, is64=is64, end=end) if gnuhash else 0
        if symc == 0 and sysvhash:
            ho = v2o(sysvhash)
            if ho is not None and ho + 8 <= n:
                symc = _u32(b, ho + 4, end)
        if symc == 0 and sym_o is not None and str_o is not None and str_o > sym_o:
            symc = (str_o - sym_o) // syment
        if symc > 60000:
            symc = 60000
        if sym_o is not None and str_o is not None and symc:
            for i in range(symc):
                o = sym_o + i * syment
                if o + syment > n:
                    break
                nm = _u32(b, o, end)
                if nm >= strsz:
                    continue
                s = _cstr(b, str_o + nm, 128)
                if not s:
                    continue
                shndx = _u16(b, o + (6 if is64 else 14), end)
                st_info = b[o + (4 if is64 else 12)]
                if shndx == 0:
                    r['imports'].append(s)
                elif st_info >> 4 == 1:
                    r['exports'].append(s)
        if jmprel and pltrelsz:
            jr_o = v2o(jmprel)
            if jr_o is not None:
                rsz = (16 if pltrel == 17 else 24) if is64 else (12 if pltrel == 7 else 8)
                cnt = pltrelsz // rsz
                if cnt > 20000:
                    cnt = 20000
                for i in range(cnt):
                    o = jr_o + i * rsz
                    if o + rsz > n:
                        break
                    si = (_u64(b, o + 8, end) >> 32) if is64 else (_u32(b, o + 4, end) >> 8)
                    if si < symc and sym_o is not None and str_o is not None:
                        so2 = sym_o + si * syment
                        if so2 + syment <= n:
                            nm = _u32(b, so2, end)
                            if nm < strsz:
                                s = _cstr(b, str_o + nm, 128)
                                if s:
                                    r['plt_imports'].append(s)
        sections = []
        if shoff and shnum and shent >= min_sh and shoff + shnum * shent <= n and shnum < 4000 and shstrndx < shnum:
            names_o = None
            sxs = shoff + shstrndx * shent
            if sxs + shent <= n:
                names_o = _u64(b, sxs + 24, end) if is64 else _u32(b, sxs + 16, end)
            for i in range(shnum):
                o = shoff + i * shent
                sh_type = _u32(b, o + 4, end)
                if is64:
                    sh_flags = _u64(b, o + 8, end)
                    sh_off = _u64(b, o + 24, end)
                    sh_size = _u64(b, o + 32, end)
                    sh_link = _u32(b, o + 40, end)
                    sh_entsize = _u64(b, o + 56, end)
                else:
                    sh_flags = _u32(b, o + 8, end)
                    sh_off = _u32(b, o + 16, end)
                    sh_size = _u32(b, o + 20, end)
                    sh_link = _u32(b, o + 24, end)
                    sh_entsize = _u32(b, o + 36, end)
                nm = ''
                if names_o is not None:
                    nm = _cstr(b, names_o + _u32(b, o, end), 64)
                sections.append((nm, sh_type, sh_flags, sh_off, sh_size, sh_link, sh_entsize))
                if sh_type != 8 and sh_off + sh_size <= n and sh_off + sh_size > max_end:
                    max_end = sh_off + sh_size
        else:
            r['stripped_shdr'] = True
        if not r['imports'] and sections:
            for nm2, stype2, _, soff2, ssz2, slink2, sent2 in sections:
                if stype2 in (2, 11) and 0 <= slink2 < len(sections) and soff2 + ssz2 <= n:
                    st_ent = sent2 if sent2 >= (24 if is64 else 16) else (24 if is64 else 16)
                    str_sec = sections[slink2]
                    if str_sec[1] == 3 and str_sec[3] + str_sec[4] <= n:
                        seen_i = set(r['imports'])
                        seen_e = set(r['exports'])
                        sc_cnt = min(40000, ssz2 // st_ent)
                        for idx2 in range(sc_cnt):
                            qo = soff2 + idx2 * st_ent
                            nm_off = _u32(b, qo, end)
                            if nm_off >= str_sec[4]:
                                continue
                            sym_s = _cstr(b, str_sec[3] + nm_off, 128)
                            if not sym_s:
                                continue
                            shndx2 = _u16(b, qo + (6 if is64 else 14), end)
                            info2 = b[qo + (4 if is64 else 12)]
                            if shndx2 == 0 and sym_s not in seen_i:
                                seen_i.add(sym_s)
                                r['imports'].append(sym_s)
                            elif shndx2 != 0 and (info2 >> 4) == 1 and sym_s not in seen_e:
                                seen_e.add(sym_s)
                                r['exports'].append(sym_s)
        ent = 0.0
        exec_ranges = [(o2, s2) for nm2, t2, f2, o2, s2, _, _ in sections if f2 & 4 and s2 > 4096]
        if not exec_ranges:
            exec_ranges = [(poff, pfsz) for pf, poff, pv, pfsz in loads if pf & 1 and pfsz > 4096]
        for o2, s2 in exec_ranges:
            if o2 + s2 > n:
                s2 = n - o2
            if s2 > 1048576:
                s2 = 1048576
            e = _entropy(b[o2:o2 + s2])
            if e > ent:
                ent = e
        r['entropy_exec'] = round(ent, 3)
        if max_end and n - max_end > 4096:
            r['overlay'] = n - max_end
        strs = []
        seen_s = set()
        cap = 6000
        str_ranges = [(poff, pfsz) for pf, poff, pv, pfsz in loads]
        if not str_ranges and sections:
            str_ranges = [(o2, s2) for nm2, t2, f2, o2, s2, _, _ in sections if t2 in (1, 3) and s2 > 0]
        for poff, pfsz in str_ranges:
            if poff + pfsz > n:
                pfsz = n - poff
            if pfsz > 4194304:
                pfsz = 4194304
            if pfsz <= 0:
                continue
            for m in re.finditer(b'[ -~]{4,}', b[poff:poff + pfsz]):
                s = m.group().decode('ascii', 'ignore')
                if s not in seen_s:
                    seen_s.add(s)
                    strs.append(s)
                    if len(strs) >= cap:
                        break
            if len(strs) >= cap:
                break
        r['strings'] = strs[:cap]
        r['ok'] = True
    except Exception:
        pass
    return r
