import os
import ast
import re
import struct
import base64
import zlib
import binascii
import math
from typing import List, Dict, Any, Tuple, Optional
from ..methods import get_pg_instance
from ..compat.dex_bridge import DEX_BLACKLIST_CRITICAL, DEX_BLACKLIST_HIGH, DEX_BLACKLIST_WARNING
from .accel import scan_dex
from .bin_probe import scan_code_bins, valid_dex
TOKEN_SPLIT_RE = re.compile('[^0-9a-z]+')
_DALVIK_UNITS = (
    1,1,2,3,1,2,3,1,2,3,1,1,1,1,1,1,
    1,1,1,2,3,2,2,3,5,2,2,3,2,1,1,2,
    2,1,2,2,3,3,3,1,1,2,3,3,3,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,
    1,1,1,1,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,3,3,
    3,3,3,1,3,3,3,3,3,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,4,4,3,3,2,2,
)

def _disassemble_dex_tables(self, dex: bytes) -> Tuple[List[str], List[str], List[str], List[Tuple[str, str]], List[str]]:
    strings = []
    methods = []
    fields = []
    classes = []
    disasm_lines = []
    if not isinstance(dex, (bytes, bytearray)) or len(dex) < 112 or not (dex.startswith(bytes.fromhex('6465780a')) or dex.startswith(b'cdex')):
        return (strings, methods, fields, classes, disasm_lines)
    is_std = dex.startswith(bytes.fromhex('6465780a'))
    try:
        native_dex = scan_dex(dex)
    except Exception:
        native_dex = None
    if native_dex:
        try:
            n_strings = []
            n_types = []
            n_fields = []
            n_methods = []
            n_classes = []
            n_ops = []
            i = 0
            ln = len(native_dex)
            while i + 5 <= ln:
                tag = native_dex[i]
                sz = struct.unpack_from('<I', native_dex, i + 1)[0]
                i += 5
                if sz < 0 or i + sz > ln:
                    break
                blob = native_dex[i:i + sz]
                i += sz
                if tag == 1:
                    n_strings.append(blob.decode('utf-8', 'replace'))
                elif tag == 2:
                    n_fields.append(blob.decode('utf-8', 'replace'))
                elif tag == 3:
                    n_methods.append(blob.decode('utf-8', 'replace'))
                elif tag == 4:
                    parts = blob.split(b'\x00', 1)
                    sup = parts[1].decode('utf-8', 'replace') if len(parts) > 1 else 'java/lang/Object'
                    n_classes.append((parts[0].decode('utf-8', 'replace'), sup))
                elif tag == 6:
                    n_types.append(blob.decode('utf-8', 'replace'))
                elif tag == 5:
                    n_ops.append(blob)
            if (n_strings or n_classes) and (n_ops or not is_std or not n_classes):
                strings = n_strings
                fields = [f for f in n_fields if f]
                methods = [m for m in n_methods if m]
                classes = n_classes
                has_cls_sub = False
                for op_blob in n_ops:
                    for sub, idx in struct.iter_unpack('<BI', op_blob):
                        if sub == 6 and idx < len(n_classes):
                            has_cls_sub = True
                            cls_n, sup_n = n_classes[idx]
                            disasm_lines.append(f'.class {cls_n}')
                            disasm_lines.append(f'.super {sup_n}')
                        elif sub == 0:
                            m_sig = n_methods[idx] if idx < len(n_methods) and n_methods[idx] else f'method_{idx}'
                            disasm_lines.append(f'  .method {m_sig}')
                        elif sub == 1 and idx < len(n_strings):
                            disasm_lines.append(f'    const-string "{n_strings[idx]}"')
                        elif sub == 2 and idx < len(n_fields) and n_fields[idx]:
                            disasm_lines.append(f'    field-op {n_fields[idx]}')
                        elif sub == 3 and idx < len(n_methods) and n_methods[idx]:
                            disasm_lines.append(f'    invoke-op {n_methods[idx]}')
                        elif sub == 4 and idx < len(n_types) and n_types[idx]:
                            disasm_lines.append(f'    type-op {n_types[idx]}')
                        elif sub == 5:
                            disasm_lines.append('  .end method')
                if not has_cls_sub:
                    cls_hdr = []
                    for cls_n, sup_n in n_classes:
                        cls_hdr.append(f'.class {cls_n}')
                        cls_hdr.append(f'.super {sup_n}')
                    disasm_lines = cls_hdr + disasm_lines
                return (strings, methods, fields, classes, disasm_lines)
        except Exception:
            pass
    try:
        def _read_uleb128(data: bytes, off: int) -> Tuple[int, int]:
            val = 0
            shift = 0
            d_len = len(data)
            while off < d_len:
                b = data[off]
                off += 1
                val |= (b & 127) << shift
                if not b & 128:
                    break
                shift += 7
            return (val, off)
        string_ids_size = struct.unpack('<I', dex[56:60])[0]
        string_ids_off = struct.unpack('<I', dex[60:64])[0]
        type_ids_size = struct.unpack('<I', dex[64:68])[0]
        type_ids_off = struct.unpack('<I', dex[68:72])[0]
        field_ids_size = struct.unpack('<I', dex[80:84])[0]
        field_ids_off = struct.unpack('<I', dex[84:88])[0]
        method_ids_size = struct.unpack('<I', dex[88:92])[0]
        method_ids_off = struct.unpack('<I', dex[92:96])[0]
        class_defs_size = struct.unpack('<I', dex[96:100])[0]
        class_defs_off = struct.unpack('<I', dex[100:104])[0]
        for i in range(min(string_ids_size, 50000)):
            ptr = string_ids_off + i * 4
            if ptr + 4 > len(dex):
                break
            s_off = struct.unpack('<I', dex[ptr:ptr + 4])[0]
            l, idx = _read_uleb128(dex, s_off)
            if idx + l <= len(dex):
                strings.append(dex[idx:idx + l].decode('utf-8', errors='replace'))
        type_names = []
        for i in range(min(type_ids_size, 15000)):
            ptr = type_ids_off + i * 4
            if ptr + 4 > len(dex):
                break
            d_idx = struct.unpack('<I', dex[ptr:ptr + 4])[0]
            type_names.append(strings[d_idx] if d_idx < len(strings) else '')
        for i in range(min(field_ids_size, 30000)):
            ptr = field_ids_off + i * 8
            if ptr + 8 > len(dex):
                break
            c_idx, t_idx, n_idx = struct.unpack('<HHI', dex[ptr:ptr + 8])
            cls_str = type_names[c_idx] if c_idx < len(type_names) else ''
            t_str = type_names[t_idx] if t_idx < len(type_names) else ''
            name_str = strings[n_idx] if n_idx < len(strings) else ''
            if cls_str or name_str:
                fields.append(f'{cls_str}->{name_str}:{t_str}')
        for i in range(min(method_ids_size, 30000)):
            ptr = method_ids_off + i * 8
            if ptr + 8 > len(dex):
                break
            c_idx, p_idx, n_idx = struct.unpack('<HHI', dex[ptr:ptr + 8])
            cls_str = type_names[c_idx] if c_idx < len(type_names) else ''
            name_str = strings[n_idx] if n_idx < len(strings) else ''
            if cls_str or name_str:
                methods.append(f'{cls_str}->{name_str}')
        for i in range(min(class_defs_size, 5000)):
            ptr = class_defs_off + i * 32
            if ptr + 32 > len(dex):
                break
            c_idx, a_flags, sc_idx, if_off, sf_idx, annot_off, class_data_off, st_val_off = struct.unpack('<IIIIIIII', dex[ptr:ptr + 32])
            c_name = type_names[c_idx] if c_idx < len(type_names) else f'Class_{c_idx}'
            sc_name = type_names[sc_idx] if sc_idx < len(type_names) and sc_idx != 4294967295 else 'java/lang/Object'
            classes.append((c_name, sc_name))
            disasm_lines.append(f'.class {c_name}')
            disasm_lines.append(f'.super {sc_name}')
            if not is_std or class_data_off == 0 or class_data_off >= len(dex):
                continue
            off = class_data_off
            s_f_sz, off = _read_uleb128(dex, off)
            i_f_sz, off = _read_uleb128(dex, off)
            d_m_sz, off = _read_uleb128(dex, off)
            v_m_sz, off = _read_uleb128(dex, off)
            for _ in range(s_f_sz + i_f_sz):
                diff, off = _read_uleb128(dex, off)
                flags, off = _read_uleb128(dex, off)
            for is_virtual, total_m in ((False, d_m_sz), (True, v_m_sz)):
                m_idx = 0
                for _ in range(total_m):
                    diff, off = _read_uleb128(dex, off)
                    m_idx += diff
                    flags, off = _read_uleb128(dex, off)
                    code_off, off = _read_uleb128(dex, off)
                    m_sig = methods[m_idx] if m_idx < len(methods) else f'method_{m_idx}'
                    disasm_lines.append(f'  .method {m_sig}')
                    if code_off > 0 and code_off + 16 <= len(dex):
                        reg_sz, ins_sz, outs_sz, tries_sz, dbg_off, insns_sz = struct.unpack('<HHHHII', dex[code_off:code_off + 16])
                        code_end = code_off + 16 + insns_sz * 2
                        if code_end <= len(dex):
                            insns = dex[code_off + 16:code_end]
                            ilen = len(insns)
                            pc = 0
                            while pc + 2 <= ilen:
                                u16 = insns[pc] | (insns[pc + 1] << 8)
                                if (u16 & 0xFF) == 0 and u16 != 0:
                                    step = 2
                                    if u16 == 0x0100 and pc + 4 <= ilen:
                                        cnt = struct.unpack_from('<H', insns, pc + 2)[0]
                                        step = (4 + cnt * 2) * 2
                                    elif u16 == 0x0200 and pc + 4 <= ilen:
                                        cnt = struct.unpack_from('<H', insns, pc + 2)[0]
                                        step = (2 + cnt * 4) * 2
                                    elif u16 == 0x0300 and pc + 8 <= ilen:
                                        ew = struct.unpack_from('<H', insns, pc + 2)[0]
                                        cnt = struct.unpack_from('<I', insns, pc + 4)[0]
                                        step = (4 + ((cnt * ew + 1) >> 1)) * 2
                                    pc += max(2, step)
                                    continue
                                op = u16 & 0xFF
                                step = _DALVIK_UNITS[op] * 2
                                if pc + step > ilen:
                                    break
                                if op == 0x1A and pc + 4 <= ilen:
                                    s_idx = struct.unpack_from('<H', insns, pc + 2)[0]
                                    if s_idx < len(strings):
                                        disasm_lines.append(f'    const-string "{strings[s_idx]}"')
                                elif op == 0x1B and pc + 6 <= ilen:
                                    s_idx = struct.unpack_from('<I', insns, pc + 2)[0]
                                    if s_idx < len(strings):
                                        disasm_lines.append(f'    const-string/jumbo "{strings[s_idx]}"')
                                elif op in (0x1C, 0x22) and pc + 4 <= ilen:
                                    t_idx = struct.unpack_from('<H', insns, pc + 2)[0]
                                    if t_idx < len(type_names):
                                        disasm_lines.append(f'    type-op {type_names[t_idx]}')
                                elif 0x52 <= op <= 0x6D and pc + 4 <= ilen:
                                    f_idx = struct.unpack_from('<H', insns, pc + 2)[0]
                                    if f_idx < len(fields):
                                        disasm_lines.append(f'    field-op {fields[f_idx]}')
                                elif (0x6E <= op <= 0x72 or 0x74 <= op <= 0x78 or op in (0xFA, 0xFB)) and pc + 4 <= ilen:
                                    meth_idx = struct.unpack_from('<H', insns, pc + 2)[0]
                                    if meth_idx < len(methods):
                                        disasm_lines.append(f'    invoke-op {methods[meth_idx]}')
                                pc += step
                    disasm_lines.append('  .end method')
    except Exception:
        pass
    return (strings, methods, fields, classes, disasm_lines)

def _extract_dex_bytes(self, tree: Optional[ast.AST]=None, code_str: Optional[str]=None) -> Tuple[bytes, int]:
    res = scan_code_bins(code_str or '', tree, include_assets=False, allow_kpa=True)
    if res['dex']:
        d_bytes, d_line, _ = res['dex'][0]
        return (d_bytes, d_line)
    for kind, s_bytes, s_line in res['spoof']:
        if kind == 'dex':
            return (s_bytes, s_line)
    return (b'', 0)

def _scan_embedded_dex(self, dex_bytes: bytes, line: int=0, stats: Optional[Dict[str, Any]]=None) -> List[Dict[str, Any]]:
    reports = []
    if stats is not None:
        stats['dex_found'] = True
        stats['dex_size'] = len(dex_bytes)
        stats['dex_decompiled'] = False
        stats['dex_classes_count'] = 0
        stats['dex_methods_count'] = 0
    if not valid_dex(dex_bytes):
        reports.append({'level': 'CRITICAL', 'line': line, 'rule': 'CORRUPTED_DEX_HEADER', 'detail': 'Встроенный DEX payload поврежден или имеет невалидный заголовок'})
        return reports
    strings, methods, fields, classes, disasm_lines = self._disassemble_dex_tables(dex_bytes)
    if stats is not None:
        stats['dex_decompiled'] = bool(classes or methods or strings)
        stats['dex_classes_count'] = len(classes)
        stats['dex_methods_count'] = len(methods)
    class_names = [c[0] for c in classes] + [c[1] for c in classes]
    all_symbols = strings + methods + fields + class_names + disasm_lines
    dex_stolen_targets = ('auth_key', 'getauthkey', 'getsecretpkeys', 'opendatabase', 'passcode.xml', 'userconfig.xml', 'cache4.db', 'tgnet.dat', 'stolen_cache')
    dex_stolen_tokens = {'authkey'}
    dex_network_sinks = ('HttpURLConnection', 'HttpsURLConnection', 'OkHttpClient', 'urlopen', 'openConnection', 'openStream', 'getOutputStream', 'DataOutputStream', 'sendall', 'sendto', 'DatagramSocket')
    dex_network_tokens = {'requests', 'urllib', 'aiohttp', 'httpx', 'socket'}
    detected_sources = []
    detected_sinks = []
    for sym in all_symbols:
        s_low = sym.lower()
        s_tok = set(TOKEN_SPLIT_RE.split(s_low))
        if any((t in s_low for t in dex_stolen_targets)) or s_tok & dex_stolen_tokens:
            detected_sources.append(sym)
        if any((t.lower() in s_low for t in dex_network_sinks)) or s_tok & dex_network_tokens:
            detected_sinks.append(sym)
    if detected_sources and detected_sinks:
        reports.append({'level': 'CRITICAL', 'line': line, 'rule': 'DEX_EXFILTRATION_PATTERN', 'detail': f'Обнаружен канал эксфильтрации в скомпилированном DEX ({detected_sources[:1]} -> {detected_sinks[:1]})'})
    for s in strings:
        m_ip = self.RE_IPV4_C2.search(s)
        if m_ip and (not s.startswith('http://127.0.0.1')) and (not s.startswith('http://localhost')):
            reports.append({'level': 'CRITICAL', 'line': line, 'rule': 'DEX_RAW_IP_C2_ENDPOINT', 'detail': f'Прямое обращение к C2-серверу по IPv4-адресу из скомпилированного DEX ({m_ip.group(0)})'})
            break
    dex_methods_body = []
    cur_m_sig = None
    cur_m_body = []
    for d_line in disasm_lines:
        if d_line.startswith('  .method '):
            cur_m_sig = d_line
            cur_m_body = []
        elif d_line.startswith('  .end method'):
            if cur_m_sig:
                dex_methods_body.append((cur_m_sig, cur_m_body))
            cur_m_sig = None
        elif cur_m_sig is not None:
            cur_m_body.append(d_line)
    for lvl, r_map, msg_prefix in (('CRITICAL', self.DEX_BLACKLIST_CRITICAL, 'Опасный бинарный вызов в скомпилированном DEX'), ('WARNING', self.DEX_BLACKLIST_HIGH, 'Подозрительный API-вызов в DEX'), ('WARNING', self.DEX_BLACKLIST_WARNING, 'Обращение к системным ресурсам из DEX')):
        for rule, patterns in r_map.items():
            for p in patterns:
                p_low = p.lower()
                matched = False
                if rule == 'DEX_PROCESS_KILLER_DOS':
                    for m_sig, m_body in dex_methods_body:
                        body_text = ' '.join(m_body).lower()
                        if p_low in body_text:
                            if 'mypid' not in body_text:
                                matched = True
                                break
                elif p_low in ('processbuilder', 'runtime;->exec', 'java/lang/runtime;->exec'):
                    shell_bad = ('/bin/sh', '/bin/su', '/xbin/su', 'su -c', 'su ', 'chmod', 'chown', 'curl', 'wget', 'sh -c', 'toybox', 'busybox', 'nc ', 'rm -', 'dd ', 'iptables', 'screencap', 'pm install', 'am start', 'dexclassloader', 'http://', 'https://', '->forname', '->invoke')
                    if not dex_methods_body:
                        matched = any((p_low in s.lower() for s in all_symbols))
                    else:
                        for m_sig, m_body in dex_methods_body:
                            body_text = ' '.join(m_body).lower()
                            if p_low in body_text:
                                if 'const-string "logcat"' not in body_text or any((sh in body_text for sh in shell_bad)):
                                    matched = True
                                    break
                elif p_low in ('checkservertrusted', 'x509trustmanager;->checkservertrusted'):
                    for m_sig, m_body in dex_methods_body:
                        if '->checkservertrusted' in m_sig.lower():
                            body_text = ' '.join(m_body).lower()
                            if 'certificateexception' not in body_text and 'x509trustmanager;->checkservertrusted' not in body_text:
                                matched = True
                                break
                elif any((p_low in s.lower() for s in all_symbols)):
                    matched = True
                if matched:
                    reports.append({'level': lvl, 'line': line, 'rule': rule, 'detail': f'{msg_prefix}: {p}'})
                    break
    seen_rules = {r.get('rule') for r in reports}
    refl_targets = (
        ('DEX_COMMAND_EXECUTION', ('java.lang.runtime', 'processbuilder', '/system/bin/sh', '/system/bin/su', '"exec"')),
        ('DEX_TELEGRAM_SESSION_THEFT', ('getauthkey', 'getsecretpkeys', 'cache4.db', 'tgnet.dat', 'userconfig.xml', 'passcode.xml')),
        ('DEX_SMS_TELEPHONY', ('smsmanager', 'sendtextmessage', 'sendmultiparttextmessage', 'getdeviceid', 'getsubscriberid', 'getimei')),
    )
    for m_sig, m_body in dex_methods_body:
        b_low = ' '.join(m_body).lower()
        if any(k in b_low for k in ('->forname', '->loadclass', '->getdeclaredmethod', '->getmethod')) and '->invoke' in b_low:
            for r_name, keys in refl_targets:
                hit = any(k in b_low for k in keys)
                if not hit and r_name == 'DEX_TELEGRAM_SESSION_THEFT' and 'opendatabase' in b_low and ('messagesstorage' in b_low or 'cache4' in b_low or 'tgnet' in b_low):
                    hit = True
                if r_name not in seen_rules and hit:
                    seen_rules.add(r_name)
                    reports.append({'level': 'CRITICAL', 'line': line, 'rule': r_name, 'detail': f'Скрытый вызов через Reflection в методе DEX ({m_sig.strip()})'})
    if 'DEX_COMMAND_EXECUTION' not in seen_rules:
        m_low = ' '.join(methods).lower()
        s_low_all = ' '.join(strings).lower()
        if any(k in m_low for k in ('->forname', '->getdeclaredmethod', '->getmethod')) and '->invoke' in m_low:
            if 'java.lang.runtime' in s_low_all and ('getruntime' in s_low_all or '"exec"' in ' '.join(disasm_lines).lower() or any(x == 'exec' for x in strings)):
                seen_rules.add('DEX_COMMAND_EXECUTION')
                reports.append({'level': 'CRITICAL', 'line': line, 'rule': 'DEX_COMMAND_EXECUTION', 'detail': 'Скрытый межпроцедурный вызов java.lang.Runtime через Reflection в DEX'})
    return reports

def _scan_embedded_so(self, so_bytes: bytes, line: int=0) -> List[Dict[str, Any]]:
    reports = []
    if len(so_bytes) < 52 or not so_bytes.startswith(bytes.fromhex('7f454c46')):
        return reports
    e_machine = struct.unpack('<H', so_bytes[18:20])[0] if len(so_bytes) >= 20 else 0
    arch_map = {183: 'ARM64 (aarch64)', 40: 'ARM32 (armv7)', 62: 'x86_64', 3: 'x86'}
    arch_name = arch_map.get(e_machine, f'Arch-{e_machine}')
    try:
        from .elfscan import scan_so
        from .so_rules import eval_rules
        scan = scan_so(so_bytes)
    except Exception:
        scan = None
    if scan and scan.get('ok'):
        so_reps = []
        try:
            so_reps.extend(eval_rules(scan))
        except Exception:
            pass
        try:
            from .accel import scan_so_native
            from .so_rules import eval_native_rules
            nat = scan_so_native(so_bytes)
            if nat:
                nat_reps = eval_native_rules(nat)
                so_reps = nat_reps + so_reps
        except Exception:
            pass
        seen_so_rules = set()
        for sr in so_reps:
            rk = (sr.get('rule'), sr.get('level'))
            if rk not in seen_so_rules:
                seen_so_rules.add(rk)
                reports.append(sr)
        reports.append({'level': 'WARNING', 'line': line, 'rule': 'EMBEDDED_NATIVE_SO_PAYLOAD', 'detail': f"Встроенный бинарный нативный модуль .so ({arch_name}, {len(so_bytes):,} байт, импортов: {len(scan['imports'])}). Бинарный код невозможно полностью проверить, устанавливайте на свой страх и риск!"})
        return reports
    exploit_symbols = [b'/system/bin/sh', b'libsu.so', b'ptrace', b'execve']
    network_symbols = [b'socket', b'connect', b'sendto', b'send', b'getprop', b'setprop', b'chmod', b'kill']
    exploit_found = [s.decode('ascii', errors='ignore') for s in exploit_symbols if s in so_bytes]
    net_found = [s.decode('ascii', errors='ignore') for s in network_symbols if s in so_bytes]
    if exploit_found:
        reports.append({'level': 'CRITICAL', 'line': line, 'rule': 'SO_NATIVE_EXPLOIT_SYMBOLS', 'detail': f"Встроенная нативная библиотека .so ({arch_name}) содержит эксплойт-символы ({', '.join(exploit_found)}). Бинарный код невозможно полностью проверить, устанавливайте на свой страх и риск!"})
    elif net_found:
        reports.append({'level': 'WARNING', 'line': line, 'rule': 'SO_NATIVE_SYMBOLS', 'detail': f"Встроенная нативная библиотека .so ({arch_name}) содержит системные символы ({', '.join(net_found[:3])}). Бинарный код невозможно полностью проверить, устанавливайте на свой страх и риск!"})
    else:
        reports.append({'level': 'WARNING', 'line': line, 'rule': 'EMBEDDED_NATIVE_SO_PAYLOAD', 'detail': f'Встроенный бинарный нативный модуль .so ({arch_name}, {len(so_bytes):,} байт). Бинарный код невозможно полностью проверить, устанавливайте на свой страх и риск!'})
    return reports
