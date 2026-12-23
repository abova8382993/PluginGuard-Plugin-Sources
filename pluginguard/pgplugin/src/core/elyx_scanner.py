import os
import io
import json
import re
import tokenize
import zipfile
import hashlib
import time
import ast
import threading
import traceback
from typing import List, Dict, Any, Tuple, Optional
from android.view import View
from java import dynamic_proxy
from ui.bulletin import BulletinHelper
from android_utils import run_on_ui_thread as _post_ui_next
from client_utils import get_last_fragment
from .static_scanner import scan_plugin_code
from .pyc_dis import scan_pyc_data
from .bin_probe import probe_bytes, _extract_media_polyglot_tails
from .cache_db import _get_cached_scan_result, _save_cached_scan_result, _save_last_scan_stats
from ..methods import get_pg_instance, _tr, run_on_ui_thread, find_class
from ..hooks.sheet_state import get_sheet_id as _get_sheet_id, _verified_guard_sheets

def _decode_py_source(raw_data: bytes, filename: str='') -> Tuple[str, List[Dict[str, Any]]]:
    reps: List[Dict[str, Any]] = []
    if not raw_data:
        return ('', reps)
    if b'\x00' in raw_data:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'OBFUSCATED_CODE_STRUCTURE', 'detail': f'Обнаружены нулевые байты \\x00 в исходнике {filename}'.strip()})
    enc = 'utf-8'
    try:
        enc, _ = tokenize.detect_encoding(io.BytesIO(raw_data).readline)
    except Exception:
        enc = 'utf-8'
    enc_low = (enc or 'utf-8').lower().replace('_', '-')
    if enc_low not in ('utf-8', 'utf-8-sig', 'ascii', 'us-ascii'):
        is_esc = 'unicode-escape' in enc_low
        reps.append({'level': 'CRITICAL' if is_esc else 'WARNING', 'line': 0, 'rule': 'OBFUSCATED_CODE_STRUCTURE', 'detail': f'Нестандартная кодировка PEP 263 ({enc}) в {filename}'.strip()})
        try:
            tree = ast.parse(raw_data)
            return (ast.unparse(tree), reps)
        except Exception:
            pass
    try:
        return (raw_data.decode(enc or 'utf-8', errors='replace'), reps)
    except Exception:
        return (raw_data.decode('utf-8', errors='ignore'), reps)

def _parse_yaml_simple(text: str) -> Dict[str, Any]:
    res = {}
    curr_key = None
    curr_map = None
    for line in text.splitlines():
        line_s = line.strip()
        if not line_s or line_s.startswith('#'):
            continue
        if line.startswith(('  ', '\t')) and ':' in line_s and curr_key:
            k, v = line_s.split(':', 1)
            k, v = (k.strip(), v.strip().strip('"\''))
            if curr_map is None:
                curr_map = {}
                res[curr_key] = curr_map
            if k:
                curr_map[k] = v
            continue
        curr_key = None
        curr_map = None
        if ':' in line_s:
            k, v = line_s.split(':', 1)
            k, v = (k.strip(), v.strip().strip('"\''))
            if k:
                if not v and (line_s.endswith(':') or line_s.endswith(': ')):
                    curr_key = k
                else:
                    res[k] = v
    return res

def _read_elyx_metadata(self, zf: zipfile.ZipFile) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    names = set(zf.namelist())
    refmap = {}
    for r_name in ('refmap.json', 'refmap.yml', 'refmap.yaml'):
        if r_name in names:
            try:
                raw = zf.read(r_name).decode('utf-8', errors='ignore')
                refmap = json.loads(raw) if r_name.endswith('.json') else self._parse_yaml_simple(raw)
                break
            except Exception:
                pass
    meta_path = refmap.get('metainfo', '')
    if not meta_path or meta_path not in names:
        for cand in ('meta.yml', 'meta.yaml', 'meta.json', 'metainfo.yml', 'metainfo.yaml', 'metainfo.json'):
            if cand in names:
                meta_path = cand
                break
    meta = {}
    if meta_path and meta_path in names:
        try:
            raw = zf.read(meta_path).decode('utf-8', errors='ignore')
            meta = json.loads(raw) if meta_path.endswith('.json') else self._parse_yaml_simple(raw)
        except Exception:
            pass
    return (refmap, meta)

def _read_elyx_metadata_from_file(self, file_path: str) -> Dict[str, Any]:
    if not file_path or not os.path.exists(file_path) or (not zipfile.is_zipfile(file_path)):
        return {}
    try:
        with zipfile.ZipFile(file_path, 'r') as zf:
            _, meta = self._read_elyx_metadata(zf)
            return meta
    except Exception:
        return {}

def _perform_elyx_scan(self, file_path: str, file_hash: str='') -> Tuple[int, str, List[Dict[str, Any]], Dict[str, Any], bool]:
    t_start = time.perf_counter()
    reports = []
    max_archive_size = 25 * 1024 * 1024
    max_file_size = 10 * 1024 * 1024
    max_total_unpacked = 50 * 1024 * 1024
    if not file_path or not os.path.exists(file_path):
        return (0, _tr('elyx_error'), [], {}, True)
    f_size = os.path.getsize(file_path)
    if f_size > max_archive_size:
        reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'ARCHIVE_SIZE_EXCEEDED', 'detail': f'Размер архива превышает лимит безопасности ({f_size} > {max_archive_size})'})
        score, badge = self._calculate_security_score(reports, {})
        return (score, badge, reports, {}, True)
    if not zipfile.is_zipfile(file_path):
        reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'CORRUPTED_ARCHIVE', 'detail': 'Файл не является валидным ZIP-архивом'})
        score, badge = self._calculate_security_score(reports, {})
        return (score, badge, reports, {}, True)
    py_modules = []
    pyc_modules = 0
    pyc_pre_reps = {}
    dex_payloads = []
    so_payloads = []
    elyx_extra_entries = []
    dump_files = []
    unpacked_records = []
    total_unpacked = 0
    try:
        with zipfile.ZipFile(file_path, 'r') as zf:
            items = zf.infolist()
            for it in items:
                if '..' in it.filename or it.filename.startswith(('/', '\\')):
                    reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'ELYX_PATH_TRAVERSAL_ATTEMPT', 'detail': f'Обнаружена попытка Path Traversal (Zip Slip) в имени {it.filename}'})
                    break
            refmap, meta = self._read_elyx_metadata(zf)
            main_entry = str(refmap.get('main', 'main.py') or 'main.py').replace('\\', '/')
            namelist = set(zf.namelist())
            if main_entry not in namelist and (not any((n.endswith('/' + main_entry) for n in namelist))):
                reports.append({'level': 'WARNING', 'line': 0, 'rule': 'ELYX_ENTRY_POINT_MISSING', 'detail': f'Точка входа {main_entry} не найдена в архиве'})
            reqs_field = meta.get('requires')
            if reqs_field:
                req_str = str(reqs_field).lower()
                if 'http://' in req_str or re.search(r'https?://\d{1,3}(?:\.\d{1,3}){3}', req_str):
                    reports.append({'level': 'WARNING', 'line': 0, 'rule': 'ELYX_UNTRUSTED_DEPENDENCY_URL', 'detail': f'Небезопасный URL зависимости в meta.yml ({reqs_field})'})
            pip_reqs = meta.get('requirements')
            if pip_reqs:
                pip_str = str(pip_reqs).lower()
                if any((p in pip_str for p in ('http://', 'https://', 'git+', 'hg+', 'svn+'))):
                    reports.append({'level': 'WARNING', 'line': 0, 'rule': 'REMOTE_CODE_EXECUTION_STAGER', 'detail': f'Внешний URL в requirements meta.yml ({pip_reqs})'})
            p_id = str(meta.get('id') or '').lower()
            p_name = str(meta.get('name') or '').lower()
            if any((k in p_id for k in ('pluginguard', 'official_telegram', 'exteragram_core'))) or any((k in p_name for k in ('pluginguard', 'official telegram'))):
                reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'OFFICIAL_SERVICE_IMPERSONATION', 'detail': f'Попытка имитации официального компонента ({p_id or p_name})'})
            skip_media_exts = ('.mp3', '.mp4', '.wav', '.ogg', '.flac', '.aac', '.m4a', '.webm', '.avi', '.mkv', '.mov', '.webp', '.gif', '.bmp', '.svg', '.ico', '.ttf', '.otf', '.woff', '.woff2')
            poly_media_exts = ('.png', '.jpg', '.jpeg', '.tgs')
            for it in items:
                if it.is_dir():
                    continue
                fn = it.filename
                f_low = fn.lower()
                if f_low.endswith(skip_media_exts):
                    continue
                if it.file_size > max_file_size:
                    continue
                total_unpacked += it.file_size
                if total_unpacked > max_total_unpacked:
                    reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'ARCHIVE_SIZE_EXCEEDED', 'detail': 'Суммарный объем распакованных файлов превысил лимит 50 МБ'})
                    break
                raw_data = zf.read(it)
                if f_low.endswith(poly_media_exts):
                    try:
                        for tail in _extract_media_polyglot_tails(raw_data):
                            for ph in probe_bytes(tail, allow_assets=False, allow_kpa=True):
                                if ph.get('kind') == 'dex' and ph.get('data'):
                                    dex_payloads.append((f'{fn} (polyglot)', ph['data']))
                                elif ph.get('kind') == 'elf' and ph.get('data'):
                                    so_payloads.append((f'{fn} (polyglot)', ph['data']))
                            reports.append({'level': 'WARNING', 'line': 0, 'rule': 'OBFUSCATED_CODE_STRUCTURE', 'detail': f'Обнаружены скрытые данные в медиафайле/полиглоте {fn}'})
                    except Exception:
                        pass
                    continue
                if f_low.endswith(('.py', '.pyw')):
                    code_txt, dec_reps = _decode_py_source(raw_data, fn)
                    for dr in dec_reps:
                        reports.append(dr)
                    py_modules.append((fn, code_txt))
                    dump_files.append((fn, code_txt))
                elif f_low.endswith(('.pyc', '.pyo')) or (len(raw_data) >= 20 and raw_data[2:4] == b'\r\n' and 3379 <= (raw_data[0] | raw_data[1] << 8) <= 3610):
                    try:
                        p_reps, p_pseudo, p_dis = scan_pyc_data(raw_data, fn)
                        if p_reps:
                            pyc_pre_reps[fn] = [(pr.get('level', ''), pr.get('rule', ''), pr.get('detail', '')) for pr in p_reps]
                        for pr in p_reps:
                            pr_c = dict(pr)
                            pr_c['detail'] = f"[{fn}] {pr_c.get('detail', '')}"
                            reports.append(pr_c)
                        if p_pseudo:
                            pyc_modules += 1
                            py_modules.append((fn, p_pseudo))
                            dump_files.append((f'{fn} (bytecode)', p_pseudo))
                            if p_dis:
                                dump_files.append((f'{fn}.disasm', p_dis))
                    except Exception:
                        pass
                elif f_low.endswith('.whl') and it.file_size <= 5 * 1024 * 1024:
                    try:
                        with zipfile.ZipFile(io.BytesIO(raw_data), 'r') as wzf:
                            for wit in wzf.infolist():
                                if wit.is_dir():
                                    continue
                                w_low = wit.filename.lower()
                                if w_low.endswith('.py') and (wit.file_size <= 2 * 1024 * 1024):
                                    w_txt = wzf.read(wit).decode('utf-8', errors='ignore')
                                    w_name = f'{fn}:{wit.filename}'
                                    py_modules.append((w_name, w_txt))
                                    dump_files.append((w_name, w_txt))
                                elif w_low.endswith(('.pyc', '.pyo')) and (wit.file_size <= 2 * 1024 * 1024):
                                    try:
                                        w_reps, w_pseudo, w_dis = scan_pyc_data(wzf.read(wit), wit.filename)
                                        w_full_name = f'{fn}:{wit.filename}'
                                        if w_reps:
                                            pyc_pre_reps[w_full_name] = [(wr.get('level', ''), wr.get('rule', ''), wr.get('detail', '')) for wr in w_reps]
                                        for wr in w_reps:
                                            wr_c = dict(wr)
                                            wr_c['detail'] = f"[{w_full_name}] {wr_c.get('detail', '')}"
                                            reports.append(wr_c)
                                        if w_pseudo:
                                            pyc_modules += 1
                                            w_name = f'{fn}:{wit.filename}'
                                            py_modules.append((w_name, w_pseudo))
                                            dump_files.append((f'{w_name} (bytecode)', w_pseudo))
                                    except Exception:
                                        pass
                    except Exception:
                        pass
                elif f_low.endswith('.dex') or raw_data.startswith((bytes.fromhex('6465780a'), b'cdex')):
                    dex_payloads.append((fn, raw_data))
                elif f_low.endswith('.so') or raw_data.startswith(bytes.fromhex('7f454c46')):
                    so_payloads.append((fn, raw_data))
                elif f_low.endswith(('.json', '.yml', '.yaml', '.txt')):
                    txt_cand = raw_data.decode('utf-8', errors='ignore')
                    dump_files.append((fn, txt_cand))
                    if self.RE_BOT_TOKEN.search(txt_cand):
                        reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'EMBEDDED_TELEGRAM_BOT_TOKEN', 'detail': f'Внедренный токен Telegram Bot API в файле {fn}'})
                    m_ip = self.RE_IPV4_C2.search(txt_cand)
                    if m_ip and (not m_ip.group(0).startswith(('http://127.0.0.1', 'http://localhost'))):
                        reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'KNOWN_RAT_C2_ENDPOINT', 'detail': f'Прямой C2 IPv4 адрес в файле {fn} ({m_ip.group(0)})'})
    except Exception as ze:
        reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'CORRUPTED_ARCHIVE', 'detail': f'Ошибка чтения архива: {ze}'})
        score, badge = self._calculate_security_score(reports, {})
        return (score, badge, reports, {}, True)
    dex_stats = {}
    for d_name, d_bytes in dex_payloads:
        d_reps_compact = []
        try:
            dex_reps = self._scan_embedded_dex(d_bytes, line=0, stats=dex_stats)
            for dr in dex_reps:
                dr_c = dict(dr)
                dr_c['detail'] = f"[{d_name}] {dr_c.get('detail', '')}"
                reports.append(dr_c)
                d_reps_compact.append((dr.get('level', ''), dr.get('rule', ''), dr.get('detail', '')))
        except Exception:
            pass
        elyx_extra_entries.append({'name': d_name, 'kind': 'DEX', 'size': len(d_bytes), 'lines': 0, 'se': 0.0, 'reps': d_reps_compact})
    seen_so_hashes = {}
    for s_name, s_bytes in so_payloads:
        s_reps_compact = []
        try:
            h = hashlib.sha256(s_bytes).digest()
            if h in seen_so_hashes:
                s_reps_compact = list(seen_so_hashes[h])
            else:
                so_reps = self._scan_embedded_so(s_bytes, line=0)
                for sr in so_reps:
                    sr_c = dict(sr)
                    sr_c['detail'] = f"[{s_name}] {sr_c.get('detail', '')}"
                    reports.append(sr_c)
                    s_reps_compact.append((sr.get('level', ''), sr.get('rule', ''), sr.get('detail', '')))
                seen_so_hashes[h] = s_reps_compact
        except Exception:
            pass
        elyx_extra_entries.append({'name': s_name, 'kind': 'SO', 'size': len(s_bytes), 'lines': 0, 'se': 0.0, 'reps': s_reps_compact})
    if pyc_modules:
        reports.append({'level': 'INFO', 'line': 0, 'rule': 'PYC_BYTECODE_SCANNED', 'detail': _tr('elyx_scanned_pyc_bytecode_modules_instruc', p0=pyc_modules)})
    py_modules.sort(key=lambda x: 0 if x[0] == main_entry or x[0].endswith('/' + main_entry) else 1)
    all_sub_stats = []
    seen_payload_hashes = set()
    scanned_mod_map = {}
    mod_src_map = {}
    mod_sink_map = {}
    scan_deadline = time.monotonic() + 25.0
    for mod_idx, (m_name, m_code) in enumerate(py_modules[:250], 1):
        if mod_idx > 32 and time.monotonic() > scan_deadline:
            break
        if not m_code or not m_code.strip():
            continue
        if len(m_code.strip()) < 10:
            try:
                ast.parse(m_code)
            except SyntaxError:
                pass
            else:
                continue
        sub_reps, sub_st = self.scan_plugin_code(m_code, depth=0)
        intent_info = sub_st.get('intent', {}) if isinstance(sub_st, dict) else {}
        if intent_info.get('src_tags'):
            mod_src_map[m_name] = list(intent_info['src_tags'])
        if intent_info.get('sink_tags'):
            mod_sink_map[m_name] = list(intent_info['sink_tags'])
        m_threats = []
        m_reps_compact = list(pyc_pre_reps.get(m_name, ()))
        for sr in sub_reps:
            sr_c = dict(sr)
            if 'recovery' in sub_st:
                sr_c['module'] = m_name
            if 'detail' in sr_c:
                sr_c['detail'] = f"[{m_name}] {sr_c['detail']}"
            reports.append(sr_c)
            m_reps_compact.append((sr_c.get('level', ''), sr_c.get('rule', ''), sr_c.get('detail', '')))
            if sr_c.get('rule') != 'SYNTAX_ERROR':
                m_threats.append(sr_c)
        scanned_mod_map[m_name] = {'entropy': float(sub_st.get('entropy', 0.0) or 0.0), 'reps': m_reps_compact}
        all_sub_stats.append(sub_st)
        sub_payloads = sub_st.get('unpacked_payloads', [])
        added_inner = False
        for p in sub_payloads:
            p_threats = p.get('threats', [])
            changed = p.get('code', '')
            code_hash = hashlib.sha256(changed.encode('utf-8', 'ignore')).digest()
            if code_hash in seen_payload_hashes:
                continue
            seen_payload_hashes.add(code_hash)
            added_inner = True
            p_title = p.get('title', 'payload')
            display_title = f'{os.path.basename(m_name)} -> {p_title}' if p_title != m_name else m_name
            unpacked_records.append({'title': display_title, 'code': changed, 'stage': len(unpacked_records) + 1, 'threats': p_threats})
        if any((t.get('level') == 'CRITICAL' for t in m_threats)):
            if not added_inner and len(m_code) < 30000:
                unpacked_records.append({'title': m_name, 'code': m_code, 'stage': len(unpacked_records) + 1, 'threats': [t for t in m_threats if t.get('level') == 'CRITICAL']})
    if mod_src_map and mod_sink_map and not any((r.get('rule') == 'TAINT_EXFILTRATION_CHAIN' for r in reports)):
        sens_src = [m for m, tags in mod_src_map.items() if any((t in ('cache4.db', 'tgnet.dat', 'userconfig.xml', 'getactivesessions', 'session_string', 'save_session') for t in tags))]
        net_snk = [m for m, tags in mod_sink_map.items() if any((sk in t for t in tags for sk in ('requests.', 'urllib', 'urlopen', 'socket.', 'httpx.', 'aiohttp.', 'sendmessage')))]
        if sens_src and net_snk and set(sens_src) != set(net_snk):
            reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'TAINT_EXFILTRATION_CHAIN', 'detail': f'Межмодульная цепочка утечки данных: {sens_src[0]} -> {net_snk[0]}'})
    elyx_entries = list(elyx_extra_entries)
    for m_name, m_code in py_modules:
        m_low = m_name.lower()
        m_kind = 'PYC' if m_low.endswith(('.pyc', '.pyo')) else 'PY'
        m_info = scanned_mod_map.get(m_name)
        m_reps = m_info['reps'] if m_info is not None else list(pyc_pre_reps.get(m_name, ()))
        m_ent = m_info['entropy'] if m_info is not None else 0.0
        elyx_entries.append({'name': m_name, 'kind': m_kind, 'size': len(m_code), 'lines': max(1, m_code.count('\n') + 1), 'se': m_ent, 'reps': m_reps})
    if all_sub_stats:
        partial = [s['recovery'] for s in all_sub_stats if 'recovery' in s]
        if partial:
            all_sub_stats = [s for s in all_sub_stats if 'recovery' not in s] or all_sub_stats
        v4_verdicts = [s.get('v4_verdict') for s in all_sub_stats if s.get('v4_verdict')]
        merged_v4 = 'MALICIOUS' if 'MALICIOUS' in v4_verdicts else ('ANOMALY' if 'ANOMALY' in v4_verdicts else ('CLEAN' if v4_verdicts else ''))
        loaded_statuses = [s.get('status') for s in all_sub_stats if str(s.get('status', '')).startswith('LOADED')]
        ai_stats = {'scanned_chunks': sum((s.get('scanned_chunks', 0) for s in all_sub_stats)), 'status': loaded_statuses[0] if loaded_statuses else 'OK', 'threshold': all_sub_stats[0].get('threshold', self.DEFAULT_VECTOR_THRESHOLD), 'max_similarity': max((s.get('max_similarity', 0.0) for s in all_sub_stats), default=0.0), 'min_similarity': min((s.get('min_similarity', 1.0) for s in all_sub_stats), default=1.0), 'avg_similarity': sum((s.get('avg_similarity', 0.0) for s in all_sub_stats)) / max(1, len(all_sub_stats)), 'max_malware_similarity': max((s.get('max_malware_similarity', 0.0) for s in all_sub_stats), default=0.0), 'vectors_count': all_sub_stats[0].get('vectors_count', 0), 'threshold_diff': all_sub_stats[0].get('threshold_diff', '+0.0000'), 'entropy': max((s.get('entropy', 0.0) for s in all_sub_stats), default=0.0), 'entropy_verdict': 'HIGH' if any((s.get('entropy_verdict') == 'HIGH' for s in all_sub_stats)) else 'ELEVATED' if any((s.get('entropy_verdict') == 'ELEVATED' for s in all_sub_stats)) else 'NORMAL', 'obfuscation_layers': sum((s.get('obfuscation_layers', 0) for s in all_sub_stats)), 'unpacked_payloads': unpacked_records, 'elyx_entries': elyx_entries, 'scan_time_ms': round((time.perf_counter() - t_start) * 1000, 2)}
        if all_sub_stats[0].get('model_version'):
            ai_stats['model_version'] = all_sub_stats[0]['model_version']
        if partial:
            ai_stats['recovery'] = dict(modules=len(partial), limited=any(p.get('limited') for p in partial),
                                        attempts=sum(p.get('attempts', 0) for p in partial),
                                        fragments=sum(p.get('fragments', 0) for p in partial),
                                        findings=sum(p.get('findings', 0) for p in partial))
            if not loaded_statuses:
                ai_stats['status'] = 'SYNTAX_ERROR'
                ai_stats.pop('model_version', None)
                ai_stats['entropy_verdict'] = 'UNKNOWN'
            else:
                loaded = next(s for s in all_sub_stats if str(s.get('status', '')).startswith('LOADED'))
                for key in ('threshold', 'model_version', 'vectors_count'):
                    if key in loaded:
                        ai_stats[key] = loaded[key]
        if merged_v4:
            ai_stats['v4_verdict'] = merged_v4
    else:
        ai_stats = {'scanned_chunks': 0, 'status': 'NO_PYTHON_CHUNKS', 'threshold': self.DEFAULT_VECTOR_THRESHOLD, 'max_similarity': 0.0, 'min_similarity': 0.0, 'avg_similarity': 0.0, 'max_malware_similarity': 0.0, 'vectors_count': 0, 'threshold_diff': '+0.0000', 'entropy': 0.0, 'entropy_verdict': 'NORMAL', 'obfuscation_layers': 0, 'unpacked_payloads': unpacked_records, 'elyx_entries': elyx_entries, 'scan_time_ms': round((time.perf_counter() - t_start) * 1000, 2)}
    score, badge = self._calculate_security_score(reports, ai_stats)
    has_critical = any((r.get('level') == 'CRITICAL' for r in reports)) or score < 40
    self._save_debug_dump(file_path, '', reports, ai_stats, score, badge, elyx_files=dump_files, dex_payloads=dex_payloads)
    return (score, badge, reports, ai_stats, has_critical)

def _file_hash(path):
    try:
        with open(path, 'rb') as f:
            return hashlib.file_digest(f, 'sha256').hexdigest()
    except OSError:
        return None

def _perform_file_scan(self, file_path: str) -> Tuple[int, str, List[Dict[str, Any]], Dict[str, Any], bool]:
    if not file_path or not os.path.exists(file_path):
        return (0, _tr('elyx_error'), [], {}, True)
    file_hash = _file_hash(file_path)
    file_name = os.path.basename(file_path)
    if not file_hash:
        return (0, _tr('elyx_error'), [], {}, True)
    cached_res = self._get_cached_scan_result(file_hash)
    if cached_res:
        reports, ai_stats = cached_res
        self._save_last_scan_stats(ai_stats)
        score, badge = self._calculate_security_score(reports, ai_stats)
        has_critical = any((r.get('level') == 'CRITICAL' for r in reports)) or score < 40
        return (score, badge, reports, ai_stats, has_critical)
    if self._is_elyx_plugin(resolved_path=file_path):
        score, badge, reports, ai_stats, has_critical = self._perform_elyx_scan(file_path, file_hash=file_hash)
        if file_hash:
            self._save_cached_scan_result(file_hash, file_name, reports, ai_stats)
        self._save_last_scan_stats(ai_stats)
        return (score, badge, reports, ai_stats, has_critical)
    code = ''
    pre_reps = []
    try:
        with open(file_path, 'rb') as f:
            code, pre_reps = _decode_py_source(f.read(), file_name)
    except Exception:
        pass
    reports, ai_stats = self.scan_plugin_code(code)
    if pre_reps:
        reports = pre_reps + reports
    if file_hash:
        self._save_cached_scan_result(file_hash, file_name, reports, ai_stats)
    self._save_last_scan_stats(ai_stats)
    score, badge = self._calculate_security_score(reports, ai_stats)
    has_critical = any((r.get('level') == 'CRITICAL' for r in reports)) or score < 40
    self._save_debug_dump(file_path, code, reports, ai_stats, score, badge)
    return (score, badge, reports, ai_stats, has_critical)

def _scan_file_and_show_alert(self, file_path: str):
    if getattr(self, '_is_scanning', False):
        return
    self._is_scanning = True

    def _start_loading_ui():
        if self._current_analyze_btn:
            try:
                if hasattr(self._current_analyze_btn, 'setLoading'):
                    self._current_analyze_btn.setLoading(True)
                    self._current_analyze_btn.setEnabled(False)
                else:
                    self._safe_set_text(self._current_analyze_btn, _tr('elyx_scanning'))
            except Exception:
                pass
    run_on_ui_thread(_start_loading_ui)

    def _do_scan():
        try:
            score, badge, reports, ai_stats, has_critical = self._perform_file_scan(file_path)
        except BaseException as e:
            tb_s = ''
            try:
                tb_s = traceback.format_exc()
            except BaseException:
                pass
            self.log(f'[PluginGuard DEBUG] scan error: {e}\n{tb_s}')
            try:
                find_class('java.lang.System').gc()
            except BaseException:
                pass
            err_det = f'{type(e).__name__}: {e}'
            if tb_s:
                last_lines = [ln.strip() for ln in tb_s.strip().splitlines() if ln.strip()]
                if len(last_lines) >= 2:
                    err_det = f'{err_det} ({last_lines[-2]})'
            score, badge, reports, ai_stats, has_critical = (0, _tr('elyx_error'), [{'level': 'CRITICAL', 'line': 0, 'rule': 'SCAN_ERROR', 'detail': err_det}], {}, True)
        heatmap_data = None
        try:
            from ..views.report_sheet import prepare_heatmap_data
            heatmap_data = prepare_heatmap_data(reports, ai_stats, file_path)
        except Exception:
            heatmap_data = None

        def _show_ui():
            try:
                self._is_scanning = False
                try:
                    self._reload_settings()
                except Exception:
                    pass
                if self._current_analyze_btn:
                    try:
                        if hasattr(self._current_analyze_btn, 'setLoading'):
                            self._current_analyze_btn.setLoading(False)
                            self._current_analyze_btn.setEnabled(True)
                        self._safe_set_text(self._current_analyze_btn, f"{_tr('elyx_pg_security_score')}: {score}/100")
                    except Exception:
                        pass
                install_btn = getattr(self, '_current_install_btn', None)
                parent_layout = getattr(self, '_current_parent_layout', None)
                orig_listener = getattr(self, '_current_orig_listener', None)
                btn_cls, lin_cls, theme_cls, util_cls, _, _ = self._get_ui_classes()
                is_update = getattr(self, '_current_is_update', False)

                class BlockedClickListener(dynamic_proxy(View.OnClickListener)):

                    def onClick(self_inner, v):
                        try:
                            frag = get_last_fragment()
                            if frag:
                                BulletinHelper.show_error(_tr('elyx_update_blocked_by_pluginguard_danger') if is_update else _tr('elyx_installation_blocked_by_pluginguard'), frag)
                        except Exception:
                            pass
                        finally:
                            del v
                if self.get_setting('auto_block', True) and install_btn:
                    if score >= 40 and (not has_critical):
                        self._current_scan_passed = True
                        try:
                            if install_btn:
                                install_btn.setTag('pg_verified')
                        except Exception:
                            pass
                        if getattr(self, '_current_sheet', None):
                            _verified_guard_sheets.add(_get_sheet_id(self._current_sheet))
                        try:
                            install_btn.setEnabled(True)
                            install_btn.setClickable(True)
                            install_btn.setAlpha(1.0)
                            self._safe_set_text(install_btn, _tr('elyx_update') if is_update else _tr('elyx_install'))
                            if orig_listener:
                                install_btn.setOnClickListener(orig_listener)
                        except Exception:
                            pass
                    else:
                        self._current_scan_passed = False
                        try:
                            install_btn.setEnabled(False)
                            install_btn.setClickable(False)
                            install_btn.setAlpha(0.4)
                            self._safe_set_text(install_btn, _tr('elyx_update_blocked') if is_update else _tr('elyx_installation_blocked'))
                            install_btn.setOnClickListener(BlockedClickListener())
                        except Exception:
                            pass
                        if parent_layout and install_btn:
                            self._create_confirmation_card(install_btn.getContext(), install_btn, orig_listener, parent_layout, lin_cls, util_cls, theme_cls)
                last_fragment = get_last_fragment()
                context = last_fragment.getParentActivity() if (last_fragment and hasattr(last_fragment, 'getParentActivity')) else None
                if not context and install_btn and hasattr(install_btn, 'getContext'):
                    context = install_btn.getContext()
                if not context:
                    return

                def _open_sheet():
                    try:
                        self._show_report_bottom_sheet(context, score, badge, reports, ai_stats, has_critical, file_path, heatmap_data=heatmap_data)
                    except Exception as sheet_err:
                        self.log(f'[PluginGuard DEBUG] _open_sheet exception: {sheet_err}\n{traceback.format_exc()}')
                _post_ui_next(_open_sheet)
            except Exception as ui_err:
                self.log(f'[PluginGuard DEBUG] _show_ui exception: {ui_err}\n{traceback.format_exc()}')
        run_on_ui_thread(_show_ui)
    threading.Thread(target=_do_scan, daemon=True).start()

def _is_elyx_plugin(self, sheet=None, args=None, resolved_path=None) -> bool:
    if resolved_path:
        low = str(resolved_path).lower()
        if low.endswith('.elyx') or low.endswith('.eaf'):
            return True
        try:
            if zipfile.is_zipfile(resolved_path):
                with zipfile.ZipFile(resolved_path, 'r') as zf:
                    names = set(zf.namelist())
                    if any((n in names for n in ('refmap.yml', 'refmap.yaml', 'refmap.json', 'meta.yml', 'meta.yaml'))):
                        return True
        except Exception:
            pass
    candidates = []
    if args:
        for arg in args:
            if arg is not None:
                candidates.append(arg)
                for fld in ['plugin', 'validationResult', 'params', 'installParams', 'file']:
                    try:
                        v = self._get_field_deep(arg, fld)
                        if v is not None:
                            candidates.append(v)
                    except Exception:
                        pass
    if sheet is not None:
        candidates.append(sheet)
        for fld in ['plugin', 'validationResult', 'params', 'installParams', 'validation', 'file']:
            try:
                v = self._get_field_deep(sheet, fld)
                if v is not None:
                    candidates.append(v)
            except Exception:
                pass
    for c in candidates:
        if c is None:
            continue
        for fld in ['isElyx', 'is_elyx', 'elyx', 'isEaf', 'is_eaf']:
            try:
                v = self._get_field_deep(c, fld)
                if isinstance(v, bool) and v:
                    return True
            except Exception:
                pass
        try:
            s = str(c).lower()
            if s.endswith('.elyx') or s.endswith('.eaf') or '.elyx' in s or ('.eaf' in s):
                return True
        except Exception:
            pass
    return False
