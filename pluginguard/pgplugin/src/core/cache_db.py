import os
import re
import json
import sqlite3
import time
import ast
from typing import List, Dict, Any, Tuple, Optional
from ui.bulletin import BulletinHelper
from client_utils import get_last_fragment
from ..methods import get_pg_instance, _tr

def _get_cache_dir(self) -> str:
    try:
        from org.telegram.messenger import ApplicationLoader
        ctx = ApplicationLoader.applicationContext
        d = os.path.join(ctx.getFilesDir().getAbsolutePath(), 'plugin_guard_model')
        os.makedirs(d, exist_ok=True)
        return d
    except Exception:
        d = os.path.join(os.getcwd(), 'plugin_guard_model')
        os.makedirs(d, exist_ok=True)
        return d

def _get_dumps_dir(self) -> str:
    candidates = []
    try:
        from android.os import Environment
        pub_dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if pub_dl:
            candidates.append(os.path.join(str(pub_dl.getAbsolutePath()), 'PluginGuard_Dumps'))
    except Exception:
        pass
    candidates.extend(['/sdcard/Download/PluginGuard_Dumps', '/storage/emulated/0/Download/PluginGuard_Dumps', os.path.join(self._get_cache_dir(), 'dumps')])
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            if os.path.exists(path):
                return path
        except Exception:
            pass
    fallback = os.path.join(self._get_cache_dir(), 'dumps')
    os.makedirs(fallback, exist_ok=True)
    return fallback

def _collect_diag(self, ai_stats: Dict[str, Any]) -> Dict[str, Any]:
    d = {}
    try:
        for k in ('status', 'engine_diag', 'model_version', 'threshold', 'vectors_count', 'scanned_chunks', 'scan_time_ms', 'max_similarity', 'avg_similarity', 'min_similarity', 'max_malware_similarity', 'threshold_diff', 'obfuscation_layers', 'timing', 'timing_nested', 'ast_ops', 'ast_eval_runs', 'ast_eval_limit_hits', 'ast_engine', 'ast_native_loaded'):
            if k in ai_stats:
                d[k] = ai_stats.get(k)
    except Exception:
        pass
    try:
        from ..main import __version__ as _pv
        d['plugin_version'] = _pv
    except Exception:
        pass
    try:
        d['model_precision'] = 'INT8'
        d['debug_model_enabled'] = bool(self.get_setting('debug_model_enabled', False))
        d['auto_block'] = bool(self.get_setting('auto_block', True))
    except Exception:
        pass
    try:
        vec_p, meta_p = self._resolve_model_paths()
        d['model_vec_path'] = str(vec_p)
        d['model_vec_size'] = os.path.getsize(vec_p) if os.path.exists(vec_p) else 0
        d['model_meta_path'] = str(meta_p)
    except Exception:
        pass
    try:
        from .accel import _LIB, _TRIED, _abi, _COUNTS
        d['native_loaded'] = _LIB is not None
        d['native_tried'] = bool(_TRIED)
        d['native_abi'] = _abi()
        d['native_counts'] = dict(_COUNTS)
    except Exception:
        pass
    try:
        from .ast_eval import get_ast_engine_info
        _ast_i = get_ast_engine_info()
        d['ast_engine_info'] = _ast_i
        d['ast_engine'] = _ast_i.get('backend', 'python')
        d['ast_native_loaded'] = bool(_ast_i.get('native_loaded', False))
        d['ast_native_abi'] = _ast_i.get('abi', '')
        d['ast_native_reason'] = _ast_i.get('reason', '')
    except Exception:
        pass
    try:
        d['cpu_count'] = os.cpu_count()
    except Exception:
        pass
    try:
        from android.os import Build
        d['device_model'] = str(Build.MODEL)
        d['device_abis'] = [str(x) for x in list(Build.SUPPORTED_ABIS)]
        d['device_sdk'] = int(Build.VERSION.SDK_INT)
    except Exception:
        pass
    try:
        from java.lang import Runtime as _JRT
        rt = _JRT.getRuntime()
        d['mem_max_mb'] = round(float(rt.maxMemory()) / 1048576.0, 1)
        d['mem_used_mb'] = round(float(rt.totalMemory() - rt.freeMemory()) / 1048576.0, 1)
    except Exception:
        pass
    try:
        db_p = self._get_db_path()
        d['cache_db_path'] = str(db_p)
        d['cache_db_size'] = os.path.getsize(db_p) if os.path.exists(db_p) else 0
        d['cache_mem_entries'] = len(getattr(self, '_hash_cache', {}) or {})
    except Exception:
        pass
    try:
        d['cache_saves_this_session'] = getattr(self, '_cache_saves', 0)
    except Exception:
        pass
    return d

def _save_debug_dump(self, file_path: str, code: str, reports: List[Dict[str, Any]], ai_stats: Dict[str, Any], score: int, badge: str, elyx_files: Optional[List[Tuple[str, Any]]]=None, dex_payloads: Optional[List[Tuple[str, bytes]]]=None):
    try:
        if not self.get_setting('save_debug_dumps', False):
            self._last_dump_folder_name = None
            return
        dumps_dir = self._get_dumps_dir()
        base_name = os.path.splitext(os.path.basename(file_path))[0] if file_path else 'plugin'
        clean_name = re.sub('[^a-zA-Z0-9_-]', '_', base_name)
        time_tag = time.strftime('%Y%m%d_%H%M%S')
        folder_name = f'{clean_name}_{time_tag}'
        target_folder = os.path.join(dumps_dir, folder_name)
        os.makedirs(target_folder, exist_ok=True)
        self._last_dump_folder_name = folder_name
        diag = _collect_diag(self, ai_stats)
        report_data = {'timestamp': time.time(), 'datetime': time.strftime('%Y-%m-%d %H:%M:%S'), 'file_name': os.path.basename(file_path) if file_path else 'unknown', 'file_path': file_path, 'score': score, 'badge': badge, 'reports_count': len(reports), 'diagnostics': diag, 'reports': reports, 'ai_stats': ai_stats}
        report_json_path = os.path.join(target_folder, 'report.json')
        with open(report_json_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2)
        if elyx_files:
            for e_name, e_content in elyx_files:
                try:
                    e_path = os.path.join(target_folder, 'files', e_name)
                    os.makedirs(os.path.dirname(e_path), exist_ok=True)
                    if isinstance(e_content, str):
                        with open(e_path, 'w', encoding='utf-8') as ef:
                            ef.write(e_content)
                    elif isinstance(e_content, (bytes, bytearray)):
                        with open(e_path, 'wb') as ef:
                            ef.write(e_content)
                except Exception:
                    pass
        if dex_payloads:
            for d_name, d_bytes in dex_payloads:
                try:
                    safe_d_name = re.sub('[^a-zA-Z0-9_.-]', '_', d_name)
                    d_out = os.path.join(target_folder, safe_d_name if safe_d_name.endswith('.dex') else f'{safe_d_name}.dex')
                    with open(d_out, 'wb') as df:
                        df.write(d_bytes)
                    strings, methods, fields, classes, disasm_lines = self._disassemble_dex_tables(d_bytes)
                    d_txt = os.path.join(target_folder, f'{safe_d_name}_disasm.txt')
                    with open(d_txt, 'w', encoding='utf-8') as df:
                        df.write(f'=== DEX CLASSES ({len(classes)}) ===\n')
                        for cls_name, sup_name in classes:
                            df.write(f'Class: {cls_name} (extends {sup_name})\n')
                        df.write(f'\n=== DEX DISASSEMBLY ({len(disasm_lines)} lines) ===\n')
                        df.write('\n'.join(disasm_lines))
                except Exception:
                    pass
        if code:
            source_path = os.path.join(target_folder, 'source.py')
            with open(source_path, 'w', encoding='utf-8') as f:
                f.write(code)
            try:
                deobf_payloads = self._extract_deobfuscated_payloads(code)
                if deobf_payloads:
                    _, final_payload = deobf_payloads[-1]
                    deobf_main_path = os.path.join(target_folder, 'deobfuscated.py')
                    with open(deobf_main_path, 'w', encoding='utf-8') as f:
                        f.write(final_payload)
                    if len(deobf_payloads) > 1:
                        for idx, (_, payload_code) in enumerate(deobf_payloads, 1):
                            l_path = os.path.join(target_folder, f'deobfuscated_layer_{idx}.py')
                            with open(l_path, 'w', encoding='utf-8') as f:
                                f.write(payload_code)
            except Exception:
                pass
            try:
                from .bin_probe import scan_code_bins
                tree = ast.parse(code)
                dump_bins = scan_code_bins(code, tree, include_assets=False, allow_kpa=True)
                dex_list = [d[0] for d in dump_bins.get('dex', [])]
                if not dex_list and 'deobf_payloads' in locals() and deobf_payloads:
                    for _, p_code in deobf_payloads:
                        try:
                            p_bins = scan_code_bins(p_code, None, include_assets=False, allow_kpa=True)
                            dex_list.extend([d[0] for d in p_bins.get('dex', [])])
                        except Exception:
                            pass
                if dex_list:
                    dex_bytes = dex_list[0]
                    for d_idx, db in enumerate(dex_list, 1):
                        d_name = 'embedded_payload.dex' if d_idx == 1 else f'embedded_payload_{d_idx}.dex'
                        with open(os.path.join(target_folder, d_name), 'wb') as f:
                            f.write(db)
                    strings, methods, fields, classes, disasm_lines = self._disassemble_dex_tables(dex_bytes)
                    dex_txt_path = os.path.join(target_folder, 'dex_disassembly.txt')
                    with open(dex_txt_path, 'w', encoding='utf-8') as f:
                        f.write(f'=== DEX CLASSES ({len(classes)}) ===\n')
                        for cls_name, sup_name in classes:
                            f.write(f'Class: {cls_name} (extends {sup_name})\n')
                        f.write(f'\n=== DEX DISASSEMBLY ({len(disasm_lines)} lines) ===\n')
                        f.write('\n'.join(disasm_lines))
                        f.write(f'\n\n=== DEX STRINGS ({len(strings)}) ===\n')
                        f.write('\n'.join(strings))
                        f.write(f'\n\n=== DEX METHODS ({len(methods)}) ===\n')
                        f.write('\n'.join(methods))
                        f.write(f'\n\n=== DEX FIELDS ({len(fields)}) ===\n')
                        f.write('\n'.join(fields))
                so_bytes_found = [s[0] for s in dump_bins.get('elf', [])]
                if 'deobf_payloads' in locals() and deobf_payloads:
                    for _, p_code in deobf_payloads:
                        try:
                            p_bins = scan_code_bins(p_code, None, include_assets=False, allow_kpa=True)
                            so_bytes_found.extend([s[0] for s in p_bins.get('elf', [])])
                        except Exception:
                            pass
                for s_idx, so_b in enumerate(so_bytes_found, 1):
                    so_name = 'embedded_payload.so' if s_idx == 1 else f'embedded_payload_{s_idx}.so'
                    with open(os.path.join(target_folder, so_name), 'wb') as f_so:
                        f_so.write(so_b)
            except Exception:
                pass
        diag_path = os.path.join(target_folder, 'diagnostics.json')
        with open(diag_path, 'w', encoding='utf-8') as f:
            json.dump(diag, f, ensure_ascii=False, indent=2, default=str)
        timing = ai_stats.get('timing') or {}
        timing_line = ' | '.join((f'{k}={v}ms' for k, v in timing.items())) if isinstance(timing, dict) else ''
        summary_lines = ['PluginGuard Scan Dump', f"File: {(os.path.basename(file_path) if file_path else 'unknown')}", f"Date: {time.strftime('%Y-%m-%d %H:%M:%S')}", f'Score: {score}/100 ({badge})', f"Status: {ai_stats.get('status', 'OK')}", f"Engine diag: {json.dumps(ai_stats.get('engine_diag') or {}, ensure_ascii=False)}", f"Model: {ai_stats.get('model_version', '?')} dim_precision={diag.get('model_precision', '?')} rows={ai_stats.get('vectors_count', 0)}", f"Plugin: {diag.get('plugin_version', '?')}", f"AstEval: backend={diag.get('ast_engine', '?')} native={diag.get('ast_native_loaded', '?')} abi={diag.get('ast_native_abi', '')} ops={ai_stats.get('ast_ops', 0)} runs={ai_stats.get('ast_eval_runs', 0)} limit_hits={ai_stats.get('ast_eval_limit_hits', 0)} reason={diag.get('ast_native_reason', '')}", f"Native: loaded={diag.get('native_loaded', '?')} abi={diag.get('native_abi', '?')} counts={json.dumps(diag.get('native_counts') or {}, ensure_ascii=False)}", f"Device: {diag.get('device_model', '?')} sdk={diag.get('device_sdk', '?')} cpus={diag.get('cpu_count', '?')} mem={diag.get('mem_used_mb', '?')}/{diag.get('mem_max_mb', '?')}MB", f'Cache: db={diag.get("cache_db_size", 0)}B mem_entries={diag.get("cache_mem_entries", 0)}', f"Scan: {ai_stats.get('scan_time_ms', 0)}ms chunks={ai_stats.get('scanned_chunks', 0)}", f'Timing: {timing_line}', f"Entropy: {ai_stats.get('entropy', 0.0):.4f} ({ai_stats.get('entropy_verdict', 'NORMAL')})", f"Vectors: {ai_stats.get('vectors_count', 0)}", f"Similarity: max {ai_stats.get('max_similarity', 0.0):.4f} / avg {ai_stats.get('avg_similarity', 0.0):.4f} / min {ai_stats.get('min_similarity', 0.0):.4f}", f"Malware max: {ai_stats.get('max_malware_similarity', 0.0):.4f}", f'Threats count: {len(reports)}']
        for r in reports:
            line_info = f" ({_tr('cache_line')} {r.get('line')})" if r.get('line') else ''
            summary_lines.append(f"  [{r.get('level')}] {r.get('rule')}{line_info}: {r.get('detail')}")
        summary_txt_path = os.path.join(target_folder, 'summary.txt')
        with open(summary_txt_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(summary_lines))
        self.log(f'[PluginGuard] Saved debug dump to: {target_folder}')
    except Exception as e:
        self.log(f'[PluginGuard] Failed to save debug dump: {e}')

def _get_db_path(self) -> str:
    cache_dir = self._get_cache_dir()
    db_dir = os.path.join(cache_dir, 'scan_cache')
    os.makedirs(db_dir, exist_ok=True)
    return os.path.join(db_dir, 'plugins_hash_cache.db')

def _init_cache_db(self):
    try:
        db_path = self._get_db_path()
        with sqlite3.connect(db_path, timeout=10.0) as conn:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA synchronous=NORMAL')
            conn.execute('PRAGMA temp_store=MEMORY')
            conn.execute('CREATE TABLE IF NOT EXISTS scan_cache (sha256 TEXT PRIMARY KEY, file_name TEXT, timestamp REAL, reports_json TEXT, stats_json TEXT)')
            conn.execute('CREATE INDEX IF NOT EXISTS scan_cache_ts ON scan_cache(timestamp)')
            if conn.execute('SELECT COUNT(*) FROM scan_cache').fetchone()[0] > 3000:
                conn.execute('DELETE FROM scan_cache WHERE timestamp < (SELECT timestamp FROM scan_cache ORDER BY timestamp DESC LIMIT 1 OFFSET 2999)')
            conn.commit()
        self._db_initialized = True
    except Exception:
        pass

def _current_scan(reports, stats):
    if 'recovery' not in stats and (stats.get('status') == 'SYNTAX_ERROR' or any(r.get('rule') == 'SYNTAX_ERROR' for r in reports)):
        return None
    return reports, stats

def _get_cached_scan_result(self, file_hash: str) -> Optional[Tuple[List[Dict[str, Any]], Dict[str, Any]]]:
    if not file_hash:
        return None
    lock = getattr(self, '_cache_lock', None)
    if lock:
        with lock:
            if hasattr(self, '_hash_cache') and file_hash in self._hash_cache:
                return _current_scan(*self._hash_cache[file_hash])
    elif hasattr(self, '_hash_cache') and file_hash in self._hash_cache:
        return _current_scan(*self._hash_cache[file_hash])
    try:
        db_path = self._get_db_path()
        if os.path.exists(db_path):
            with sqlite3.connect(db_path, timeout=10.0) as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT reports_json, stats_json FROM scan_cache WHERE sha256 = ?', (file_hash,))
                row = cursor.fetchone()
                if row:
                    reports = json.loads(row[0])
                    stats = json.loads(row[1])
                    if _current_scan(reports, stats) is None:
                        return None
                    if lock:
                        with lock:
                            if not hasattr(self, '_hash_cache'):
                                self._hash_cache = {}
                            if len(self._hash_cache) > 100:
                                first_k = next(iter(self._hash_cache), None)
                                if first_k:
                                    del self._hash_cache[first_k]
                            self._hash_cache[file_hash] = (reports, stats)
                    else:
                        if not hasattr(self, '_hash_cache'):
                            self._hash_cache = {}
                        if len(self._hash_cache) > 100:
                            first_k = next(iter(self._hash_cache), None)
                            if first_k:
                                del self._hash_cache[first_k]
                        self._hash_cache[file_hash] = (reports, stats)
                    return (reports, stats)
    except Exception:
        pass
    return None

def _save_cached_scan_result(self, file_hash: str, file_name: str, reports: List[Dict[str, Any]], stats: Dict[str, Any]):
    if not file_hash:
        return
    lock = getattr(self, '_cache_lock', None)
    if lock:
        with lock:
            if not hasattr(self, '_hash_cache'):
                self._hash_cache = {}
            if len(self._hash_cache) > 100:
                first_k = next(iter(self._hash_cache), None)
                if first_k:
                    del self._hash_cache[first_k]
            self._hash_cache[file_hash] = (reports, stats)
    else:
        if not hasattr(self, '_hash_cache'):
            self._hash_cache = {}
        if len(self._hash_cache) > 100:
            first_k = next(iter(self._hash_cache), None)
            if first_k:
                del self._hash_cache[first_k]
        self._hash_cache[file_hash] = (reports, stats)
    try:
        db_path = self._get_db_path()
        if not getattr(self, '_db_initialized', False):
            self._init_cache_db()
        with sqlite3.connect(db_path, timeout=10.0) as conn:
            conn.execute('INSERT OR REPLACE INTO scan_cache (sha256, file_name, timestamp, reports_json, stats_json) VALUES (?, ?, ?, ?, ?)', (file_hash, file_name, time.time(), json.dumps(reports, ensure_ascii=False), json.dumps(stats, ensure_ascii=False)))
            saves = getattr(self, '_cache_saves', 0) + 1
            self._cache_saves = saves
            if saves % 200 == 0:
                if conn.execute('SELECT COUNT(*) FROM scan_cache').fetchone()[0] > 3000:
                    conn.execute('DELETE FROM scan_cache WHERE timestamp < (SELECT timestamp FROM scan_cache ORDER BY timestamp DESC LIMIT 1 OFFSET 2999)')
            conn.commit()
    except Exception:
        pass

def _clear_cache_internal(self):
    try:
        lock = getattr(self, '_cache_lock', None)
        if lock:
            with lock:
                if hasattr(self, '_hash_cache'):
                    self._hash_cache.clear()
        elif hasattr(self, '_hash_cache'):
            self._hash_cache.clear()
        if hasattr(self, '_last_scan_stats'):
            self._last_scan_stats.clear()
        db_path = self._get_db_path()
        if os.path.exists(db_path):
            with sqlite3.connect(db_path, timeout=10.0) as conn:
                conn.execute('DELETE FROM scan_cache')
                conn.commit()
    except Exception as e:
        self.log(f'[PluginGuard] _clear_cache_internal error: {e}')

def _clear_sql_cache(self):
    try:
        self._clear_cache_internal()
        fragment = get_last_fragment()
        if fragment:
            BulletinHelper.show_success(_tr('cache_sqlite_cache_successfully_cleared'), fragment)
    except Exception as e:
        fragment = get_last_fragment()
        if fragment:
            BulletinHelper.show_error(f"{_tr('cache_cache_clearing_error')}: {e}", fragment)

def _save_last_scan_stats(self, stats: Dict[str, Any]):
    self._last_scan_stats = stats
    try:
        cache_dir = self._get_cache_dir()
        scan_meta_path = os.path.join(cache_dir, 'norm_last_scan.json')
        with open(scan_meta_path, 'w', encoding='utf-8') as f:
            json.dump(stats, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

def _get_last_scan_stats(self) -> Dict[str, Any]:
    if hasattr(self, '_last_scan_stats') and self._last_scan_stats:
        return self._last_scan_stats
    try:
        cache_dir = self._get_cache_dir()
        scan_meta_path = os.path.join(cache_dir, 'norm_last_scan.json')
        if os.path.exists(scan_meta_path):
            with open(scan_meta_path, 'r', encoding='utf-8') as f:
                self._last_scan_stats = json.load(f)
                return self._last_scan_stats
    except Exception:
        pass
    return {}

def _get_cached_metadata(self) -> Optional[Dict[str, Any]]:
    try:
        from .model_store import ModelStore
        return ModelStore.metadata(*self._resolve_model_paths())
    except Exception:
        pass
    return None
