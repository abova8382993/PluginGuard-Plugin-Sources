import os
import ast
import time
import base64
import zlib
import math
import re
import zipfile
import traceback
import json
import threading
from collections import Counter
from typing import List, Dict, Any, Tuple, Optional
from .styling import (
    as_java_color, with_alpha, is_dark_color, _theme_color, _get_monet_or_theme_accent,
    _is_dark_theme, _adjust_luminance, _get_m3_surface_container, _set_drawable_color,
    _set_drawable_stroke, _set_text_color, _set_background_color, _set_color_filter,
    _apply_icon_to_view, _create_vector_drawable, _make_button_bg, _get_theme_provider,
    _fix_sheet_navigation_bar, build_m3_palette, apply_m3_type, segmented_radii_px,
    make_m3_surface_drawable, _wrap_m3_ripple, make_m3_scrim_drawable, attach_m3_spring, create_m3_wavy_progress,
    create_m3_model_radar_card, setup_sheet_liquid_glass, is_liquid_glass_active, m3_tone_color,
    m3_mix, M3_SHAPE
)
from ..compat.reflection import find_class, _get_field_deep, _set_field_deep, _invoke_method_deep
from ..core.model_store import DEFAULT_VECTOR_THRESHOLD
from android.view import View
from java import dynamic_proxy
from ui.bulletin import BulletinHelper
from android_utils import run_on_ui_thread as _post_ui_next
from client_utils import get_last_fragment
from ..methods import (
    get_pg_instance, _tr, _plural_threats, _plural_layers, _plural_code_layers, load_asset_bytes,
    _format_rule_title, _vibrate, _vibrate_tap, run_on_ui_thread, _is_russian, get_verdict_rule
)
from .payload_viewer import _show_payload_viewer
from ..hooks.sheet_state import get_sheet_id, _verified_guard_sheets
from ..core.deobfuscator import _is_known_binary_asset
from ..core.bin_probe import scan_code_bins

def _get_scanner_ver() -> str:
    try:
        from elyx import metainfo
        if metainfo and metainfo.get('version'):
            return str(metainfo['version'])
    except Exception:
        pass
    try:
        inst = get_pg_instance()
        if inst and getattr(inst, 'version', None):
            return str(inst.version)
    except Exception:
        pass
    try:
        from ..main import __version__
        if __version__:
            return str(__version__)
    except Exception:
        pass
    return '3.1'

class ReportUI:
    SCORE_STATIC_BASE = 60.0
    SCORE_VECTOR_BASE = 40.0
    PENALTY_HIGH = 15
    PENALTY_WARNING = 4
    MAX_WARNING_PENALTY = 12
    PENALTY_ENTROPY_HIGH = 7
    PENALTY_ENTROPY_ELEVATED = 5
    _RULES_DATA = load_asset_bytes('rules.bin')
    RULES = {p[0]: (p[1], p[2], p[3], p[4]) for p in (l.split('\t') for l in zlib.decompress(_RULES_DATA).decode('utf-8').split('\n') if '\t' in l)}

    @classmethod
    def calculate_score(cls, reports: List[Dict[str, Any]], ai_stats: Dict[str, Any]) -> Tuple[int, str]:
        crit_count = sum((1 for r in reports if r.get('level') == 'CRITICAL'))
        if crit_count > 0:
            return (0, _tr('rs_malicious_plugin'))
        high_count = sum((1 for r in reports if r.get('level') == 'HIGH'))
        warn_count = sum((1 for r in reports if r.get('level') == 'WARNING'))
        static_penalty = high_count * cls.PENALTY_HIGH + min(cls.MAX_WARNING_PENALTY, warn_count * cls.PENALTY_WARNING)
        static_score = max(0.0, cls.SCORE_STATIC_BASE - static_penalty)
        threshold = ai_stats.get('threshold', DEFAULT_VECTOR_THRESHOLD)
        max_sim = ai_stats.get('max_similarity', 0.0)
        avg_sim = ai_stats.get('avg_similarity', 0.0)
        scanned_chunks = ai_stats.get('scanned_chunks', 0)
        v4_verdict = str(ai_stats.get('v4_verdict', '')).upper()
        vector_penalty = 0.0
        if scanned_chunks > 0:
            if v4_verdict == 'CLEAN':
                vector_penalty = 0.0
            else:
                if max_sim < threshold:
                    vector_penalty += min(20.0, (threshold - max_sim) * 100.0)
                elif avg_sim < threshold - 0.1:
                    vector_penalty += min(10.0, (threshold - avg_sim) * 50.0)
                max_mal_sim = ai_stats.get('max_malware_similarity', 0.0)
                if max_mal_sim >= 0.8:
                    vector_penalty += min(20.0, (max_mal_sim - 0.78) * 100.0)
                if v4_verdict == 'ANOMALY':
                    vector_penalty = max(vector_penalty, 18.0)
        entropy_verdict = ai_stats.get('entropy_verdict', 'NORMAL')
        if entropy_verdict == 'HIGH':
            static_score = max(0.0, static_score - cls.PENALTY_ENTROPY_HIGH)
        elif entropy_verdict == 'ELEVATED':
            static_score = max(0.0, static_score - cls.PENALTY_ENTROPY_ELEVATED)
        vector_score = max(0.0, cls.SCORE_VECTOR_BASE - vector_penalty)
        final_score = int(round(static_score + vector_score))
        final_score = max(0, min(100, final_score))
        if v4_verdict == 'ANOMALY':
            final_score = min(final_score, 69)
        has_native = any(('SO' in str(r.get('rule', '')).upper() or 'CTYPES' in str(r.get('rule', '')).upper() or 'NATIVE' in str(r.get('rule', '')).upper() or ('.so' in str(r.get('detail', '')).lower()) or ('ctypes' in str(r.get('detail', '')).lower()) for r in reports))
        if final_score >= 80:
            badge = _tr('rs_native_code_so') if has_native else ''
        elif final_score >= 70:
            badge = _tr('rs_native_code_so') if has_native else _tr('rs_low_risk')
        elif final_score >= 40:
            badge = _tr('rs_suspicious_plugin')
        else:
            badge = _tr('rs_malicious_plugin')
        return (final_score, badge)

    @classmethod
    def format_threats_list(cls, reports: List[Dict[str, Any]], max_items: int=0, include_rule: bool=True) -> List[Dict[str, str]]:
        items_map = {}
        for r in reports:
            rule = (r.get('rule') or '').strip()
            detail = (r.get('detail') or '').strip()
            func = r.get('function')
            module = r.get('module')
            key = (rule or detail, func, module)
            line = r.get('line', 0)
            if key not in items_map:
                items_map[key] = {'rule': rule, 'details': [], 'lines': [], 'func': func, 'module': module}
            if detail and detail not in items_map[key]['details']:
                items_map[key]['details'].append(detail)
            if line and int(line) > 0 and (int(line) not in items_map[key]['lines']):
                items_map[key]['lines'].append(int(line))
        formatted = []
        for key, data in items_map.items():
            rule = data['rule']
            lines = data['lines']
            func = data['func']
            loc_parts = [data['module']] if data['module'] else []
            if lines and (not rule.startswith('DEX_') or (len(lines) == 1 and lines[0] > 1) or len(lines) > 1):
                if len(lines) == 1:
                    loc_parts.append(f"{_tr('cache_line')} {lines[0]}")
                else:
                    sorted_lines = sorted(lines)
                    loc_parts.append(f"{_tr('rs_lines_3')} {', '.join((str(l) for l in sorted_lines[:5]))}")
            if func:
                loc_parts.append(f"{_tr('rs_function')} {func}")
            loc_str = f" ({', '.join(loc_parts)})" if loc_parts else ''
            raw_details = data['details']
            detail_text = '; '.join(raw_details) if raw_details else ''
            vr = get_verdict_rule(rule)
            if vr is not None:
                chosen_title, chosen_desc = vr
                if include_rule:
                    title_str = f'{chosen_title}{loc_str}'
                    desc_str = chosen_desc
                else:
                    title_str = f'{loc_str.strip()} {chosen_title}'.strip()
                    desc_str = chosen_desc
            elif rule in cls.RULES:
                t_ru, t_en, d_ru, d_en = cls.RULES[rule]
                chosen_title = t_ru if _is_russian() else t_en
                chosen_desc = d_ru if _is_russian() else d_en
                if include_rule:
                    title_str = f'{chosen_title}{loc_str}'
                    desc_str = chosen_desc
                else:
                    title_str = f'{loc_str.strip()} {chosen_title}'.strip()
                    desc_str = chosen_desc
            else:
                fallback_title = rule.replace('_', ' ').capitalize() if rule else ''
                if not _is_russian() and detail_text:
                    for ru_k, en_v in [('Ошибка синтаксиса Python', 'Python syntax error'), ('Обнаружена обфускация', 'Obfuscation detected'), ('байт', 'bytes'), ('строка', 'line'), ('строки', 'lines'), ('функция', 'function')]:
                        if ru_k in detail_text:
                            detail_text = detail_text.replace(ru_k, en_v)
                if include_rule and fallback_title:
                    title_str = f'{fallback_title}{loc_str}'
                    desc_str = detail_text
                else:
                    title_str = f'{loc_str.strip()} {detail_text}'.strip()
                    desc_str = ''
            formatted.append({'title': title_str, 'detail': desc_str, 'rule': rule, 'raw_detail': detail_text})
        if max_items and max_items > 0:
            return formatted[:max_items]
        return formatted

_HM_OBF_RULES = frozenset(('OBFUSCATED_CODE_STRUCTURE', 'MULTI_LAYER_OBFUSCATION_UNPACKED', 'HIGH_ENTROPY_LITERAL_DETECTED', 'DYNAMIC_CODE_COMPILATION', 'DYNAMIC_CODE_EXECUTION', 'BYTE_XOR_DECRYPTION_LOOP', 'HIDDEN_XOR_PAYLOAD'))
_HM_DEL_BYTES = bytes((9, 10, 11, 12, 13, 28, 29, 30, 31, 32)) + bytes(range(128, 256))

def _hm_to_int_line(v) -> int:
    try:
        return int(v)
    except Exception:
        return 0

def _hm_clean_rule_tl(rk, detail='') -> str:
    vr = get_verdict_rule(rk) if rk else None
    if vr and vr[0]:
        return vr[0]
    if rk and rk in ReportUI.RULES:
        t_ru, t_en, _, _ = ReportUI.RULES[rk]
        return t_ru if _is_russian() else t_en
    if rk:
        return rk.replace('_', ' ').capitalize()
    return re.sub(r'^\[[^\]]+\]\s*', '', str(detail or '')).strip()[:48]

def _hm_ascii_entropy(sec_txt: str) -> Tuple[int, float]:
    if not sec_txt:
        return 0, 0.0
    sec_b = sec_txt.encode('utf-8', 'ignore').translate(None, _HM_DEL_BYTES)
    nws_len = len(sec_b)
    if nws_len < 40:
        return nws_len, 0.0
    inv = 1.0 / nws_len
    se = 0.0
    for c in Counter(sec_b).values():
        p = c * inv
        se -= p * math.log2(p)
    return nws_len, se

def _read_plugin_icon(file_path: str, is_zip: bool=False) -> str:
    if not file_path or not os.path.exists(file_path):
        return ''
    try:
        if is_zip or file_path.lower().endswith(('.elyx', '.eaf', '.zip')):
            with zipfile.ZipFile(file_path, 'r') as zf:
                for zn in zf.namelist():
                    if zn.endswith('metainfo.json'):
                        mi = json.loads(zf.read(zn).decode('utf-8', 'ignore'))
                        if isinstance(mi, dict) and mi.get('icon'):
                            return str(mi['icon']).strip()
                        break
            return ''
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for _ in range(120):
                ln_s = f.readline()
                if not ln_s:
                    break
                m = re.search('__icon__\\s*=\\s*["\\\']([^"\\\']+)["\\\']', ln_s)
                if m:
                    return m.group(1).strip()
    except Exception:
        pass
    return ''

def prepare_heatmap_data(reports: List[Dict[str, Any]], ai_stats: Dict[str, Any], file_path: str='') -> Dict[str, Any]:
    reports = reports or []
    ai_stats = ai_stats or {}
    recovery = ai_stats.get('recovery')
    partial = recovery is not None or ai_stats.get('status') == 'SYNTAX_ERROR'
    recovery = recovery or {}
    elyx_entries = list(ai_stats.get('elyx_entries') or [])
    unverified = partial and not elyx_entries
    code_label = _tr('rs_unverified_code' if unverified else 'rs_clean')
    is_zip = bool(file_path and os.path.exists(file_path) and zipfile.is_zipfile(file_path))
    icon_spec = _read_plugin_icon(file_path, is_zip=is_zip)
    is_elyx_map = bool(elyx_entries or is_zip)
    sectors = []
    cat_counts = {'CRITICAL': 0, 'OBFUSCATED': 0, 'WARNING': 0, 'ASSET': 0, 'CODE': 0, 'META': 0}

    def _pack_sector(idx, title, meta_line, c_lvl, titles, se=0.0, assets=0):
        return {
            'idx': idx,
            'title': title,
            'meta': meta_line,
            'lvl': c_lvl,
            'titles': list(dict.fromkeys([t for t in titles if t])),
            'se': se,
            'assets': assets,
        }

    if is_elyx_map:
        if not elyx_entries and is_zip:
            rep_by_mod = {}
            for r in reports:
                dt = str(r.get('detail', ''))
                m_br = re.match(r'^\[([^\]]+)\]', dt)
                if m_br:
                    rep_by_mod.setdefault(m_br.group(1), []).append((r.get('level', ''), r.get('rule', ''), dt))
            try:
                with zipfile.ZipFile(file_path, 'r') as zf:
                    for it in zf.infolist():
                        if it.is_dir():
                            continue
                        fn_l = it.filename.lower()
                        kind = 'DEX' if fn_l.endswith('.dex') else 'SO' if fn_l.endswith('.so') else 'PYC' if fn_l.endswith(('.pyc', '.pyo')) else 'PY' if fn_l.endswith(('.py', '.pyw')) else ''
                        if not kind:
                            continue
                        elyx_entries.append({'name': it.filename, 'kind': kind, 'size': int(it.file_size or 0), 'lines': max(1, int(it.file_size or 0) // 45) if kind in ('PY', 'PYC') else 0, 'se': 0.0, 'reps': rep_by_mod.get(it.filename, [])})
            except Exception:
                pass

        def _short_mod(fn):
            parts = [p for p in str(fn).replace('\\', '/').split('/') if p]
            return '/'.join(parts[-2:]) if len(parts) >= 3 else (parts[-1] if parts else str(fn))

        raw_items = []
        for e in elyx_entries:
            m_reps = e.get('reps') or []
            m_crit = [rp for rp in m_reps if rp[0] == 'CRITICAL']
            m_obf = [rp for rp in m_reps if rp[1] in _HM_OBF_RULES]
            m_warn = [rp for rp in m_reps if rp[0] in ('HIGH', 'WARNING')]
            m_se = float(e.get('se', 0.0) or 0.0)
            m_kind = e.get('kind', 'PY')
            if m_crit:
                lvl = 'CRITICAL'
                tl_list = [_hm_clean_rule_tl(rp[1], rp[2] if len(rp) > 2 else '') for rp in m_crit[:3]]
            elif m_obf or m_se >= 5.5:
                lvl = 'OBFUSCATED'
                tl_list = [_hm_clean_rule_tl(rp[1], rp[2] if len(rp) > 2 else '') for rp in m_obf[:3]] or [_tr('rs_high_code_complexity', p0=m_se)]
            elif m_warn:
                lvl = 'WARNING'
                tl_list = [_hm_clean_rule_tl(rp[1], rp[2] if len(rp) > 2 else '') for rp in m_warn[:3]]
            elif m_kind in ('DEX', 'SO'):
                lvl = 'ASSET'
                tl_list = [_tr('rs_native_so_library') if m_kind == 'SO' else _tr('rs_embedded_dex_payload')]
            else:
                lvl = 'CODE'
                tl_list = [_tr('rs_no_threats_or_anomalies_detected')]
            raw_items.append((e, lvl, tl_list, m_se))

        prio_map = {'CRITICAL': 0, 'OBFUSCATED': 1, 'WARNING': 2, 'ASSET': 3, 'CODE': 4}
        flagged_items = [x for x in raw_items if x[1] != 'CODE']
        clean_items = [x for x in raw_items if x[1] == 'CODE']
        flagged_items.sort(key=lambda x: (prio_map.get(x[1], 9), -len(x[2]), x[0].get('name', '')))
        total_mods = max(1, len(raw_items))
        target_cells = 16 if total_mods > 8 else 8
        keep_flagged_n = min(len(flagged_items), target_cells - (1 if clean_items else 0))
        shown_entries = []
        for item in flagged_items[:keep_flagged_n]:
            e, lvl, tl_list, m_se = item
            m_kind = e.get('kind', 'PY')
            if m_kind in ('DEX', 'SO'):
                sz_kb = max(1, int(round(float(e.get('size', 0)) / 1024.0)))
                meta_s = f"{m_kind}, {sz_kb} {_tr('rs_kb')}"
            else:
                k_lbl = _tr('rs_pyc_bytecode') if m_kind == 'PYC' else _tr('rs_py_source')
                meta_s = f"{e.get('lines', 0)} {_tr('rs_lines')}, {k_lbl}"
            shown_entries.append((_short_mod(e.get('name', '')), meta_s, lvl, tl_list, m_se, 1 if m_kind in ('DEX', 'SO') else 0))

        if len(flagged_items) > keep_flagged_n:
            overflow = flagged_items[keep_flagged_n:]
            shown_entries[-1] = (
                f"{_tr('rs_other_flagged')} ({len(overflow) + 1})",
                ', '.join((_short_mod(x[0].get('name', '')) for x in overflow[:3])),
                flagged_items[keep_flagged_n - 1][1],
                list(dict.fromkeys([t for x in overflow for t in x[2]]))[:3],
                max((x[3] for x in overflow), default=0.0),
                0,
            )

        rem_slots = max(0, target_cells - len(shown_entries))
        if clean_items and rem_slots > 0:
            n_clean = len(clean_items)
            if n_clean <= rem_slots:
                groups = [[x] for x in clean_items]
            else:
                base_q, extra_r = divmod(n_clean, rem_slots)
                groups = []
                pos = 0
                for gi in range(rem_slots):
                    sz = base_q + (1 if gi < extra_r else 0)
                    groups.append(clean_items[pos:pos + sz])
                    pos += sz
            for grp in groups:
                if len(grp) == 1:
                    e = grp[0][0]
                    m_kind = e.get('kind', 'PY')
                    k_lbl = _tr('rs_pyc_bytecode') if m_kind == 'PYC' else _tr('rs_py_source')
                    shown_entries.append((_short_mod(e.get('name', '')), f"{e.get('lines', 0)} {_tr('rs_lines')}, {k_lbl}", 'CODE', grp[0][2], grp[0][3], 0))
                else:
                    grp_lines = sum((x[0].get('lines', 0) for x in grp))
                    names_prev = ', '.join((_short_mod(x[0].get('name', '')).rsplit('.', 1)[0] for x in grp[:3]))
                    if len(grp) > 3:
                        names_prev += f" +{len(grp) - 3}"
                    shown_entries.append((
                        f"{_tr('rs_clean_modules')} ({len(grp)})",
                        f"{grp_lines} {_tr('rs_lines')}, {names_prev}",
                        'CODE',
                        [_tr('rs_all_modules_in_this_group')],
                        0.0,
                        0,
                    ))
        if not shown_entries:
            shown_entries.append((_tr('rs_empty_archive'), _tr('rs_no_code_modules_found'), 'META', [_tr('rs_no_executable_code_found')], 0.0, 0))

        for idx, (ttl, mta, lvl, tll, m_se, m_ast) in enumerate(shown_entries):
            cat_counts[lvl] += 1
            sectors.append(_pack_sector(idx, ttl, mta, lvl, tll, se=m_se, assets=m_ast))

        num_cells = len(sectors)
        cols, rows = 8, 1 if num_cells <= 8 else 2
        total_src_lines = sum((e.get('lines', 0) for e in elyx_entries))
        hdr_title = _tr('rs_archive_module_map')
        hdr_count = f"{len(raw_items)} {_tr('rs_mods')}, {total_src_lines} {_tr('rs_lines')}" if total_src_lines else f"{len(raw_items)} {_tr('rs_modules')}"
    else:
        file_lines = []
        if not partial and file_path and os.path.exists(file_path):
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    file_lines = f.readlines()
            except Exception:
                pass
        max_rep_line = 0
        reps_by_line = {}
        for r in reports:
            ln_r = _hm_to_int_line(r.get('line', 0))
            if ln_r > 0:
                if ln_r > max_rep_line:
                    max_rep_line = ln_r
                reps_by_line.setdefault(ln_r, []).append(r)
        total_lines = len(file_lines) or recovery.get('lines') or max(max_rep_line, 100)
        asset_lines = set((int(x) for x in (ai_stats.get('asset_lines') or ()) if x))
        raw_asset_spans = ai_stats.get('asset_spans')
        if raw_asset_spans is None and file_lines:
            try:
                _bins = scan_code_bins(''.join(file_lines), include_assets=True, allow_kpa=False)
                asset_lines.update(_bins.get('asset_lines', ()))
                raw_asset_spans = _bins.get('asset_spans', [])
            except Exception:
                raw_asset_spans = []
        line_masks = {}
        for _sp in (raw_asset_spans or ()):
            if not isinstance(_sp, (list, tuple)) or len(_sp) < 4:
                continue
            _l1, _c1, _l2, _c2 = int(_sp[0]), int(_sp[1]), int(_sp[2]), int(_sp[3])
            if _l1 <= 0:
                continue
            if _l1 == _l2:
                line_masks.setdefault(_l1, []).append((max(0, _c1), max(0, _c2)))
            else:
                line_masks.setdefault(_l1, []).append((max(0, _c1), -1))
                if _l2 - _l1 > 1:
                    asset_lines.update(range(_l1 + 1, _l2))
                line_masks.setdefault(_l2, []).append((0, max(0, _c2)))

        num_cells, cols, rows = 16, 8, 2
        step = max(1, int(math.ceil(total_lines / float(num_cells))))
        if partial:
            num_cells = (total_lines + step - 1) // step
            cols = min(cols, num_cells)
            rows = (num_cells + cols - 1) // cols
        n_file_lines = len(file_lines)
        sorted_rep_lines = sorted(reps_by_line.keys())
        rep_ptr = 0
        n_rep_lines = len(sorted_rep_lines)
        for idx in range(num_cells):
            l_start = min(total_lines, idx * step + 1)
            l_end = min(total_lines, (idx + 1) * step)
            span_lines = max(1, l_end - l_start + 1)
            sec_reps = []
            while rep_ptr < n_rep_lines and sorted_rep_lines[rep_ptr] < l_start:
                rep_ptr += 1
            scan_p = rep_ptr
            while scan_p < n_rep_lines and sorted_rep_lines[scan_p] <= l_end:
                sec_reps.extend(reps_by_line[sorted_rep_lines[scan_p]])
                scan_p += 1
            rep_ptr = scan_p
            sec_parts = []
            asset_hits = 0
            if n_file_lines:
                hi = min(n_file_lines, l_end)
                for ln in range(l_start, hi + 1):
                    if ln in asset_lines:
                        asset_hits += 1
                        continue
                    raw_ln = file_lines[ln - 1]
                    spans_ln = line_masks.get(ln)
                    if spans_ln:
                        asset_hits += 1
                        bl = bytearray(raw_ln.encode('utf-8', 'ignore'))
                        bl_len = len(bl)
                        for _cs, _ce in spans_ln:
                            _e_pos = bl_len if _ce < 0 or _ce > bl_len else _ce
                            if 0 <= _cs < _e_pos:
                                bl[_cs:_e_pos] = b' ' * (_e_pos - _cs)
                        sec_parts.append(bl.decode('utf-8', 'ignore'))
                    else:
                        sec_parts.append(raw_ln)
            sec_txt = ''.join(sec_parts)
            nws_len, se = _hm_ascii_entropy(sec_txt)
            crit_list = [r for r in sec_reps if r.get('level') == 'CRITICAL']
            warn_list = [r for r in sec_reps if r.get('level') in ('HIGH', 'WARNING')]
            obf_list = [r for r in sec_reps if not r.get('partial') and r.get('rule') in _HM_OBF_RULES]
            if crit_list:
                c_lvl = 'CRITICAL'
                titles = [_hm_clean_rule_tl(r.get('rule'), r.get('detail', '')) for r in crit_list[:3]]
            elif obf_list or se >= 5.5:
                c_lvl = 'OBFUSCATED'
                titles = [_hm_clean_rule_tl(r.get('rule'), r.get('detail', '')) for r in obf_list[:2]] or [_tr('rs_obfuscated_or_encrypted_code')]
            elif warn_list:
                c_lvl = 'WARNING'
                titles = [_hm_clean_rule_tl(r.get('rule'), r.get('detail', '')) for r in warn_list[:3]]
            elif asset_hits >= max(1, int(span_lines * 0.25)):
                c_lvl = 'ASSET'
                titles = [_tr('rs_embedded_asset_dex_lines', p0=asset_hits)]
            elif nws_len >= 20 or not n_file_lines:
                c_lvl = 'CODE'
                titles = [code_label if partial else _tr('rs_executable_code_clean')]
            else:
                c_lvl = 'META'
                titles = [_tr('rs_comments_whitespace_or_metadata')]
            pct = max(1, int(round(100.0 * span_lines / float(total_lines))))
            s_title = f"{_tr('rs_sector')} {idx + 1}"
            s_meta = f"{_tr('rs_lines_2')} {l_start}–{l_end} ({pct}%)"
            cat_counts[c_lvl] += 1
            sectors.append(_pack_sector(idx, s_title, s_meta, c_lvl, titles, se=se, assets=asset_hits))

        hdr_title = _tr('rs_code_sector_map')
        hdr_count = f"{total_lines} {_tr('rs_lines')}, {num_cells} {_tr('rs_sec')}"

    return {
        'sectors': sectors,
        'cat_counts': cat_counts,
        'num_cells': num_cells,
        'cols': cols,
        'rows': rows,
        'hdr_title': hdr_title,
        'hdr_count': hdr_count,
        'is_elyx_map': is_elyx_map,
        'unverified': unverified,
        'code_label': code_label,
        'icon_spec': icon_spec,
    }

def _show_report_bottom_sheet(self, context: Any, score: int, badge: str, reports: List[Dict[str, Any]], ai_stats: Dict[str, Any], has_critical: bool, file_path: str='', heatmap_data: Optional[Dict[str, Any]]=None):
    try:
        BottomSheet = find_class('org.telegram.ui.ActionBar.BottomSheet')
        ThemeClass = find_class('org.telegram.ui.ActionBar.Theme')
        LayoutHelper = find_class('org.telegram.ui.Components.LayoutHelper')
        LinearLayoutClass = find_class('android.widget.LinearLayout')
        ScrollView = find_class('android.widget.ScrollView')
        TextView = find_class('android.widget.TextView')
        ImageView = find_class('android.widget.ImageView')
        FrameLayout = find_class('android.widget.FrameLayout')
        ViewCls = find_class('android.view.View')
        Gravity = find_class('android.view.Gravity')
        GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
        TextUtils = find_class('android.text.TextUtils')
        AndroidUtilitiesClass = find_class('org.telegram.messenger.AndroidUtilities')
        if not BottomSheet or not context or not AndroidUtilitiesClass:
            return
        dp = lambda x: max(1, int(AndroidUtilitiesClass.dp(x))) if x > 0 else 0
        last_frag = get_last_fragment()
        resources_provider = self._get_theme_provider(last_frag) if last_frag else None
        pal = build_m3_palette(ThemeClass, context, resources_provider)
        is_dark = pal['is_dark']
        sheet_bg = pal['surface_low']
        on_surface = pal['on_surface']
        on_surface_var = pal['on_surface_variant']

        def _mark_card(v):
            return v

        has_native_so = any(('SO' in str(r.get('rule', '')).upper() or 'CTYPES' in str(r.get('rule', '')).upper() or 'NATIVE' in str(r.get('rule', '')).upper() or ('.so' in str(r.get('detail', '')).lower()) or ('ctypes' in str(r.get('detail', '')).lower()) for r in reports))
        is_safe = score >= 80 and (not has_critical) and (not has_native_so)
        plugin_name_str = os.path.basename(file_path) if file_path else _tr('rs_plugin')
        is_self_scan = 'pluginguard' in file_path.lower() or 'plugin_guard' in file_path.lower() or 'plugin guard' in plugin_name_str.lower()

        if has_native_so and (not has_critical) and (score >= 40):
            v_role = 'warning'
            verdict_title = _tr('rs_native_code_so')
            top_vec = 'shield_alert'
        elif is_safe:
            v_role = 'primary' if pal.get('is_monet') else 'success'
            verdict_title = _tr('rs_safe')
            top_vec = 'shield_check'
        elif score >= 70 and (not has_critical):
            v_role = 'info'
            verdict_title = _tr('rs_low_risk_2')
            top_vec = 'shield_check'
        elif score >= 40 and (not has_critical):
            v_role = 'warning'
            verdict_title = _tr('rs_suspicious')
            top_vec = 'shield_alert'
        else:
            v_role = 'error'
            verdict_title = _tr('rs_danger')
            top_vec = 'shield_alert'

        v_accent = pal[v_role]
        v_on_accent = pal[f'on_{v_role}']
        v_cont = pal[f'{v_role}_container']
        v_on_cont = pal[f'on_{v_role}_container']
        critical_reports = [r for r in reports if r.get('level') == 'CRITICAL']
        crit_items = ReportUI.format_threats_list(critical_reports, max_items=0, include_rule=True) if critical_reports else []
        warning_reports = [r for r in reports if r.get('level') in ('HIGH', 'WARNING')]
        warn_items = ReportUI.format_threats_list(warning_reports, max_items=0, include_rule=True) if warning_reports else []

        sheet = BottomSheet(context, False)
        sheet._kpm_custom_sheet = True
        self._fix_sheet_navigation_bar(sheet, sheet_bg)
        try:
            sheet.setBackgroundColor(as_java_color(sheet_bg))
        except Exception:
            pass

        sheet_root = FrameLayout(context)
        top_r = float(dp(M3_SHAPE['xl']))
        root_bg_drw = make_m3_surface_drawable(sheet_bg, [top_r, top_r, top_r, top_r, 0.0, 0.0, 0.0, 0.0])
        if root_bg_drw:
            sheet_root.setBackground(root_bg_drw)
        try:
            sheet_root.setClipToOutline(True)
        except Exception:
            pass

        scroll_layout = LinearLayoutClass(context)
        scroll_layout.setOrientation(LinearLayoutClass.VERTICAL)
        scroll_layout.setClipChildren(False)
        scroll_layout.setClipToPadding(False)

        scroll_view = ScrollView(context)
        scroll_view.setVerticalScrollBarEnabled(False)
        scroll_view.setClipToPadding(False)
        scroll_view.setClipChildren(False)
        try:
            scroll_view.setNestedScrollingEnabled(True)
            scroll_view.setFillViewport(True)
        except Exception:
            pass
        scroll_layout.setPadding(dp(16), dp(94), dp(16), dp(104))

        class ScrollTouchListener(dynamic_proxy(ViewCls.OnTouchListener)):

            def onTouch(self_inner, v, event):
                try:
                    p = v.getParent()
                    if p:
                        p.requestDisallowInterceptTouchEvent(True)
                except Exception:
                    pass
                finally:
                    del v, event
                return False

        scroll_view.setOnTouchListener(ScrollTouchListener())
        if scroll_layout.getParent() is None:
            scroll_view.addView(scroll_layout, LayoutHelper.createFrame(-1, -2))
        sheet_root.addView(scroll_view, LayoutHelper.createFrame(-1, -2))

        LongClick = find_class('android.view.View$OnLongClickListener')

        class RowLongClickListener(dynamic_proxy(LongClick)):

            def __init__(self_l, text_to_copy: str):
                super().__init__()
                self_l.text_to_copy = text_to_copy

            def onLongClick(self_l, v):
                try:
                    _vibrate(v, haptic_type='long')
                    AndroidUtilitiesClass.addToClipboard(self_l.text_to_copy)
                    BulletinHelper.show_success(_tr('rs_details_copied'))
                    return True
                except Exception:
                    return False
                finally:
                    del v

        def create_copy_listener(text_to_copy: str):
            return RowLongClickListener(text_to_copy)

        def create_chip(text: str, fg_col: int, bg_col: int, icon_name: str='', stroke_col: int=0, icon_col: int=0, ripple: bool=True):
            chip = LinearLayoutClass(context)
            chip.setOrientation(LinearLayoutClass.HORIZONTAL)
            chip.setGravity(Gravity.CENTER_VERTICAL)
            chip.setMinimumHeight(dp(28))
            chip.setPadding(dp(10) if icon_name else dp(12), dp(5), dp(12), dp(5))
            r_pill = float(dp(M3_SHAPE['full']))
            cbg = make_m3_surface_drawable(bg_col, [r_pill] * 8, with_alpha(fg_col, 32) if ripple else 0, dp(1) if stroke_col else 0, stroke_col)
            if cbg:
                chip.setBackground(cbg)
            if icon_name:
                iv = ImageView(context)
                self._apply_icon_to_view(iv, icon_name, icon_col or fg_col, size_dp=14, context=context)
                chip.addView(iv, LayoutHelper.createLinear(14, 14, Gravity.CENTER_VERTICAL, 0, 0, 6, 0))
            tv = TextView(context)
            tv.setText(text)
            tv.setSingleLine(True)
            apply_m3_type(tv, 'label_medium', fg_col, AndroidUtilitiesClass)
            chip.addView(tv, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL))
            return chip

        def _pack_chips_rows(chip_items, gap_x: int=6, gap_y: int=6):
            disp_w = getattr(getattr(AndroidUtilitiesClass, 'displaySize', None), 'x', 1080) or 1080
            avail_w = max(dp(200), int(disp_w) - dp(76))
            box = LinearLayoutClass(context)
            box.setOrientation(LinearLayoutClass.VERTICAL)
            cur_row = None
            cur_w = 0
            for ch, ch_txt in chip_items:
                cw = dp(34 + len(str(ch_txt)) * 7)
                if cur_row is None or (cur_w + cw > avail_w and cur_w > 0):
                    cur_row = LinearLayoutClass(context)
                    cur_row.setOrientation(LinearLayoutClass.HORIZONTAL)
                    cur_row.setGravity(Gravity.LEFT | Gravity.CENTER_VERTICAL)
                    box.addView(cur_row, LayoutHelper.createLinear(-1, -2, 0, 0, dp(gap_y) if box.getChildCount() > 0 else 0, 0, 0))
                    cur_w = 0
                cur_row.addView(ch, LayoutHelper.createLinear(-2, -2, 0, 0, 0, gap_x, 0))
                cur_w += cw + dp(gap_x)
            return box

        scanner_ver = _get_scanner_ver()
        recovery = ai_stats.get('recovery')
        partial = recovery is not None or ai_stats.get('status') == 'SYNTAX_ERROR'
        recovery = recovery or {}
        partial_label = _tr('rs_partial_limited' if recovery.get('limited') else 'rs_partial_scan') if partial else ''
        m_ver = str(ai_stats.get('model_version') or '—')
        model_label = _tr('rs_ml_skipped') if ai_stats.get('status') == 'SYNTAX_ERROR' else f'Model v{m_ver}'
        unverified = partial and not ai_stats.get('elyx_entries')
        code_label = _tr('rs_unverified_code' if unverified else 'rs_clean')
        entropy_val = ai_stats.get('entropy', 0.0)
        entropy_verdict = ai_stats.get('entropy_verdict', 'NORMAL')

        hero_card = _mark_card(LinearLayoutClass(context))
        hero_card.setOrientation(LinearLayoutClass.VERTICAL)
        hero_bg_col = m3_mix(pal['surface_container'], v_cont, 0.16 if is_dark else 0.30)
        hero_r = float(dp(24))
        hero_drw = make_m3_surface_drawable(hero_bg_col, [hero_r] * 8, 0, dp(1), with_alpha(v_accent, 42 if is_dark else 28))
        if hero_drw:
            hero_card.setBackground(hero_drw)
        hero_card.setPadding(dp(18), dp(18), dp(18), dp(16))

        hero_top = LinearLayoutClass(context)
        hero_top.setOrientation(LinearLayoutClass.HORIZONTAL)
        hero_top.setGravity(Gravity.CENTER_VERTICAL)

        icon_holder = FrameLayout(context)
        avatar_frame = FrameLayout(context)
        av_bg = GradientDrawable()
        av_bg.setCornerRadius(float(dp(M3_SHAPE['lg'])))
        av_bg_col = pal['surface_high']
        self._set_drawable_color(av_bg, av_bg_col)
        self._set_drawable_stroke(av_bg, dp(1), with_alpha(v_accent, 85))
        avatar_frame.setBackground(av_bg)
        icon_loaded = False
        icon_val = heatmap_data.get('icon_spec', '') if heatmap_data is not None else ''
        if icon_val and '/' in icon_val:
            try:
                pack_name, icon_idx_s = icon_val.split('/', 1)
                BackupImageView = find_class('org.telegram.ui.Components.BackupImageView')
                MediaDataController = find_class('org.telegram.messenger.MediaDataController')
                UserConfig = find_class('org.telegram.messenger.UserConfig')
                if BackupImageView and MediaDataController:
                    biv = BackupImageView(context)
                    biv.setRoundRadius(dp(14))
                    sel_acc = getattr(UserConfig, 'selectedAccount', 0) if UserConfig else 0
                    mdc = MediaDataController.getInstance(sel_acc)
                    if mdc:
                        mdc.setPlaceholderImageByIndex(biv, pack_name.strip(), int(icon_idx_s.strip()), '78_78')
                        avatar_frame.addView(biv, LayoutHelper.createFrame(52, 52, Gravity.CENTER))
                        icon_loaded = True
            except Exception:
                pass
        if not icon_loaded:
            av_tv = TextView(context)
            av_tv.setText(plugin_name_str[:1].upper() if plugin_name_str else 'P')
            apply_m3_type(av_tv, 'headline_small', v_accent, AndroidUtilitiesClass)
            av_tv.setGravity(Gravity.CENTER)
            avatar_frame.addView(av_tv, LayoutHelper.createFrame(-1, -1, Gravity.CENTER))
        icon_holder.addView(avatar_frame, LayoutHelper.createFrame(52, 52, Gravity.LEFT | Gravity.TOP))

        badge_wrap = FrameLayout(context)
        b_ring = GradientDrawable()
        b_ring.setShape(GradientDrawable.OVAL)
        self._set_drawable_color(b_ring, hero_bg_col)
        badge_wrap.setBackground(b_ring)
        badge_wrap.setPadding(dp(2), dp(2), dp(2), dp(2))
        b_dot = FrameLayout(context)
        b_dot_bg = GradientDrawable()
        b_dot_bg.setShape(GradientDrawable.OVAL)
        b_dot_col = pal['success'] if is_safe else v_accent
        b_dot_fg = pal['on_success'] if is_safe else v_on_accent
        self._set_drawable_color(b_dot_bg, b_dot_col)
        b_dot.setBackground(b_dot_bg)
        b_iv = ImageView(context)
        b_ic_name = 'check_mark' if top_vec == 'shield_check' else 'alert_mark'
        self._apply_icon_to_view(b_iv, b_ic_name, b_dot_fg, size_dp=11, context=context)
        b_dot.addView(b_iv, LayoutHelper.createFrame(11, 11, Gravity.CENTER))
        badge_wrap.addView(b_dot, LayoutHelper.createFrame(16, 16, Gravity.CENTER))
        icon_holder.addView(badge_wrap, LayoutHelper.createFrame(20, 20, Gravity.BOTTOM | Gravity.RIGHT))
        hero_top.addView(icon_holder, LayoutHelper.createLinear(56, 56, Gravity.CENTER_VERTICAL, 0, 0, 14, 0))

        hero_mid = LinearLayoutClass(context)
        hero_mid.setOrientation(LinearLayoutClass.VERTICAL)
        v_title_tv = TextView(context)
        v_title_tv.setText(verdict_title)
        apply_m3_type(v_title_tv, 'headline_small', on_surface, AndroidUtilitiesClass)
        hero_mid.addView(v_title_tv, LayoutHelper.createLinear(-1, -2))

        sub_txt = _tr('rs_antivirus_self_scan') if is_self_scan else ('' if badge in ('', 'Безопасный плагин', 'Safe plugin') else badge)
        if sub_txt:
            v_sub_tv = TextView(context)
            v_sub_tv.setText(sub_txt)
            v_sub_tv.setSingleLine(True)
            if TextUtils:
                v_sub_tv.setEllipsize(TextUtils.TruncateAt.END)
            apply_m3_type(v_sub_tv, 'body_small', on_surface_var, AndroidUtilitiesClass)
            hero_mid.addView(v_sub_tv, LayoutHelper.createLinear(-1, -2, 0, 0, 2, 0, 0))
        hero_top.addView(hero_mid, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL, 0, 0, 10, 0))

        def _format_score_text(val: int):
            s_main = str(int(val))
            full = f'{s_main}/100'
            SSB = find_class('android.text.SpannableStringBuilder')
            RSS = find_class('android.text.style.RelativeSizeSpan')
            FCS = find_class('android.text.style.ForegroundColorSpan')
            if SSB:
                try:
                    sb = SSB(full)
                    idx = len(s_main)
                    if RSS:
                        sb.setSpan(RSS(0.46), idx, len(full), 33)
                    if FCS:
                        sb.setSpan(FCS(as_java_color(with_alpha(v_accent, 185))), idx, len(full), 33)
                    return sb
                except Exception:
                    pass
            return full

        score_pill = FrameLayout(context)
        score_pill.setPadding(dp(13), dp(7), dp(13), dp(7))
        sp_bg = GradientDrawable()
        sp_bg.setCornerRadius(float(dp(14)))
        self._set_drawable_color(sp_bg, with_alpha(v_accent, 28 if is_dark else 22))
        score_pill.setBackground(sp_bg)
        score_tv = TextView(context)
        apply_m3_type(score_tv, 'headline_medium', v_accent, AndroidUtilitiesClass, tabular=True)
        score_tv.setText(_format_score_text(score))
        score_tv.setSingleLine(True)
        score_tv.setGravity(Gravity.CENTER)
        score_pill.addView(score_tv, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
        hero_top.addView(score_pill, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL))

        hero_card.addView(hero_top, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 14))

        score_hdr = LinearLayoutClass(context)
        score_hdr.setOrientation(LinearLayoutClass.HORIZONTAL)
        score_hdr.setGravity(Gravity.CENTER_VERTICAL)
        sc_lbl = TextView(context)
        sc_lbl.setText(_tr('rs_security_index'))
        apply_m3_type(sc_lbl, 'label_medium', on_surface_var, AndroidUtilitiesClass)
        score_hdr.addView(sc_lbl, LayoutHelper.createLinear(0, -2, 1.0))
        ent_short = partial_label or {'NORMAL': _tr('rs_readable_code'), 'ELEVATED': _tr('rs_complex_code'), 'HIGH': _tr('rs_obfuscated_code')}.get(entropy_verdict, '')
        if ent_short:
            sc_hint = TextView(context)
            sc_hint.setText(ent_short)
            apply_m3_type(sc_hint, 'label_small', with_alpha(on_surface_var, 200), AndroidUtilitiesClass, tabular=True)
            score_hdr.addView(sc_hint, LayoutHelper.createLinear(-2, -2))
        hero_card.addView(score_hdr, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 6))

        ratio = max(0.0, min(1.0, float(score) / 100.0))
        track_col = with_alpha(v_accent, 44 if is_dark else 52)
        wavy_bar = create_m3_wavy_progress(context, AndroidUtilitiesClass, ratio, v_accent, track_col, score_tv, score, score_formatter=_format_score_text)
        if wavy_bar:
            hero_card.addView(wavy_bar, LayoutHelper.createLinear(-1, 12, 0, 0, 0, 0, 14))

        chip_specs = []
        if is_self_scan:
            chip_specs.append((_tr('rs_self_scan'), pal['info'], 'info'))
        if crit_items:
            chip_specs.append((f"{_tr('rs_threats')}: {len(crit_items)}", pal['error'], 'critical'))
        if warn_items:
            chip_specs.append((f"{_tr('rs_warnings_3')}: {len(warn_items)}", pal['warning'], 'warning'))
        if not crit_items and not warn_items:
            chip_specs.append((_tr('rs_no_threats'), pal['success'], 'check'))
        if ai_stats.get('dex_found'):
            dex_ok = ai_stats.get('dex_decompiled', False)
            d_fg = pal['success'] if dex_ok else pal['error']
            d_txt = _tr('rs_dex_cls', p0=ai_stats.get('dex_classes_count', 0)) if dex_ok else _tr('rs_dex_encrypted')
            chip_specs.append((d_txt, d_fg, 'code' if dex_ok else 'critical'))
        if has_native_so:
            chip_specs.append(('Native .so', pal['warning'], 'warning'))
        if chip_specs:
            built_chips = [(create_chip(c_txt, on_surface, pal['surface_high'], c_ic, with_alpha(c_ac, 70), icon_col=c_ac, ripple=False), f'  {c_txt}') for c_txt, c_ac, c_ic in chip_specs]
            hero_card.addView(_pack_chips_rows(built_chips, 6, 6), LayoutHelper.createLinear(-1, -2))
        scroll_layout.addView(hero_card, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        def create_tonal_note_card(title: str, description: Any, role: str, icon_name: str, muted_surface: bool=True):
            ac = pal[role]
            ct = pal['surface_container'] if muted_surface else m3_mix(pal['surface_container'], pal[f'{role}_container'], 0.08 if is_dark else 0.14)
            on_ct = on_surface_var
            stroke_c = 0 if muted_surface else with_alpha(ac, 65 if is_dark else 45)
            card_frame = _mark_card(LinearLayoutClass(context))
            card_frame.setOrientation(LinearLayoutClass.HORIZONTAL)
            card_frame.setGravity(Gravity.CENTER_VERTICAL if muted_surface else Gravity.TOP)
            r_lg = float(dp(M3_SHAPE['lg']))
            cbg = make_m3_surface_drawable(ct, [r_lg] * 8, with_alpha(ac, 24), dp(1) if stroke_c else 0, stroke_c)
            if cbg:
                card_frame.setBackground(cbg)
            card_frame.setPadding(dp(14), dp(14), dp(14), dp(14))

            ic_box = FrameLayout(context)
            ic_bg = GradientDrawable()
            ic_bg.setShape(GradientDrawable.OVAL)
            self._set_drawable_color(ic_bg, with_alpha(ac, 34 if is_dark else 24))
            ic_box.setBackground(ic_bg)
            iv = ImageView(context)
            self._apply_icon_to_view(iv, icon_name, ac, size_dp=18, context=context)
            ic_box.addView(iv, LayoutHelper.createFrame(18, 18, Gravity.CENTER))
            card_frame.addView(ic_box, LayoutHelper.createLinear(38, 38, Gravity.CENTER_VERTICAL if muted_surface else Gravity.TOP, 0, 0, 12, 0))

            col = LinearLayoutClass(context)
            col.setOrientation(LinearLayoutClass.VERTICAL)
            t_tv = TextView(context)
            t_tv.setText(title)
            apply_m3_type(t_tv, 'title_small', on_surface if muted_surface else ac, AndroidUtilitiesClass)
            col.addView(t_tv, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 3))

            d_text = str(description).lstrip('•').strip()
            d_tv = TextView(context)
            apply_m3_type(d_tv, 'body_small', on_ct, AndroidUtilitiesClass)
            try:
                d_tv.setLineSpacing(dp(2), 1.18)
            except Exception:
                pass
            mention_tag = '@DefinitelyNotDekma'
            if mention_tag in d_text:
                m_start = d_text.find(mention_tag)
                m_end = m_start + len(mention_tag)
                try:
                    SSB = find_class('android.text.SpannableStringBuilder')
                    FCS = find_class('android.text.style.ForegroundColorSpan')
                    SS = find_class('android.text.style.StyleSpan')
                    sb_d = SSB(d_text)
                    if FCS:
                        sb_d.setSpan(FCS(as_java_color(ac)), m_start, m_end, 33)
                    if SS:
                        sb_d.setSpan(SS(1), m_start, m_end, 33)
                    d_tv.setText(sb_d)
                except Exception:
                    d_tv.setText(d_text)

                class ChannelTouch(dynamic_proxy(ViewCls.OnTouchListener)):

                    def onTouch(self_ct, v, event):
                        try:
                            act = event.getAction()
                            if act in (0, 1):
                                lay = v.getLayout()
                                if lay:
                                    tx = int(event.getX()) - v.getTotalPaddingLeft() + v.getScrollX()
                                    ty = int(event.getY()) - v.getTotalPaddingTop() + v.getScrollY()
                                    ln = lay.getLineForVertical(ty)
                                    off = lay.getOffsetForHorizontal(ln, float(tx))
                                    if m_start <= off <= m_end:
                                        if act == 1:
                                            _vibrate(v)
                                            try:
                                                sheet.dismiss()
                                            except Exception:
                                                pass
                                            try:
                                                inst_sh = getattr(self, '_current_sheet', None)
                                                if inst_sh:
                                                    inst_sh.dismiss()
                                            except Exception:
                                                pass
                                            br_cls = find_class('org.telegram.messenger.browser.Browser')
                                            mc_cls = find_class('org.telegram.messenger.MessagesController')
                                            uc_cls = find_class('org.telegram.messenger.UserConfig')
                                            opened = False
                                            target_ctx = (v.getContext() if v else None) or (last_frag.getParentActivity() if last_frag else None) or context
                                            if br_cls and target_ctx:
                                                try:
                                                    br_cls.openUrl(target_ctx, 'https://t.me/DefinitelyNotDekma/35')
                                                    opened = True
                                                except Exception:
                                                    pass
                                            if not opened and mc_cls and last_frag:
                                                try:
                                                    acc = getattr(uc_cls, 'selectedAccount', 0) if uc_cls else 0
                                                    mc_cls.getInstance(acc).openByUserName('DefinitelyNotDekma', last_frag, 1)
                                                except Exception:
                                                    pass
                                        return True
                        except Exception:
                            pass
                        finally:
                            del v, event
                        return False

                d_tv.setOnTouchListener(ChannelTouch())
            else:
                d_tv.setText(d_text)
                card_frame.setClickable(True)
                card_frame.setFocusable(True)
                card_frame.setOnLongClickListener(create_copy_listener(f'{title}\n{d_text}'))
            col.addView(d_tv, LayoutHelper.createLinear(-1, -2))
            card_frame.addView(col, LayoutHelper.createLinear(0, -2, 1.0))
            return card_frame

        def create_peek_card(payloads: List[Dict[str, Any]], on_click):
            if not payloads:
                return None
            card = _mark_card(LinearLayoutClass(context))
            card.setOrientation(LinearLayoutClass.HORIZONTAL)
            card.setGravity(Gravity.CENTER_VERTICAL)
            r_lg = float(dp(M3_SHAPE['lg']))
            p_bg = pal['surface_container']
            cdrw = make_m3_surface_drawable(p_bg, [r_lg] * 8, with_alpha(pal['primary'], 36), dp(1), with_alpha(pal['primary'], 55))
            if cdrw:
                card.setBackground(cdrw)
            card.setPadding(dp(14), dp(14), dp(14), dp(14))
            card.setClickable(True)
            card.setFocusable(True)
            attach_m3_spring(card, None, 16, 10, AndroidUtilitiesClass)

            class PeekClick(dynamic_proxy(ViewCls.OnClickListener)):

                def onClick(self_p, v):
                    try:
                        _vibrate(v)
                        on_click()
                    finally:
                        del v

            card.setOnClickListener(PeekClick())
            ic_box = FrameLayout(context)
            ic_bg = GradientDrawable()
            ic_bg.setShape(GradientDrawable.OVAL)
            self._set_drawable_color(ic_bg, with_alpha(pal['primary'], 32))
            ic_box.setBackground(ic_bg)
            iv = ImageView(context)
            self._apply_icon_to_view(iv, 'code', pal['primary'], size_dp=18, context=context)
            ic_box.addView(iv, LayoutHelper.createFrame(18, 18, Gravity.CENTER))
            card.addView(ic_box, LayoutHelper.createLinear(38, 38, Gravity.CENTER_VERTICAL, 0, 0, 12, 0))

            col = LinearLayoutClass(context)
            col.setOrientation(LinearLayoutClass.VERTICAL)
            t1 = TextView(context)
            t1.setText(_tr('rs_unpacked_code_inspector'))
            apply_m3_type(t1, 'title_small', on_surface, AndroidUtilitiesClass)
            col.addView(t1, LayoutHelper.createLinear(-1, -2))
            sub_cnt = len(payloads)
            sub_threats = sum((len(p.get('threats', [])) for p in payloads))
            verb = _tr('rs_unpacked_one') if abs(sub_cnt) % 10 == 1 and abs(sub_cnt) % 100 != 11 else _tr('rs_unpacked_many')
            t2 = TextView(context)
            t2.setText(_tr('rs_unpacked', p0=verb, p1=_plural_layers(sub_cnt), p2=_plural_threats(sub_threats)))
            apply_m3_type(t2, 'body_small', on_surface_var, AndroidUtilitiesClass)
            col.addView(t2, LayoutHelper.createLinear(-1, -2, 0, 0, 2, 0, 0))
            card.addView(col, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL, 0, 0, 8, 0))

            arr = ImageView(context)
            self._apply_icon_to_view(arr, 'chevron_right', pal['primary'], size_dp=18, context=context)
            card.addView(arr, LayoutHelper.createLinear(20, 20, Gravity.CENTER_VERTICAL))
            return card

        def create_segmented_section(title: str, items: List[Any], role: str, icon_name: str, collapsible: bool=True, initially_collapsed: bool=False, badge_text: str='', key_value_mode: bool=False):
            ac = pal[role]
            ct = pal[f'{role}_container']
            on_ct = pal[f'on_{role}_container']
            sec = _mark_card(LinearLayoutClass(context))
            sec.setOrientation(LinearLayoutClass.VERTICAL)
            sec.setClipChildren(False)
            sec.setClipToPadding(False)

            dp16 = float(dp(M3_SHAPE['lg']))
            dp4 = float(dp(M3_SHAPE['xs']))
            total_n = len(items)
            hdr_exp_rad = [dp16, dp16, dp16, dp16, dp4, dp4, dp4, dp4] if total_n > 0 else [dp16] * 8
            hdr_col_rad = [dp16] * 8
            init_rad = hdr_col_rad if (collapsible and initially_collapsed) else hdr_exp_rad
            hdr_bg_col = m3_mix(pal['surface_high'], ct, 0.16 if is_dark else 0.22) if role == 'error' else pal['surface_high']

            hdr = LinearLayoutClass(context)
            hdr.setOrientation(LinearLayoutClass.HORIZONTAL)
            hdr.setGravity(Gravity.CENTER_VERTICAL)
            hdr.setMinimumHeight(dp(50))
            hdr_gd = GradientDrawable()
            hdr_gd.setCornerRadii(init_rad)
            hdr_gd.setColor(as_java_color(hdr_bg_col))
            hdr_bg = _wrap_m3_ripple(hdr_gd, hdr_bg_col, init_rad, with_alpha(ac, 36) if collapsible else 0)
            if hdr_bg:
                hdr.setBackground(hdr_bg)
            hdr.setPadding(dp(14), dp(12), dp(14), dp(12))

            h_ic_box = FrameLayout(context)
            h_ic_bg = GradientDrawable()
            h_ic_bg.setCornerRadius(float(dp(9)))
            self._set_drawable_color(h_ic_bg, with_alpha(ac, 38 if is_dark else 26))
            h_ic_box.setBackground(h_ic_bg)
            h_iv = ImageView(context)
            self._apply_icon_to_view(h_iv, icon_name, ac, size_dp=16, context=context)
            h_ic_box.addView(h_iv, LayoutHelper.createFrame(16, 16, Gravity.CENTER))
            hdr.addView(h_ic_box, LayoutHelper.createLinear(28, 28, Gravity.CENTER_VERTICAL, 0, 0, 12, 0))

            h_tv = TextView(context)
            h_tv.setText(title)
            apply_m3_type(h_tv, 'title_small', on_surface, AndroidUtilitiesClass)
            hdr.addView(h_tv, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL, 0, 0, 8, 0))

            if badge_text:
                b_pill = FrameLayout(context)
                bp_bg = GradientDrawable()
                bp_bg.setCornerRadius(float(dp(M3_SHAPE['full'])))
                self._set_drawable_color(bp_bg, with_alpha(pal['error_container'] if role == 'error' else ct, 210))
                b_pill.setBackground(bp_bg)
                b_pill.setPadding(dp(8), dp(3), dp(8), dp(3))
                bp_tv = TextView(context)
                bp_tv.setText(badge_text)
                apply_m3_type(bp_tv, 'label_small', pal['on_error_container'] if role == 'error' else on_ct, AndroidUtilitiesClass)
                b_pill.addView(bp_tv, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
                hdr.addView(b_pill, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 0, 0, 8, 0))

            list_wrap = LinearLayoutClass(context)
            list_wrap.setOrientation(LinearLayoutClass.VERTICAL)
            list_wrap.setPadding(0, dp(2), 0, 0)

            if collapsible:
                chev = ImageView(context)
                self._apply_icon_to_view(chev, 'chevron_down', on_surface_var, size_dp=18, context=context)
                if not initially_collapsed:
                    chev.setRotation(180.0)
                hdr.addView(chev, LayoutHelper.createLinear(22, 22, Gravity.CENTER_VERTICAL))
                exp = [not initially_collapsed]
                anim_ref = [None]
                if initially_collapsed:
                    list_wrap.setVisibility(ViewCls.GONE)

                class SecHdrClick(dynamic_proxy(ViewCls.OnClickListener)):

                    def onClick(self_h, v):
                        try:
                            _vibrate(v)
                            exp[0] = not exp[0]
                            expanding = exp[0]
                            rad_target = hdr_exp_rad if expanding else hdr_col_rad
                            hdr_gd.setCornerRadii(rad_target)
                            if hdr_bg is not hdr_gd and hasattr(hdr_bg, 'getDrawable'):
                                try:
                                    d_cnt = hdr_bg.getNumberOfLayers() if hasattr(hdr_bg, 'getNumberOfLayers') else 0
                                    for li in range(d_cnt):
                                        lyr = hdr_bg.getDrawable(li)
                                        if lyr is not None and hasattr(lyr, 'setCornerRadii'):
                                            lyr.setCornerRadii(rad_target)
                                except Exception:
                                    pass
                            if hasattr(hdr, 'invalidateOutline'):
                                hdr.invalidateOutline()
                            if anim_ref[0]:
                                try:
                                    anim_ref[0].cancel()
                                except Exception:
                                    pass
                            PathInterpolator = find_class('android.view.animation.PathInterpolator')
                            VA = find_class('android.animation.ValueAnimator')
                            interp = PathInterpolator(0.05, 0.7, 0.1, 1.0) if PathInterpolator else None
                            if hasattr(chev, 'animate'):
                                ca = chev.animate().rotation(180.0 if expanding else 0.0).setDuration(240)
                                if interp:
                                    ca.setInterpolator(interp)
                                ca.start()
                            else:
                                chev.setRotation(180.0 if expanding else 0.0)
                            if expanding:
                                list_wrap.setVisibility(ViewCls.VISIBLE)
                                list_wrap.setAlpha(0.0)
                                w = max(dp(280), sec.getWidth())
                                MS = find_class('android.view.View$MeasureSpec')
                                list_wrap.measure(MS.makeMeasureSpec(w, MS.EXACTLY), MS.makeMeasureSpec(0, MS.UNSPECIFIED))
                                s_h, e_h = 0, max(dp(64), list_wrap.getMeasuredHeight())
                            else:
                                s_h = list_wrap.getHeight() or list_wrap.getMeasuredHeight()
                                e_h = 0
                            if VA:
                                va = VA.ofFloat([0.0, 1.0])
                                va.setDuration(240)
                                if interp:
                                    va.setInterpolator(interp)

                                class ExpU(dynamic_proxy(find_class('android.animation.ValueAnimator$AnimatorUpdateListener'))):

                                    def onAnimationUpdate(self_u, *args):
                                        try:
                                            ao = args[0] if args else None
                                            if ao:
                                                fr = float(ao.getAnimatedValue())
                                                lp = list_wrap.getLayoutParams()
                                                if lp:
                                                    lp.height = max(0, int(s_h + (e_h - s_h) * fr))
                                                    list_wrap.setLayoutParams(lp)
                                                list_wrap.setAlpha(fr if expanding else 1.0 - fr)
                                        except Exception:
                                            pass

                                class ExpEnd(dynamic_proxy(find_class('android.animation.Animator$AnimatorListener'))):

                                    def onAnimationEnd(self_e, *args):
                                        try:
                                            if not expanding:
                                                list_wrap.setVisibility(ViewCls.GONE)
                                            lp = list_wrap.getLayoutParams()
                                            if lp:
                                                lp.height = -2
                                                list_wrap.setLayoutParams(lp)
                                            list_wrap.setAlpha(1.0)
                                        except Exception:
                                            pass

                                    def onAnimationStart(self_e, *args):
                                        pass

                                    def onAnimationCancel(self_e, *args):
                                        pass

                                    def onAnimationRepeat(self_e, *args):
                                        pass

                                va.addUpdateListener(ExpU())
                                va.addListener(ExpEnd())
                                anim_ref[0] = va
                                va.start()
                            else:
                                list_wrap.setVisibility(ViewCls.VISIBLE if expanding else ViewCls.GONE)
                        except Exception:
                            list_wrap.setVisibility(ViewCls.VISIBLE if exp[0] else ViewCls.GONE)
                        finally:
                            del v

                hdr.setClickable(True)
                hdr.setFocusable(True)
                hdr.setOnClickListener(SecHdrClick())
            sec.addView(hdr, LayoutHelper.createLinear(-1, -2))

            total_n = len(items)
            row_base_col = m3_mix(pal['surface_container'], ct, 0.12 if is_dark else 0.18) if (role == 'error' and not key_value_mode) else pal['surface_container']
            for idx, item in enumerate(items):
                br_val = dp16 if idx == total_n - 1 else dp4
                radii = [dp4, dp4, dp4, dp4, br_val, br_val, br_val, br_val]
                row = LinearLayoutClass(context)
                row.setOrientation(LinearLayoutClass.HORIZONTAL)
                row.setGravity(Gravity.CENTER_VERTICAL if key_value_mode else Gravity.TOP)
                rbg = make_m3_surface_drawable(row_base_col, radii, with_alpha(ac, 36))
                if rbg:
                    row.setBackground(rbg)
                row.setPadding(dp(14), dp(11) if key_value_mode else dp(13), dp(14), dp(11) if key_value_mode else dp(13))
                row.setClickable(True)
                row.setFocusable(True)
                if key_value_mode:
                    txt = str(item).strip()
                    if ':' in txt:
                        k_part, v_part = txt.split(':', 1)
                        k_part = k_part.strip()
                        v_part = v_part.strip()
                    else:
                        k_part, v_part = txt, ''
                    row.setOnLongClickListener(create_copy_listener(txt))
                    k_tv = TextView(context)
                    k_tv.setText(k_part)
                    apply_m3_type(k_tv, 'body_small', on_surface_var, AndroidUtilitiesClass)
                    row.addView(k_tv, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 0, 0, 12, 0))
                    v_tv = TextView(context)
                    v_tv.setText(v_part)
                    v_tv.setGravity(Gravity.RIGHT)
                    apply_m3_type(v_tv, 'label_large', on_surface, AndroidUtilitiesClass)
                    row.addView(v_tv, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL))
                else:
                    if isinstance(item, dict):
                        it_t = str(item.get('title', '')).lstrip('•').strip()
                        it_d = str(item.get('detail', '')).strip()
                        it_r = str(item.get('rule', '')).strip()
                    elif isinstance(item, str):
                        pts = item.split('\n', 1)
                        it_t = pts[0].lstrip('•').strip()
                        it_d = pts[1].strip() if len(pts) > 1 else ''
                        it_r = ''
                    else:
                        it_t, it_d, it_r = str(item).lstrip('•').strip(), '', ''
                    df_m = re.search(r'\s*\[df:([^\]]+)\]', it_t)
                    if df_m:
                        it_t = re.sub(r'\s*\[df:[^\]]+\]', '', it_t).replace('  ', ' ').strip()
                        df_hint = df_m.group(1).replace('->', ' -> ').strip()
                        if not it_d:
                            it_d = df_hint
                    copy_s = f'{it_t} [{it_r}]\n{it_d}' if it_r and it_d else it_t + (f'\n{it_d}' if it_d else '')
                    row.setOnLongClickListener(create_copy_listener(copy_s))
                    lead_box = FrameLayout(context)
                    lead_bg = GradientDrawable()
                    lead_bg.setShape(GradientDrawable.OVAL)
                    self._set_drawable_color(lead_bg, with_alpha(ac, 30 if is_dark else 22))
                    lead_box.setBackground(lead_bg)
                    lead_iv = ImageView(context)
                    self._apply_icon_to_view(lead_iv, icon_name, ac, size_dp=14, context=context)
                    lead_box.addView(lead_iv, LayoutHelper.createFrame(14, 14, Gravity.CENTER))
                    row.addView(lead_box, LayoutHelper.createLinear(28, 28, Gravity.TOP, 0, 1, 12, 0))
                    tc = LinearLayoutClass(context)
                    tc.setOrientation(LinearLayoutClass.VERTICAL)
                    t_tv = TextView(context)
                    t_tv.setText(it_t)
                    apply_m3_type(t_tv, 'title_small', on_surface, AndroidUtilitiesClass)
                    tc.addView(t_tv, LayoutHelper.createLinear(-1, -2))
                    if it_d:
                        d_tv = TextView(context)
                        d_tv.setText(it_d)
                        apply_m3_type(d_tv, 'body_small', on_surface_var, AndroidUtilitiesClass)
                        try:
                            d_tv.setLineSpacing(dp(1), 1.15)
                        except Exception:
                            pass
                        tc.addView(d_tv, LayoutHelper.createLinear(-1, -2, 0, 0, 3, 0, 0))
                    row.addView(tc, LayoutHelper.createLinear(0, -2, 1.0))
                list_wrap.addView(row, LayoutHelper.createLinear(-1, -2, 0, 0, 2 if idx > 0 else 0, 0, 0))

            sec.addView(list_wrap, LayoutHelper.createLinear(-1, -2))
            return sec

        def _build_sector_style(c_lvl, uv_flag):
            if c_lvl == 'CRITICAL':
                return m3_mix(pal['surface_high'], pal['error'], 0.34 if is_dark else 0.24), pal['error'], pal['error'], 'critical'
            if c_lvl == 'OBFUSCATED':
                return m3_mix(pal['surface_high'], pal['tertiary'], 0.30 if is_dark else 0.22), pal['tertiary'], pal['tertiary'], 'code'
            if c_lvl == 'WARNING':
                return m3_mix(pal['surface_high'], pal['warning'], 0.28 if is_dark else 0.20), pal['warning'], pal['warning'], 'warning'
            if c_lvl == 'ASSET':
                return m3_mix(pal['surface_high'], pal['info'], 0.28 if is_dark else 0.20), pal['info'], pal['info'], 'folder'
            if c_lvl == 'CODE' and not uv_flag:
                return m3_mix(pal['surface_high'], pal['success_container'], 0.30 if is_dark else 0.42), with_alpha(on_surface, 170), pal['success'], ''
            return pal['surface_highest'], with_alpha(on_surface_var, 115), pal['outline_variant'], ''

        def _populate_heatmap_card(card, hm_data):
            card.removeAllViews()
            hm_unverified = hm_data['unverified']
            hm_code_label = hm_data['code_label']
            is_elyx_map = hm_data['is_elyx_map']
            cat_counts = hm_data['cat_counts']
            num_cells = hm_data['num_cells']
            cols = hm_data['cols']
            rows = hm_data['rows']
            style_cache = {}
            sectors_info = []
            for s in hm_data['sectors']:
                lvl = s['lvl']
                st = style_cache.get(lvl)
                if st is None:
                    st = _build_sector_style(lvl, hm_unverified)
                    style_cache[lvl] = st
                c_col, c_fg, c_sc, ic_name = st
                sectors_info.append({
                    'idx': s['idx'],
                    'title': s['title'],
                    'meta': s['meta'],
                    'lvl': lvl,
                    'col': c_col,
                    'fg': c_fg,
                    'sc': c_sc,
                    'icon': ic_name,
                    'titles': s['titles'],
                    'se': s['se'],
                    'assets': s['assets'],
                })

            hdr = LinearLayoutClass(context)
            hdr.setOrientation(LinearLayoutClass.HORIZONTAL)
            hdr.setGravity(Gravity.CENTER_VERTICAL)
            t_v = TextView(context)
            t_v.setText(hm_data['hdr_title'])
            apply_m3_type(t_v, 'title_medium', on_surface, AndroidUtilitiesClass)
            hdr.addView(t_v, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL))
            lines_tv = TextView(context)
            lines_tv.setText(hm_data['hdr_count'])
            apply_m3_type(lines_tv, 'label_small', on_surface_var, AndroidUtilitiesClass, tabular=True)
            hdr.addView(lines_tv, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL))
            card.addView(hdr, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 10))

            xray_bar = LinearLayoutClass(context)
            xray_bar.setOrientation(LinearLayoutClass.HORIZONTAL)
            seg_drawables = {}
            seg_r = float(dp(3))
            for s_inf in sectors_info:
                col_k = s_inf['col']
                base_sbg = seg_drawables.get(col_k)
                if base_sbg is None:
                    base_sbg = GradientDrawable()
                    base_sbg.setCornerRadius(seg_r)
                    self._set_drawable_color(base_sbg, col_k)
                    seg_drawables[col_k] = base_sbg
                    sbg = base_sbg
                else:
                    cs = base_sbg.getConstantState() if hasattr(base_sbg, 'getConstantState') else None
                    sbg = cs.newDrawable() if cs is not None else GradientDrawable()
                    if cs is None:
                        sbg.setCornerRadius(seg_r)
                        self._set_drawable_color(sbg, col_k)
                seg = ViewCls(context)
                seg.setBackground(sbg)
                xray_bar.addView(seg, LayoutHelper.createLinear(0, 6, 1.0, 0, 0, 2 if s_inf['idx'] < num_cells - 1 else 0, 0))
            card.addView(xray_bar, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 10))

            cat_meta = [
                ('CRITICAL', _tr('rs_critical_2'), pal['error']),
                ('OBFUSCATED', _tr('rs_obfuscated'), pal['tertiary']),
                ('WARNING', _tr('rs_warnings'), pal['warning']),
                ('ASSET', _tr('rs_dex_native'), pal['info']),
                ('CODE', hm_code_label, pal['outline'] if hm_unverified else pal['success']),
                ('META', _tr('rs_meta'), pal['outline']),
            ]
            shown_cats = [(k, lbl, lc) for k, lbl, lc in cat_meta if cat_counts[k] > 0]
            if shown_cats:
                leg_chips = []
                r_full = float(dp(M3_SHAPE['full']))
                for c_k, c_lbl, c_col in shown_cats:
                    lchip = FrameLayout(context)
                    lc_bg = GradientDrawable()
                    lc_bg.setCornerRadius(r_full)
                    self._set_drawable_color(lc_bg, with_alpha(c_col, 30 if is_dark else 24))
                    lchip.setBackground(lc_bg)
                    lchip.setPadding(dp(8), dp(3), dp(8), dp(3))
                    ltv = TextView(context)
                    c_txt = f"{c_lbl}: {cat_counts[c_k]}"
                    ltv.setText(c_txt)
                    apply_m3_type(ltv, 'label_small', c_col if c_k != 'META' else on_surface_var, AndroidUtilitiesClass, tabular=True)
                    lchip.addView(ltv, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
                    leg_chips.append((lchip, c_txt))
                card.addView(_pack_chips_rows(leg_chips, 6, 6), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 10))

            grid = LinearLayoutClass(context)
            grid.setOrientation(LinearLayoutClass.VERTICAL)
            grid.setClipChildren(False)
            grid.setClipToPadding(False)
            grid.setPadding(dp(2), dp(2), dp(2), dp(2))

            dbox = LinearLayoutClass(context)
            dbox.setOrientation(LinearLayoutClass.VERTICAL)
            dbox.setPadding(dp(14), dp(12), dp(14), dp(12))
            r_md = float(dp(M3_SHAPE['md']))
            dbg = GradientDrawable()
            dbg.setCornerRadius(r_md)
            self._set_drawable_color(dbg, pal['surface_high'])
            dbox.setBackground(dbg)
            dtop = LinearLayoutClass(context)
            dtop.setOrientation(LinearLayoutClass.HORIZONTAL)
            dtop.setGravity(Gravity.CENTER_VERTICAL)
            title_tv = TextView(context)
            apply_m3_type(title_tv, 'title_small', on_surface, AndroidUtilitiesClass, tabular=True)
            dtop.addView(title_tv, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL, 0, 0, 8, 0))
            type_pill = FrameLayout(context)
            tp_bg = GradientDrawable()
            tp_bg.setCornerRadius(float(dp(M3_SHAPE['full'])))
            type_pill.setBackground(tp_bg)
            type_pill.setPadding(dp(8), dp(2), dp(8), dp(2))
            tp_tv = TextView(context)
            apply_m3_type(tp_tv, 'label_small', on_surface, AndroidUtilitiesClass)
            type_pill.addView(tp_tv, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
            dtop.addView(type_pill, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL))
            dbox.addView(dtop, LayoutHelper.createLinear(-1, -2))
            meta_tv = TextView(context)
            apply_m3_type(meta_tv, 'label_small', on_surface_var, AndroidUtilitiesClass, tabular=True)
            dbox.addView(meta_tv, LayoutHelper.createLinear(-1, -2, 0, 0, 3, 0, 0))
            sub_tv = TextView(context)
            apply_m3_type(sub_tv, 'body_small', with_alpha(on_surface, 225), AndroidUtilitiesClass)
            try:
                sub_tv.setLineSpacing(dp(2), 1.15)
            except Exception:
                pass
            dbox.addView(sub_tv, LayoutHelper.createLinear(-1, -2, 0, 0, 6, 0, 0))

            sel = {'v': None, 'bg': None, 'col': 0, 'sc': 0}
            lvl_names = {
                'CRITICAL': _tr('rs_critical'),
                'OBFUSCATED': _tr('rs_obfuscated'),
                'WARNING': _tr('rs_warning'),
                'ASSET': _tr('rs_dex_native'),
                'CODE': hm_code_label,
                'META': _tr('rs_meta'),
            }
            overshoot_cls = find_class('android.view.animation.OvershootInterpolator')
            cell_refs = []

            def _select_sector(c_inf, animate_pop: bool=True):
                c_view, c_bg = cell_refs[c_inf['idx']]
                if sel['v'] == c_view:
                    return
                if sel['bg'] is not None and sel['v'] is not None:
                    pv, pbg = sel['v'], sel['bg']
                    pbg.setCornerRadius(float(dp(10)))
                    self._set_drawable_color(pbg, sel['col'])
                    self._set_drawable_stroke(pbg, dp(1), with_alpha(sel['sc'], 52))
                    if animate_pop and hasattr(pv, 'animate'):
                        pv.animate().cancel()
                        pv.animate().setStartDelay(0).scaleX(1.0).scaleY(1.0).setDuration(160).start()
                    if hasattr(pv, 'setTranslationZ'):
                        pv.setTranslationZ(0.0)
                sel['v'], sel['bg'], sel['col'], sel['sc'] = c_view, c_bg, c_inf['col'], c_inf['sc']
                c_bg.setCornerRadius(float(dp(12)))
                self._set_drawable_color(c_bg, c_inf['col'])
                self._set_drawable_stroke(c_bg, dp(2), on_surface)
                if animate_pop and hasattr(c_view, 'animate'):
                    c_view.animate().cancel()
                    ca = c_view.animate().setStartDelay(0).scaleX(1.07).scaleY(1.07).setDuration(200)
                    if overshoot_cls:
                        ca.setInterpolator(overshoot_cls(1.8))
                    ca.start()
                if hasattr(c_view, 'setTranslationZ'):
                    c_view.setTranslationZ(float(dp(3)))
                title_tv.setText(c_inf['title'])
                self._set_drawable_color(tp_bg, with_alpha(c_inf['sc'], 38 if is_dark else 26))
                self._set_text_color(tp_tv, c_inf['sc'] if c_inf['lvl'] != 'META' else on_surface_var)
                tp_tv.setText(lvl_names.get(c_inf['lvl'], c_inf['lvl']))
                meta_parts = [c_inf['meta']] if c_inf['meta'] else []
                sec_se = float(c_inf.get('se', 0.0) or 0.0)
                if sec_se > 0.0:
                    if sec_se >= 5.5:
                        se_txt = _tr('rs_clarity_obfuscated')
                    elif sec_se >= 5.38:
                        se_txt = _tr('rs_clarity_complex')
                    else:
                        se_txt = _tr('rs_clarity_normal')
                    meta_parts.append(se_txt)
                if not is_elyx_map and c_inf['assets'] > 0:
                    meta_parts.append(f"DEX/BIN: {c_inf['assets']} {_tr('rs_ln')}")
                meta_tv.setText('   '.join(meta_parts))
                sub_tv.setText('\n'.join(c_inf['titles']))

            class CellClick(dynamic_proxy(ViewCls.OnClickListener)):

                def __init__(self_c, _inf):
                    super().__init__()
                    self_c._inf = _inf

                def onClick(self_c, v):
                    try:
                        _vibrate(v)
                        _select_sector(self_c._inf, animate_pop=True)
                    except Exception:
                        pass
                    finally:
                        del v

            for r_idx in range(rows):
                rl = LinearLayoutClass(context)
                rl.setOrientation(LinearLayoutClass.HORIZONTAL)
                rl.setClipChildren(False)
                rl.setClipToPadding(False)
                for c_col_idx in range(cols):
                    idx = r_idx * cols + c_col_idx
                    mr = dp(5) if c_col_idx < cols - 1 else 0
                    mb = dp(5) if r_idx < rows - 1 else 0
                    if idx >= num_cells:
                        rl.addView(ViewCls(context), LayoutHelper.createLinear(0, 34, 1.0, 0, 0, mr, mb))
                        continue
                    s_inf = sectors_info[idx]
                    cv = FrameLayout(context)
                    cbg = GradientDrawable()
                    cbg.setCornerRadius(float(dp(10)))
                    self._set_drawable_color(cbg, s_inf['col'])
                    self._set_drawable_stroke(cbg, dp(1), with_alpha(s_inf['sc'], 52))
                    cv.setBackground(cbg)
                    cv.setClickable(True)
                    cv.setFocusable(True)
                    if s_inf['icon'] and ImageView:
                        civ = ImageView(context)
                        self._apply_icon_to_view(civ, s_inf['icon'], s_inf['fg'], size_dp=15, context=context)
                        cv.addView(civ, LayoutHelper.createFrame(15, 15, Gravity.CENTER))
                    else:
                        ctv = TextView(context)
                        ctv.setText(str(idx + 1))
                        ctv.setSingleLine(True)
                        ctv.setGravity(Gravity.CENTER)
                        apply_m3_type(ctv, 'label_small', s_inf['fg'], AndroidUtilitiesClass, tabular=True)
                        cv.addView(ctv, LayoutHelper.createFrame(-1, -1, Gravity.CENTER))
                    cell_refs.append((cv, cbg))
                    cv.setOnClickListener(CellClick(s_inf))
                    rl.addView(cv, LayoutHelper.createLinear(0, 34, 1.0, 0, 0, mr, mb))
                grid.addView(rl, LayoutHelper.createLinear(-1, -2))
            prio_order = {'CRITICAL': 0, 'OBFUSCATED': 1, 'WARNING': 2, 'ASSET': 3, 'CODE': 4, 'META': 5}
            best_inf = min(sectors_info, key=lambda s: (prio_order.get(s['lvl'], 9), s['idx']))
            _select_sector(best_inf, animate_pop=False)
            card.addView(grid, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 10))
            card.addView(dbox, LayoutHelper.createLinear(-1, -2))

        hm_deferred = [None]

        def create_heatmap_card():
            card = _mark_card(LinearLayoutClass(context))
            card.setOrientation(LinearLayoutClass.VERTICAL)
            card.setClipChildren(False)
            card.setClipToPadding(False)
            r_lg = float(dp(M3_SHAPE['lg']))
            cbg = make_m3_surface_drawable(pal['surface_container'], [r_lg] * 8)
            if cbg:
                card.setBackground(cbg)
            card.setPadding(dp(16), dp(14), dp(16), dp(14))
            card.setMinimumHeight(dp(190))
            if heatmap_data is not None:
                hm_deferred[0] = (card, heatmap_data)
            else:
                ph = TextView(context)
                ph.setText(_tr('rs_code_sector_map'))
                apply_m3_type(ph, 'title_medium', on_surface, AndroidUtilitiesClass)
                card.addView(ph, LayoutHelper.createLinear(-1, -2))

                def _bg_hm():
                    try:
                        hm = prepare_heatmap_data(reports, ai_stats, file_path)
                    except Exception:
                        return

                    def _apply_hm():
                        try:
                            if hasattr(sheet, 'isShowing') and not sheet.isShowing():
                                return
                            _populate_heatmap_card(card, hm)
                        except Exception:
                            pass
                    _post_ui_next(_apply_hm)
                threading.Thread(target=_bg_hm, daemon=True).start()
            return card

        if is_self_scan:
            scroll_layout.addView(create_tonal_note_card(_tr('rs_pluginguard_self_scan'), _tr('rs_pluginguard_contains_built_in_malwar'), 'info', 'info'), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        unpacked_list = list(ai_stats.get('unpacked_payloads', []) or [])
        if unpacked_list:
            unpacked_list.sort(key=lambda p: sum((1 for t in p.get('threats', []) if t.get('level') == 'CRITICAL')), reverse=True)

            def on_peek_click():
                self._show_payload_viewer(context, unpacked_list, ThemeClass, resources_provider)

            pk = create_peek_card(unpacked_list, on_peek_click)
            if pk:
                scroll_layout.addView(pk, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        if has_native_so:
            scroll_layout.addView(create_tonal_note_card(_tr('rs_warning_native_code_so'), _tr('rs_plugin_uses_binary_ctypes_so'), 'warning', 'warning', muted_surface=False), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        intent = ai_stats.get('intent', {}) if isinstance(ai_stats, dict) else {}
        chains = intent.get('chains', []) if isinstance(intent, dict) else []
        ctx_label = intent.get('context_label', '') if isinstance(intent, dict) else ''
        if chains:
            chain_items = [({'title': f"{c.get('title', '')} ({_tr('cache_line')} {c.get('line', 0)})", 'detail': c.get('detail', ''), 'rule': 'TAINT_CHAIN', 'raw_detail': ''} if isinstance(c, dict) else {'title': str(c), 'detail': '', 'rule': 'TAINT_CHAIN', 'raw_detail': ''}) for c in chains]
            scroll_layout.addView(create_segmented_section(f"{_tr('rs_behavioral_chains')} ({len(chain_items)})", chain_items, 'error', 'critical', collapsible=True, initially_collapsed=False, badge_text=ctx_label or _tr('rs_threat')), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        if crit_items:
            scroll_layout.addView(create_segmented_section(f"{_tr('rs_critical_threats_2')} ({len(crit_items)})", crit_items, 'error', 'critical', collapsible=True, initially_collapsed=False), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        if warn_items:
            has_dex_dyn = any((str(r.get('rule', '')).upper() in ('DEX_DYNAMIC_LOADING', 'DYNAMIC_IN_MEMORY_DEX_LOADER') for r in warning_reports))
            is_imp_warn = has_native_so or has_dex_dyn
            warn_badge = _tr('rs_important') if is_imp_warn else ''
            scroll_layout.addView(create_segmented_section(f"{_tr('rs_warnings_3')} ({len(warn_items)})", warn_items, 'warning', 'warning', collapsible=True, initially_collapsed=not is_imp_warn, badge_text=warn_badge), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        if ai_stats.get('dex_found'):
            dex_ok = ai_stats.get('dex_decompiled', False)
            dex_classes_n = ai_stats.get('dex_classes_count', 0)
            dex_methods_n = ai_stats.get('dex_methods_count', 0)
            dex_size_kb = round(ai_stats.get('dex_size', 0) / 1024.0, 1)
            if dex_ok:
                d_desc = _tr('rs_embedded_dex_module_found_kb', p0=dex_size_kb, p1=dex_classes_n, p2=dex_methods_n)
                d_role = 'success' if not any(('DEX' in str(r.get('rule', '')) for r in critical_reports)) else 'warning'
                d_ic = 'code' if d_role == 'success' else 'warning'
            else:
                d_desc = _tr('rs_embedded_dex_bytecode_found_kb', p0=dex_size_kb)
                d_role, d_ic = 'error', 'critical'
            scroll_layout.addView(create_tonal_note_card(_tr('rs_embedded_code_dex'), d_desc, d_role, d_ic, muted_surface=(d_role == 'success')), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        has_static_danger = bool(critical_reports)
        v4_v = str(ai_stats.get('v4_verdict', '') or '').upper()
        if v4_v in ('CLEAN', 'ANOMALY', 'MALICIOUS'):
            has_anomaly = (v4_v != 'CLEAN')
        else:
            has_anomaly = ai_stats.get('scanned_chunks', 0) > 0 and ai_stats.get('avg_similarity', 1.0) < ai_stats.get('threshold', 0.4954)
        obf_layers = ai_stats.get('obfuscation_layers', 0)
        has_obf = has_anomaly or entropy_verdict == 'HIGH' or obf_layers > 0
        if obf_layers > 0:
            obf_str = f"{_tr('rs_detected')} ({_plural_layers(obf_layers)})"
        elif has_obf:
            obf_str = _tr('rs_anomalous_structure')
        elif entropy_verdict == 'ELEVATED':
            obf_str = _tr('rs_elevated_complexity')
        else:
            obf_str = _tr('rs_none')
        if has_static_danger and obf_layers > 0:
            vector_verdict = f"{_tr('rs_malicious_obfuscated_code')} ({_plural_layers(obf_layers)})"
        elif has_static_danger and has_obf:
            vector_verdict = _tr('rs_malicious_obfuscated_code')
        elif has_static_danger:
            vector_verdict = _tr('rs_malicious_code_unobfuscated')
        elif obf_layers > 0:
            vector_verdict = f"{_tr('rs_obfuscation_detected')} ({_plural_code_layers(obf_layers)})"
        elif has_obf:
            vector_verdict = _tr('rs_obfuscation_anomalous_structure')
        elif entropy_verdict == 'ELEVATED':
            vector_verdict = _tr('rs_code_partially_unreadable')
        else:
            vector_verdict = _tr('rs_unobfuscated_code_no_dangerous_calls')
        entropy_val = ai_stats.get('entropy', 0.0)
        entropy_label = {'NORMAL': _tr('rs_normal'), 'ELEVATED': _tr('rs_elevated'), 'HIGH': _tr('rs_obfuscated_2')}.get(entropy_verdict, '—')
        tech_text = [
            f"{_tr('rs_verdict')}: {vector_verdict}",
            f"{_tr('rs_obfuscation')}: {obf_str}",
            f"{_tr('rs_entropy_0_8')}: {entropy_val:.2f} ({entropy_label})",
            f"{_tr('rs_top_5_similarity')}: {ai_stats.get('min_similarity', 0.0):.4f} / {ai_stats.get('avg_similarity', 0.0):.4f} / {ai_stats.get('max_similarity', 0.0):.4f}",
            f"{_tr('rs_detection_threshold')}: {ai_stats.get('threshold', 0.0):.4f} ({ai_stats.get('threshold_diff', '+0.0000')})",
            f"{_tr('rs_scanned_chunks')}: {ai_stats.get('scanned_chunks', 0)} ({ai_stats.get('vectors_count', 0)} {_tr('rs_in_database')})",
        ]
        if partial:
            tech_text = [f"{_tr('rs_verdict')}: {partial_label}", f"ML: {model_label}"]
            if recovery.get('modules'):
                tech_text.append(f"{_tr('rs_partial_modules')}: {recovery['modules']}")
            tech_text.append(f"{_tr('rs_partial_fragments')}: {recovery.get('fragments', 0)}")
        if ai_stats.get('dex_found'):
            dex_status_txt = _tr('rs_decompiled') if ai_stats.get('dex_decompiled') else _tr('rs_decompilation_failed')
            tech_text.append(f"{_tr('rs_dex_module')}: {dex_status_txt} ({round(ai_stats.get('dex_size', 0) / 1024.0, 1)} {_tr('rs_kb')})")

        scroll_layout.addView(create_heatmap_card(), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))
        radar_slot = _mark_card(FrameLayout(context))
        radar_slot.setMinimumHeight(dp(220) if not partial else dp(120))
        scroll_layout.addView(radar_slot, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))
        if getattr(self, '_last_dump_folder_name', None) and self.get_setting('save_debug_dumps', False):
            dump_text = f'Download/PluginGuard_Dumps/{self._last_dump_folder_name}'
            scroll_layout.addView(create_tonal_note_card(_tr('rs_dump'), dump_text, 'info', 'code', muted_surface=True), LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))

        top_bar = LinearLayoutClass(context)
        top_bar.setOrientation(LinearLayoutClass.VERTICAL)
        top_bar.setClickable(True)

        header_box = LinearLayoutClass(context)
        header_box.setOrientation(LinearLayoutClass.VERTICAL)
        header_box.setPadding(dp(16), dp(10), dp(16), dp(10))
        header_bg = make_m3_surface_drawable(sheet_bg, [top_r, top_r, top_r, top_r, 0.0, 0.0, 0.0, 0.0])
        if header_bg:
            header_box.setBackground(header_bg)
        drag_handle = ViewCls(context)
        drag_bg = GradientDrawable()
        drag_bg.setCornerRadius(float(dp(2)))
        self._set_drawable_color(drag_bg, with_alpha(on_surface_var, 110))
        drag_handle.setBackground(drag_bg)
        header_box.addView(drag_handle, LayoutHelper.createLinear(36, 4, Gravity.CENTER_HORIZONTAL, 0, 0, 0, 10))

        top_row = LinearLayoutClass(context)
        top_row.setOrientation(LinearLayoutClass.HORIZONTAL)
        top_row.setGravity(Gravity.CENTER_VERTICAL)

        top_titles = LinearLayoutClass(context)
        top_titles.setOrientation(LinearLayoutClass.VERTICAL)
        top_name_tv = TextView(context)
        top_name_tv.setText(plugin_name_str)
        top_name_tv.setSingleLine(True)
        if TextUtils:
            top_name_tv.setEllipsize(TextUtils.TruncateAt.MIDDLE)
        apply_m3_type(top_name_tv, 'title_medium', on_surface, AndroidUtilitiesClass)
        top_titles.addView(top_name_tv, LayoutHelper.createLinear(-1, -2))

        pills_row = LinearLayoutClass(context)
        pills_row.setOrientation(LinearLayoutClass.HORIZONTAL)
        pills_row.setGravity(Gravity.LEFT | Gravity.CENTER_VERTICAL)

        def _make_meta_pill(txt: str, fg_c: int, brd_c: int):
            p_box = FrameLayout(context)
            p_bg = GradientDrawable()
            p_bg.setCornerRadius(float(dp(M3_SHAPE['full'])))
            self._set_drawable_color(p_bg, pal['surface_high'])
            self._set_drawable_stroke(p_bg, dp(1), brd_c)
            p_box.setBackground(p_bg)
            p_box.setPadding(dp(8), dp(2), dp(8), dp(2))
            p_tv = TextView(context)
            p_tv.setText(txt)
            p_tv.setSingleLine(True)
            apply_m3_type(p_tv, 'label_small', fg_c, AndroidUtilitiesClass, tabular=True)
            p_box.addView(p_tv, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
            return p_box

        pills_row.addView(_make_meta_pill(f'PG v{scanner_ver}', v_accent, with_alpha(v_accent, 75)), LayoutHelper.createLinear(-2, -2, 0, 0, 0, 6, 0))
        pills_row.addView(_make_meta_pill(model_label, on_surface_var, with_alpha(pal['outline_variant'], 125)), LayoutHelper.createLinear(-2, -2))
        top_titles.addView(pills_row, LayoutHelper.createLinear(-1, -2, 0, 0, 5, 0, 0))
        top_row.addView(top_titles, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL, 0, 0, 10, 0))

        copy_btn = FrameLayout(context)
        copy_btn.setClickable(True)
        copy_btn.setFocusable(True)
        copy_btn.setMinimumHeight(dp(42))
        copy_btn.setMinimumWidth(dp(42))
        r_copy = float(dp(21))
        cb_drw = make_m3_surface_drawable(pal['surface_high'], [r_copy] * 8, with_alpha(on_surface, 36), dp(1), with_alpha(pal['outline_variant'], 100))
        if cb_drw:
            copy_btn.setBackground(cb_drw)
        copy_iv = ImageView(context)
        self._apply_icon_to_view(copy_iv, 'copy', on_surface, size_dp=18, context=context)
        copy_btn.addView(copy_iv, LayoutHelper.createFrame(18, 18, Gravity.CENTER))

        def _full_report_str() -> str:
            out = [f'PluginGuard: {verdict_title} ({score}/100) — {plugin_name_str}', f'PG v{scanner_ver} | {model_label}']
            if crit_items:
                out.append(_tr('rs_critical_threats'))
                for ci in crit_items:
                    out.append(f"- {ci.get('title', '')} | {ci.get('detail', '')}")
            if warn_items:
                out.append(_tr('rs_warnings_2'))
                for wi in warn_items:
                    out.append(f"- {wi.get('title', '')} | {wi.get('detail', '')}")
            out.extend(tech_text)
            return '\n'.join(out)

        class CopyAllClick(dynamic_proxy(ViewCls.OnClickListener)):

            def onClick(self_ca, v):
                try:
                    _vibrate(v)
                    AndroidUtilitiesClass.addToClipboard(_full_report_str())
                    BulletinHelper.show_success(_tr('rs_report_copied'))
                except Exception:
                    pass
                finally:
                    del v

        copy_btn.setOnClickListener(CopyAllClick())
        attach_m3_spring(copy_btn, None, 21, 10, AndroidUtilitiesClass)
        top_row.addView(copy_btn, LayoutHelper.createLinear(42, 42, Gravity.CENTER_VERTICAL))
        header_box.addView(top_row, LayoutHelper.createLinear(-1, -2))
        top_bar.addView(header_box, LayoutHelper.createLinear(-1, -2))

        top_fade = ViewCls(context)
        top_scrim = make_m3_scrim_drawable([sheet_bg, with_alpha(sheet_bg, 140), 0])
        if top_scrim:
            top_fade.setBackground(top_scrim)
        top_bar.addView(top_fade, LayoutHelper.createLinear(-1, 12))
        sheet_root.addView(top_bar, LayoutHelper.createFrame(-1, -2, Gravity.TOP, 0, 0, 0, 0))

        bottom_bar = LinearLayoutClass(context)
        bottom_bar.setOrientation(LinearLayoutClass.HORIZONTAL)
        bottom_bar.setGravity(Gravity.CENTER_VERTICAL)
        bottom_bar.setClickable(True)
        bottom_bar.setPadding(dp(16), dp(24), dp(16), dp(18))
        bot_scrim = make_m3_scrim_drawable([0, with_alpha(sheet_bg, 225), sheet_bg, sheet_bg])
        if bot_scrim:
            bottom_bar.setBackground(bot_scrim)

        def dismiss_sheet():
            try:
                if hasattr(sheet, 'dismiss'):
                    sheet.dismiss()
            except Exception:
                pass

        def _make_m3_btn(text: str, bg_c: int, fg_c: int, on_click, r_px: List[float], p_px: Any=10, use_spring_gd: bool=True, stroke_c: int=0):
            bf = FrameLayout(context)
            gd = GradientDrawable()
            gd.setCornerRadii(r_px)
            gd.setColor(as_java_color(bg_c))
            if stroke_c:
                gd.setStroke(dp(1), as_java_color(stroke_c))
            bf.setBackground(_wrap_m3_ripple(gd, bg_c, r_px, with_alpha(fg_c, 42), dp(1) if stroke_c else 0, stroke_c))
            bf.setClickable(True)
            bf.setFocusable(True)
            bf.setMinimumHeight(dp(50))
            bt = TextView(context)
            bt.setText(text)
            bt.setSingleLine(True)
            if TextUtils:
                bt.setEllipsize(TextUtils.TruncateAt.END)
            bt.setPadding(dp(14), 0, dp(14), 0)
            bt.setGravity(Gravity.CENTER)
            apply_m3_type(bt, 'label_large', fg_c, AndroidUtilitiesClass)
            bf.addView(bt, LayoutHelper.createFrame(-1, 50, Gravity.CENTER))

            class BClick(dynamic_proxy(ViewCls.OnClickListener)):

                def onClick(self_b, v):
                    try:
                        _vibrate(v)
                        on_click()
                    except Exception:
                        pass
                    finally:
                        del v

            bf.setOnClickListener(BClick())
            attach_m3_spring(bf, gd if use_spring_gd else None, r_px, p_px, AndroidUtilitiesClass)
            return bf, bt

        r_out = float(dp(25))
        r_in = float(dp(4))
        r_po = float(dp(22))
        r_pi = float(dp(12))
        glass_targets = []
        left_bt_tv = None
        if unpacked_list:
            l_rest = [r_out, r_out, r_in, r_in, r_in, r_in, r_out, r_out]
            l_prs = [r_po, r_po, r_pi, r_pi, r_pi, r_pi, r_po, r_po]
            r_rest = [r_in, r_in, r_out, r_out, r_out, r_out, r_in, r_in]
            r_prs = [r_pi, r_pi, r_po, r_po, r_po, r_po, r_pi, r_pi]
            left_btn, left_bt_tv = _make_m3_btn(_tr('rs_inspector'), pal['primary_container'] if pal.get('is_monet') else pal['surface_high'], pal['on_primary_container'] if pal.get('is_monet') else on_surface, lambda: self._show_payload_viewer(context, unpacked_list, ThemeClass, resources_provider), l_rest, l_prs, use_spring_gd=(not is_liquid_glass_active()), stroke_c=with_alpha(pal['outline_variant'], 110))
            bottom_bar.addView(left_btn, LayoutHelper.createLinear(0, 50, 1.0, Gravity.CENTER_VERTICAL, 0, 0, 2, 0))
            close_btn, _ = _make_m3_btn(_tr('rs_got_it'), v_accent, v_on_accent, dismiss_sheet, r_rest, r_prs)
            bottom_bar.addView(close_btn, LayoutHelper.createLinear(0, 50, 1.0, Gravity.CENTER_VERTICAL, 2, 0, 0, 0))
            glass_targets.append((left_btn, (25, 4, 4, 25)))
        else:
            close_btn, _ = _make_m3_btn(_tr('rs_got_it'), v_accent, v_on_accent, dismiss_sheet, [r_out] * 8, [r_po] * 8)
            bottom_bar.addView(close_btn, LayoutHelper.createLinear(-1, 50, Gravity.CENTER_VERTICAL))

        sheet_root.addView(bottom_bar, LayoutHelper.createFrame(-1, -2, Gravity.BOTTOM, 0, 0, 0, 0))

        used_glass = setup_sheet_liquid_glass(sheet, sheet_root, scroll_view, glass_targets, pal, resources_provider, AndroidUtilitiesClass) if glass_targets else False
        if used_glass and left_bt_tv is not None:
            glass_fg = _theme_color(self, ThemeClass, getattr(ThemeClass, 'key_glass_defaultText', None), on_surface, resources_provider)
            self._set_text_color(left_bt_tv, glass_fg)

        try:
            sheet.setApplyTopPadding(True)
            sheet.setApplyBottomPadding(False)
        except Exception:
            pass
        try:
            sheet.setCanDismissWithSwipe(False)
            sheet.setCanDismissWithTouchOutside(True)
        except Exception:
            pass
        Overshoot = find_class('android.view.animation.OvershootInterpolator')
        anim_cards = []
        n_cards = min(7, scroll_layout.getChildCount())
        for ci in range(n_cards):
            cv = scroll_layout.getChildAt(ci)
            if cv is not None:
                cv.setAlpha(0.0)
                cv.setTranslationY(float(dp(40)))
                cv.setScaleX(0.91)
                cv.setScaleY(0.91)
                anim_cards.append((ci, cv))
        score_pill.setAlpha(0.0)
        score_pill.setScaleX(0.72)
        score_pill.setScaleY(0.72)
        bottom_bar.setAlpha(0.0)
        bottom_bar.setTranslationY(float(dp(52)))
        bottom_bar.setScaleX(0.94)
        bottom_bar.setScaleY(0.94)

        sheet.setCustomView(sheet_root)
        sheet.show()

        def _mount_radar():
            try:
                if hasattr(sheet, 'isShowing') and not sheet.isShowing():
                    return
                rc = None if partial else create_m3_model_radar_card(
                    context, AndroidUtilitiesClass, pal, ai_stats, reports, m_ver, vector_verdict, tech_text,
                    has_static_danger=has_static_danger,
                    icon_fn=lambda iv, ic, col, sz: self._apply_icon_to_view(iv, ic, col, size_dp=sz, context=context)
                )
                if rc is not None:
                    radar_slot.addView(rc, LayoutHelper.createFrame(-1, -2))
                else:
                    radar_slot.addView(create_segmented_section(_tr('rs_audit'), tech_text, 'info', 'audit', collapsible=False, initially_collapsed=False, key_value_mode=True), LayoutHelper.createFrame(-1, -2))
            except Exception:
                pass

        def _mount_hm():
            try:
                if hasattr(sheet, 'isShowing') and not sheet.isShowing():
                    return
                pair = hm_deferred[0]
                if pair is not None:
                    hm_deferred[0] = None
                    _populate_heatmap_card(pair[0], pair[1])
            except Exception:
                pass
            try:
                _post_ui_next(_mount_radar)
            except Exception:
                pass

        try:
            _post_ui_next(_mount_hm)
        except Exception:
            _mount_hm()
        try:
            VA = find_class('android.animation.ValueAnimator')
            AUL = find_class('android.animation.ValueAnimator$AnimatorUpdateListener')
            LinInterp = find_class('android.view.animation.LinearInterpolator')
            if VA and AUL:
                card_interp = Overshoot(1.45) if Overshoot else None
                pill_interp = Overshoot(2.0) if Overshoot else None
                bar_interp = Overshoot(1.35) if Overshoot else None
                c_fn = card_interp.getInterpolation if card_interp and hasattr(card_interp, 'getInterpolation') else (lambda p: p)
                p_fn = pill_interp.getInterpolation if pill_interp and hasattr(pill_interp, 'getInterpolation') else (lambda p: p)
                b_fn = bar_interp.getInterpolation if bar_interp and hasattr(bar_interp, 'getInterpolation') else (lambda p: p)
                d40 = float(dp(40))
                d52 = float(dp(52))
                tot_ms = 1360.0

                def _apply_open_frame(t_ms: float):
                    for ci, cv in anim_cards:
                        pr = max(0.0, min(1.0, (t_ms - (110.0 + ci * 80.0)) / 760.0))
                        e = 1.0 if pr >= 1.0 else (0.0 if pr <= 0.0 else float(c_fn(pr)))
                        cv.setAlpha(1.0 if pr >= 1.0 else min(1.0, pr * 2.2))
                        cv.setTranslationY(0.0 if pr >= 1.0 else d40 * (1.0 - e))
                        sc = 1.0 if pr >= 1.0 else (0.91 + 0.09 * e)
                        cv.setScaleX(sc)
                        cv.setScaleY(sc)
                    pr_p = max(0.0, min(1.0, (t_ms - 260.0) / 720.0))
                    ep = 1.0 if pr_p >= 1.0 else (0.0 if pr_p <= 0.0 else float(p_fn(pr_p)))
                    score_pill.setAlpha(1.0 if pr_p >= 1.0 else min(1.0, pr_p * 2.2))
                    scp = 1.0 if pr_p >= 1.0 else (0.72 + 0.28 * ep)
                    score_pill.setScaleX(scp)
                    score_pill.setScaleY(scp)
                    pr_b = max(0.0, min(1.0, (t_ms - 200.0) / 740.0))
                    eb = 1.0 if pr_b >= 1.0 else (0.0 if pr_b <= 0.0 else float(b_fn(pr_b)))
                    bottom_bar.setAlpha(1.0 if pr_b >= 1.0 else min(1.0, pr_b * 2.2))
                    bottom_bar.setTranslationY(0.0 if pr_b >= 1.0 else d52 * (1.0 - eb))
                    scb = 1.0 if pr_b >= 1.0 else (0.94 + 0.06 * eb)
                    bottom_bar.setScaleX(scb)
                    bottom_bar.setScaleY(scb)

                class OpenCascadeUpd(dynamic_proxy(AUL)):

                    def onAnimationUpdate(self_u, anim):
                        try:
                            av = anim.getAnimatedValue()
                            _apply_open_frame(float(av.floatValue() if hasattr(av, 'floatValue') else av))
                        except Exception:
                            pass
                        finally:
                            del anim

                open_anim = VA.ofFloat([0.0, tot_ms])
                open_anim.setDuration(int(tot_ms))
                if LinInterp:
                    open_anim.setInterpolator(LinInterp())
                open_anim.addUpdateListener(OpenCascadeUpd())
                open_anim.start()
            else:
                for _, cv in anim_cards:
                    cv.setAlpha(1.0)
                    cv.setTranslationY(0.0)
                    cv.setScaleX(1.0)
                    cv.setScaleY(1.0)
                score_pill.setAlpha(1.0)
                score_pill.setScaleX(1.0)
                score_pill.setScaleY(1.0)
                bottom_bar.setAlpha(1.0)
                bottom_bar.setTranslationY(0.0)
                bottom_bar.setScaleX(1.0)
                bottom_bar.setScaleY(1.0)
        except Exception:
            pass
        if has_critical or score < 40:
            try:
                self._schedule_timer(0.2, lambda: _vibrate(sheet_root))
                self._schedule_timer(0.34, lambda: _vibrate(sheet_root))
                self._schedule_timer(0.48, lambda: _vibrate(sheet_root))
            except Exception:
                pass
        elif is_safe:
            try:
                self._schedule_timer(0.2, lambda: _vibrate(sheet_root, haptic_type='confirm'))
            except Exception:
                pass
    except Exception as e:
        self.log(f'[PluginGuard UI ERROR] {e}\n{traceback.format_exc()}')
