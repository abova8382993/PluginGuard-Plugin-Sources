import os
import json
import math
import heapq
import struct
import zipfile
import operator
from functools import lru_cache
from typing import List, Dict, Any, Tuple, Optional

DEFAULT_VECTOR_THRESHOLD = 0.65


class ModelStore:
    _V4_CACHE = {}
    _CACHE_MAX = 4

    @staticmethod
    def stamp(path):
        s = os.stat(path)
        return s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns

    @staticmethod
    def valid_meta(meta):
        from .vec_fe import DIM
        fields = ('total_clean_chunks', 'total_malware_chunks', 'total_clean_plugins', 'total_malware_plugins')
        return (isinstance(meta, dict) and meta.get('model_format') == 4 and meta.get('dim') == DIM
                and meta.get('proj_dim') == 256 and meta.get('quantization') == 'int8_symmetric'
                and isinstance(meta.get('version'), str) and meta['version'].startswith('4.')
                and all(type(meta.get(k)) is int and meta[k] > 0 for k in fields)
                and type(meta.get('threshold')) in (int, float) and 0 < meta['threshold'] <= 1)

    @classmethod
    def metadata(cls, vec_path, meta_path):
        try:
            return cls._metadata(vec_path, cls.stamp(vec_path), meta_path, cls.stamp(meta_path))
        except (OSError, ValueError, TypeError, zipfile.BadZipFile):
            return None

    @classmethod
    @lru_cache(maxsize=4)
    def _metadata(cls, vec_path, vec_stamp, meta_path, meta_stamp):
        if meta_stamp[1] > 4096 or vec_stamp[1] < 1000:
            return None
        with open(meta_path, 'rb') as src:
            meta = json.loads(src.read(4096))
        if not cls.valid_meta(meta):
            return None
        with zipfile.ZipFile(vec_path) as z:
            if not all(name in z.NameToInfo for name in cls._REQUIRED):
                return None
        return meta

    _REQUIRED = ('v4_Wq.npy', 'v4_Z_Cc.npy', 'v4_Z_Cm.npy', 'v4_Z_Pc.npy', 'v4_Z_Pm.npy', 'v4_wc.npy', 'v4_bc.npy', 'v4_wp.npy', 'v4_bp.npy')

    @classmethod
    def clear_cache(cls):
        cls._metadata.cache_clear()
        cls._V4_CACHE.clear()
        try:
            from . import accel
            accel.unload_model()
        except Exception:
            pass

    @classmethod
    def _parse_npy(cls, raw: bytes) -> Tuple[Tuple[int, ...], str, memoryview]:
        header_end = raw.find(b'\n') + 1
        if raw.startswith(b'\x93NUMPY'):
            ver = raw[6]
            hdr_len = struct.unpack('<H', raw[8:10])[0] if ver == 1 else struct.unpack('<I', raw[8:12])[0]
            header_end = (10 if ver == 1 else 12) + hdr_len
        hdr = raw[:header_end].decode('ascii', errors='ignore')
        descr = ''
        d_idx = hdr.find("'descr':")
        if d_idx != -1:
            q1 = hdr.find("'", d_idx + 8)
            q2 = hdr.find("'", q1 + 1)
            if q1 != -1 and q2 != -1:
                descr = hdr[q1 + 1:q2]
        shape: Tuple[int, ...] = ()
        s_idx = hdr.find("'shape':")
        if s_idx != -1:
            p1 = hdr.find('(', s_idx)
            p2 = hdr.find(')', p1)
            if p1 != -1 and p2 != -1:
                parts = [x.strip() for x in hdr[p1 + 1:p2].split(',') if x.strip()]
                shape = tuple(int(x) for x in parts)
        return shape, descr, memoryview(raw)[header_end:]

    @classmethod
    def get_v4_model(cls, vec_path: str, meta_path: str, cache=True) -> Optional[Dict[str, Any]]:
        try:
            cache_key = (vec_path, cls.stamp(vec_path), meta_path, cls.stamp(meta_path))
            cached = cls._V4_CACHE.get(cache_key)
            if cached is not None:
                return cached
            meta = cls._metadata(*cache_key)
            if not meta:
                return None
            with zipfile.ZipFile(vec_path, 'r') as z:
                raws = {n: z.read(n) for n in cls._REQUIRED}
            def _matrix(name):
                shape, dtype, buf = cls._parse_npy(raws.pop(name))
                if len(shape) != 2 or min(shape) <= 0 or dtype != '|i1' or len(buf) != shape[0] * shape[1]:
                    raise ValueError(name)
                return shape, buf.cast('b')

            (proj_d, dim), wq_i8 = _matrix('v4_Wq.npy')
            if dim != meta.get('dim', dim) or proj_d != meta.get('proj_dim', proj_d):
                return None
            wq_t = [tuple(wq_i8[r * dim + c] for r in range(proj_d)) for c in range(dim)]

            def _load_z(name, field):
                (rows, cols), signed = _matrix(name)
                if cols != proj_d or rows != meta.get(field, rows):
                    raise ValueError(name)
                return [signed[i:i + cols] for i in range(0, len(signed), cols)]

            def _load_f(name, expected_len=None):
                sh, descr, mv = cls._parse_npy(raws[name])
                if sh != (expected_len,) or descr not in ('<f2', '<f4', '<f8'):
                    return None
                fmt = {'<f2': 'e', '<f4': 'f', '<f8': 'd'}[descr]
                return struct.unpack(f'<{expected_len}{fmt}', mv)

            wc = _load_f('v4_wc.npy', dim)
            wp = _load_f('v4_wp.npy', dim)
            bc_arr = _load_f('v4_bc.npy', 1)
            bp_arr = _load_f('v4_bp.npy', 1)
            if wc is None or wp is None or bc_arr is None or bp_arr is None:
                return None
            model_obj = {
                'format': 4,
                'dim': dim,
                'proj_dim': proj_d,
                'wq_t': wq_t,
                'z_cc': _load_z('v4_Z_Cc.npy', 'total_clean_chunks'),
                'z_cm': _load_z('v4_Z_Cm.npy', 'total_malware_chunks'),
                'z_pc': _load_z('v4_Z_Pc.npy', 'total_clean_plugins'),
                'z_pm': _load_z('v4_Z_Pm.npy', 'total_malware_plugins'),
                'wc': wc,
                'wp': wp,
                'bc': float(bc_arr[0]),
                'bp': float(bp_arr[0]),
                'meta': meta,
            }
            if not cache:
                return model_obj
            if len(cls._V4_CACHE) >= cls._CACHE_MAX:
                cls._V4_CACHE.pop(next(iter(cls._V4_CACHE)))
            cls._V4_CACHE[cache_key] = model_obj
            return model_obj
        except Exception:
            return None

    @staticmethod
    def eval_v4_python(model: Dict[str, Any], wire: bytes, n_chunks: int) -> Optional[List[float]]:
        if not model or not wire or len(wire) < 4:
            return None
        cnt, wdim = struct.unpack_from('<HH', wire, 0)
        dim = model['dim']
        proj_d = model['proj_dim']
        if cnt <= 0 or cnt > 1024 or wdim != dim:
            return None
        wq_t = model['wq_t']
        wc, wp = model['wc'], model['wp']
        bc, bp = model['bc'], model['bp']
        z_cc, z_cm = model['z_cc'], model['z_cm']
        z_pc, z_pm = model['z_pc'], model['z_pm']
        mul = operator.mul
        out: List[float] = []
        pos = 4
        wlen = len(wire)
        for i in range(cnt):
            if pos + 2 > wlen:
                return None
            nnz = struct.unpack_from('<H', wire, pos)[0]
            pos += 2
            if pos + nnz * 6 > wlen:
                return None
            is_plugin = i >= n_chunks
            w = wp if is_plugin else wc
            lin = bp if is_plugin else bc
            proj = [0.0] * proj_d
            for _ in range(nnz):
                idx, val = struct.unpack_from('<Hf', wire, pos)
                pos += 6
                if idx < dim:
                    lin += w[idx] * val
                    row_t = wq_t[idx]
                    for r in range(proj_d):
                        proj[r] += row_t[r] * val
            sq = sum(p * p for p in proj)
            inv = 1.0 / (math.sqrt(sq) + 1e-6)
            zq = tuple(max(-127, min(127, int(round(p * inv * 127.0)))) for p in proj)
            zc = z_pc if is_plugin else z_cc
            zm = z_pm if is_plugin else z_cm
            if zc:
                top5 = heapq.nlargest(5, (sum(map(mul, zq, row)) for row in zc))
                clean_t5 = sum(top5) / (len(top5) * 16129.0)
            else:
                clean_t5 = 0.0
            if zm:
                mmax = max(sum(map(mul, zq, row)) for row in zm)
                mal_max = mmax / 16129.0
            else:
                mal_max = -1.0
            out.append(float(clean_t5))
            out.append(float(mal_max))
            out.append(float(lin))
        return out

    @staticmethod
    def score_v4(chunks_meta: List[Tuple[str, int, List[str], List[str]]], p_chains: List[str], raw_scores: List[float], m_info: Dict[str, Any]) -> Tuple[float, float, float, float, List[Dict[str, Any]]]:
        n_chunks = len(chunks_meta)
        n_total = len(raw_scores) // 3
        score_ver = int(m_info.get('v4_score_ver', 1))
        lin_floor = float(m_info.get('v4_lin_floor', -1.5)) if score_ver >= 2 else -100.0
        mal_sim_crit = float(m_info.get('v4_mal_sim_crit', 2.0))
        mal_diff_crit = float(m_info.get('v4_mal_diff_crit', 2.0))
        susp_sim_crit = float(m_info.get('v4_susp_sim_crit', 2.0))
        susp_diff_crit = float(m_info.get('v4_susp_diff_crit', 2.0))
        c_cleans = []
        c_mets = []
        c_lins = []
        best_idx = 0
        best_score = -1e9
        dual_mal_hit = False
        dual_mal_idx = -1
        dual_mal_score = -1e9
        dual_susp_hit = False
        dual_susp_idx = -1
        dual_susp_score = -1e9
        for i in range(n_chunks):
            c_t5 = max(0.0, min(1.0, float(raw_scores[i * 3])))
            m_mx = float(raw_scores[i * 3 + 1])
            lin = float(raw_scores[i * 3 + 2])
            c_met = m_mx - float(raw_scores[i * 3])
            c_cleans.append(c_t5)
            c_mets.append(c_met)
            c_lins.append(lin)
            comb_i = 2.0 * c_met + 0.35 * max(lin, lin_floor)
            if comb_i > best_score:
                best_score = comb_i
                best_idx = i
            if score_ver >= 2:
                if m_mx >= mal_sim_crit and c_met >= mal_diff_crit:
                    dual_mal_hit = True
                    d_sc = m_mx + c_met
                    if d_sc > dual_mal_score:
                        dual_mal_score = d_sc
                        dual_mal_idx = i
                if m_mx >= susp_sim_crit and c_met >= susp_diff_crit:
                    dual_susp_hit = True
                    d_sc = m_mx + c_met
                    if d_sc > dual_susp_score:
                        dual_susp_score = d_sc
                        dual_susp_idx = i
        p_t5_vals = []
        ps_mets = []
        ps_lins = []
        ps_unis = []
        for j in range(n_chunks, max(n_chunks + 1, n_total)):
            if j * 3 + 2 < len(raw_scores):
                pt5 = max(0.0, min(1.0, float(raw_scores[j * 3])))
                pmet = float(raw_scores[j * 3 + 1]) - float(raw_scores[j * 3])
                plin = float(raw_scores[j * 3 + 2])
                p_t5_vals.append(pt5)
                ps_mets.append(pmet)
                ps_lins.append(plin)
                ps_unis.append(2.0 * pmet + 0.35 * max(plin, lin_floor))
        p_t5 = min(p_t5_vals) if p_t5_vals else 1.0
        ps_met = max(ps_mets) if ps_mets else -1.0
        cs_met = max(c_mets) if c_mets else -1.0
        s_met = max(ps_met, cs_met)
        met_crit = float(m_info.get('v4_met_crit', 0.55))
        uni_crit = float(m_info.get('v4_uni_crit', 0.70))
        uni_susp = float(m_info.get('v4_uni_susp', 0.25))
        lin_crit = float(m_info.get('v4_lin_crit', 99.0 if score_ver < 2 else 1.3))
        if score_ver >= 2:
            ps_lin = max(ps_lins) if ps_lins else -10.0
            cs_lin = max(c_lins) if c_lins else -10.0
            s_lin = max(ps_lin, cs_lin)
            ps_uni = max(ps_unis) if ps_unis else -10.0
            cs_uni = best_score if chunks_meta else -10.0
            s_uni = max(ps_uni, cs_uni)
            chunk_met_crit = float(m_info.get('v4_chunk_met_crit', met_crit))
            chunk_lin_crit = float(m_info.get('v4_chunk_lin_crit', lin_crit))
            chunk_uni_crit = float(m_info.get('v4_chunk_uni_crit', uni_crit))
            chunk_uni_susp = float(m_info.get('v4_chunk_uni_susp', uni_susp))
            is_mal = (
                s_met > met_crit
                or cs_met > chunk_met_crit
                or ps_uni > uni_crit
                or cs_uni > chunk_uni_crit
                or s_lin > lin_crit
                or cs_lin > chunk_lin_crit
                or dual_mal_hit
            )
            is_susp = (ps_uni > uni_susp or cs_uni > chunk_uni_susp or dual_susp_hit)
            if is_mal and dual_mal_hit and dual_mal_idx >= 0 and cs_uni <= chunk_uni_crit and cs_met <= chunk_met_crit and cs_lin <= chunk_lin_crit:
                best_idx = dual_mal_idx
            elif is_susp and not is_mal and dual_susp_hit and dual_susp_idx >= 0 and cs_uni <= chunk_uni_susp:
                best_idx = dual_susp_idx
        else:
            ps_lin = ps_lins[0] if ps_lins else -10.0
            if c_lins:
                top2 = sorted(c_lins)[-min(2, len(c_lins)):]
                cs_lin = max(c_lins) + 0.35 * (sum(top2) / len(top2))
            else:
                cs_lin = -10.0
            s_lin = 0.55 * ps_lin + 0.45 * cs_lin
            s_uni = 2.0 * s_met + 0.35 * s_lin
            is_mal = (s_met > met_crit or s_uni > uni_crit or s_lin > lin_crit)
            is_susp = (s_uni > uni_susp)
        disp_sim = max(0.0, min(0.9999, 0.5 + 0.25 * s_uni))
        if chunks_meta:
            c_name, c_line, _, c_chains = chunks_meta[best_idx]
        else:
            c_name, c_line, c_chains = '<module>', 1, p_chains
        chain_hint = c_chains or p_chains
        label = f"{c_name} [{', '.join(chain_hint[:2])}]" if chain_hint else c_name
        outliers = []
        if is_mal:
            disp_sim = max(0.80, disp_sim)
            outliers.append({'type': 'malware', 'similarity': disp_sim, 'name': label, 'line': c_line, 'met': s_met, 'uni': s_uni})
        elif is_susp:
            disp_sim = max(0.65, disp_sim)
            outliers.append({'type': 'suspicious', 'similarity': disp_sim, 'name': label, 'line': c_line, 'met': s_met, 'uni': s_uni})
        else:
            out_thr = float(m_info.get('v4_outlier_thresh', 0.0))
            out_crit = float(m_info['v4_outlier_crit']) if 'v4_outlier_crit' in m_info else (out_thr * 0.75 if out_thr > 0.0 else 0.0)
            if out_thr > 0.0 and chunks_meta:
                cand_out = []
                for i in range(n_chunks):
                    oname, oline, otoks, ochains = chunks_meta[i]
                    if len(otoks) >= 12 and oname not in ('<module>', '__init__') and not oname.endswith('.__init__'):
                        ct5 = c_cleans[i]
                        if ct5 < out_thr:
                            olabel = f"{oname} [{', '.join(ochains[:2])}]" if ochains else oname
                            cand_out.append((ct5, olabel, oline, out_crit > 0.0 and ct5 < out_crit))
                cand_out.sort(key=lambda x: x[0])
                for ct5, olabel, oline, is_crit_out in cand_out[:5]:
                    outliers.append({'type': 'outlier', 'similarity': ct5, 'name': olabel, 'line': oline, 'critical_outlier': is_crit_out})
        mean_avg = sum(c_cleans) / len(c_cleans) if c_cleans else p_t5
        min_avg = min(c_cleans) if c_cleans else p_t5
        max_clean = max(c_cleans) if c_cleans else p_t5
        return mean_avg, min_avg, max_clean, disp_sim, outliers

