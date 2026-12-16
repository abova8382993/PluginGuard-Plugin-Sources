import os
import sys
import ctypes
import threading
import tempfile
from ..methods import load_asset_bytes, get_pg_instance, NATIVE_CACHE
_LOCK = threading.RLock()
_LIB = None
_TRIED = False
_LOADED_PATH = None
_COUNTS = {'entropy': 0, 'xor': 0, 'dex': 0, 'ml': 0, 'fallback_entropy': 0, 'fallback_xor': 0, 'fallback_dex': 0, 'fallback_ml': 0}
def _log(msg):
    try:
        get_pg_instance().log(f'[PluginGuard][Argus] {msg}')
    except Exception:
        pass
def _abi():
    try:
        from android.os import Build, Process
        xs = list(Build.SUPPORTED_64_BIT_ABIS if Process.is64Bit() else Build.SUPPORTED_32_BIT_ABIS)
        for x in xs:
            if x in ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'):
                return x
    except Exception:
        try:
            from android.os import Build
            for x in list(Build.SUPPORTED_ABIS):
                if x in ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'):
                    return x
        except Exception:
            pass
    return 'arm64-v8a'
def _set_error_mode(mode):
    try:
        if sys.platform.startswith('win'):
            ctypes.windll.kernel32.SetErrorMode(mode)
    except Exception:
        pass

def _bind(lib):
    lib.pg_accel_init.restype = ctypes.c_int
    lib.pg_calc_entropy.argtypes = [ctypes.c_char_p, ctypes.c_int]
    lib.pg_calc_entropy.restype = ctypes.c_float
    lib.pg_xor_deobf.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
    lib.pg_xor_deobf.restype = ctypes.c_int
    lib.pg_scan_dex.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    lib.pg_scan_dex.restype = ctypes.c_int
    lib.pg_scan_so.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    lib.pg_scan_so.restype = ctypes.c_int
    lib.pg_model_load.argtypes = [ctypes.c_char_p]
    lib.pg_model_load.restype = ctypes.c_int
    if hasattr(lib, 'pg_model_unload'):
        lib.pg_model_unload.argtypes = []
        lib.pg_model_unload.restype = None
    lib.pg_model_is_loaded.restype = ctypes.c_int
    lib.pg_model_rows.restype = ctypes.c_int
    lib.pg_model_malware_rows.restype = ctypes.c_int
    if hasattr(lib, 'pg_model_format'):
        lib.pg_model_format.argtypes = []
        lib.pg_model_format.restype = ctypes.c_int
    if hasattr(lib, 'pg_eval_v4_sparse'):
        lib.pg_eval_v4_sparse.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_float), ctypes.c_int]
        lib.pg_eval_v4_sparse.restype = ctypes.c_int
    if not lib.pg_accel_init():
        _log('pg_accel_init() returned 0')
        return False
    return True

def _load():
    global _LOADED_PATH
    host_lib = os.environ.get('PG_HOST_LIB') or os.environ.get('KPM_HOST_LIB')
    if host_lib and os.path.exists(host_lib):
        try:
            lib = ctypes.CDLL(host_lib)
            if _bind(lib):
                _LOADED_PATH = host_lib
                _log(f'loaded host lib: {host_lib}')
                return lib
        except Exception:
            pass
    abi = _abi()
    raw = load_asset_bytes('native/%s/libargusaccellib.so' % abi)
    if not raw:
        raw = load_asset_bytes('libargusaccellib.so')
    if not raw:
        _log(f'asset not found for abi={abi}')
        return None
    try:
        import hashlib
        base = tempfile.gettempdir()
        folder = os.path.join(base, NATIVE_CACHE)
        os.makedirs(folder, exist_ok=True)
        tag = hashlib.sha256(raw).hexdigest()[:16]
        path = os.path.join(folder, 'libargusaccellib_%s_%s.so' % (abi, tag))
        if not os.path.exists(path):
            tmp_path = '%s.tmp.%d' % (path, os.getpid())
            with open(tmp_path, 'wb') as f:
                f.write(raw)
            try:
                os.chmod(tmp_path, 0o555)
            except Exception:
                pass
            os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o555)
        except Exception:
            pass
        try:
            from java.io import File as JFile
            JFile(path).setReadOnly()
        except Exception:
            pass
        lib = None
        _set_error_mode(0x8003)
        try:
            lib = ctypes.CDLL(path)
        except Exception:
            lib = None
        finally:
            _set_error_mode(0)
        if lib is None:
            _log('CDLL failed')
            return None
        if not _bind(lib):
            return None
        _LOADED_PATH = path
        try:
            for stale in os.listdir(folder):
                if stale.startswith(('libpg_accel_', 'libargusaccellib_')) and stale.endswith('.so') and stale != os.path.basename(path):
                    try:
                        os.remove(os.path.join(folder, stale))
                    except Exception:
                        pass
        except Exception:
            pass
        _log(f'loaded ok file abi={abi} size={len(raw)}')
        return lib
    except Exception as e:
        _log(f'load failed: {e}')
        return None
def get_lib():
    global _LIB, _TRIED
    with _LOCK:
        if not _TRIED:
            _TRIED = True
            _LIB = _load()
        return _LIB
def calc_entropy(text):
    lib = get_lib()
    if not lib:
        _COUNTS['fallback_entropy'] += 1
        return None
    raw = text.encode('utf-8', 'ignore') if isinstance(text, str) else bytes(text)
    _COUNTS['entropy'] += 1
    return float(lib.pg_calc_entropy(raw, len(raw)))
def unload_model():
    with _LOCK:
        if _LIB and hasattr(_LIB, 'pg_model_unload'):
            try:
                _LIB.pg_model_unload()
            except BaseException:
                pass
def is_available():
    return get_lib() is not None
def model_format(lib=None):
    lib = lib or get_lib()
    if not lib:
        return 0
    with _LOCK:
        try:
            if int(lib.pg_model_is_loaded()) != 1:
                return 0
            if hasattr(lib, 'pg_model_format'):
                return int(lib.pg_model_format())
            return 3
        except BaseException:
            return 0
def eval_v4_sparse(wire, n_chunks, lib=None):
    lib = lib or get_lib()
    if not lib or not wire or not hasattr(lib, 'pg_eval_v4_sparse'):
        return None
    if len(wire) < 4:
        return None
    import struct as _st
    cnt = _st.unpack_from('<H', wire, 0)[0]
    if cnt <= 0 or cnt > 1024:
        return None
    _COUNTS['ml'] += 1
    raw = bytes(wire)
    out = (ctypes.c_float * (cnt * 3))()
    with _LOCK:
        try:
            res = int(lib.pg_eval_v4_sparse(raw, len(raw), int(n_chunks), out, cnt * 3))
        except BaseException as e:
            _log(f'pg_eval_v4_sparse exception: {e}')
            return None
    if res != cnt:
        return None
    return [float(out[i]) for i in range(cnt * 3)]
def load_model(lib, path):
    if not lib:
        return 0
    p = path.encode() if isinstance(path, str) else bytes(path)
    with _LOCK:
        try:
            r = int(lib.pg_model_load(p))
            if r != 1:
                _log(f'pg_model_load returned {r} for {os.path.basename(path)} (exists={os.path.exists(path)}, size={os.path.getsize(path) if os.path.exists(path) else 0})')
            return r
        except BaseException as e:
            _log(f'pg_model_load exception: {e}')
            return 0
def xor_deobf(raw, keys=''):
    lib = get_lib()
    if not lib:
        _COUNTS['fallback_xor'] += 1
        return None
    data = bytes(raw)
    cap = max(len(data) * 4 + 4096, 65536)
    out = ctypes.create_string_buffer(cap)
    stages = ctypes.c_int(0)
    key = keys.encode() if isinstance(keys, str) else bytes(keys or b'')
    r = lib.pg_xor_deobf(data, len(data), key, out, cap, ctypes.byref(stages))
    if r < 0:
        _COUNTS['fallback_xor'] += 1
        return None
    _COUNTS['xor'] += 1
    if r == 0:
        return None
    return out.value, int(stages.value), int(r)
def scan_dex(data):
    lib = get_lib()
    if not lib:
        _COUNTS['fallback_dex'] += 1
        return None
    raw = bytes(data)
    cap = max(len(raw) * 2, 65536)
    for _ in range(2):
        out = ctypes.create_string_buffer(cap)
        r = lib.pg_scan_dex(raw, len(raw), out, cap)
        if r >= 0:
            _COUNTS['dex'] += 1
            return out[:r]
        cap = -r + 1
    _COUNTS['fallback_dex'] += 1
    return None
def scan_so_native(data):
    lib = get_lib()
    if not lib:
        return None
    raw = bytes(data)
    cap = max(len(raw) * 2, 262144)
    for _ in range(2):
        out = ctypes.create_string_buffer(cap)
        try:
            r = lib.pg_scan_so(raw, len(raw), out, cap)
        except Exception:
            return None
        if r >= 0:
            res = {'svc': [], 'bl': {}, 'xrefs': [], 'rwx': False, 'overlay': 0, 'imports': [], 'arch': 183}
            buf = out[:r]
            pos = 0
            import struct as _st
            while pos + 5 <= len(buf):
                tag = buf[pos]
                ln = _st.unpack_from('<I', buf, pos + 1)[0]
                if pos + 5 + ln > len(buf):
                    break
                p = buf[pos + 5:pos + 5 + ln]
                if tag == 10:
                    res['imports'].append(p.decode('utf-8', 'ignore'))
                elif tag == 11 and ln >= 12:
                    res['svc'].append((_st.unpack_from('<I', p)[0], _st.unpack_from('<Q', p, 4)[0]))
                elif tag == 12 and ln >= 4:
                    cnt = _st.unpack_from('<I', p)[0]
                    res['bl'][p[4:].decode('utf-8', 'ignore')] = cnt
                elif tag == 13 and ln >= 8:
                    res['xrefs'].append(p[8:].decode('ascii', 'ignore'))
                elif tag == 14:
                    res['rwx'] = True
                elif tag == 15 and ln >= 8:
                    res['overlay'] = _st.unpack_from('<Q', p)[0]
                elif tag == 16 and ln >= 2:
                    res['arch'] = _st.unpack_from('<H', p)[0]
                pos += 5 + ln
            return res
        cap = -r + 1
    return None
def get_debug_stats():
    with _LOCK:
        result = dict(_COUNTS)
        result['loaded'] = bool(_LIB)
        result['abi'] = _abi()
        result['probe'] = _PROBE[0]
        result['rows'] = 0
        result['mal_rows'] = 0
        if _LIB:
            try:
                if int(_LIB.pg_model_is_loaded()) == 1:
                    result['rows'] = int(_LIB.pg_model_rows())
                    result['mal_rows'] = int(_LIB.pg_model_malware_rows())
            except BaseException:
                pass
        return result
_PROBE = [0]
def native_model_ok(lib, exp_rows=0, exp_mal=0):
    ok = False
    try:
        if lib:
            with _LOCK:
                if int(lib.pg_model_is_loaded()) == 1:
                    r = int(lib.pg_model_rows())
                    mr = int(lib.pg_model_malware_rows())
                    ok = r > 0 and mr >= 0
                    if ok and exp_rows > 0:
                        ok = r == exp_rows
                    if ok and exp_mal > 0:
                        ok = mr == exp_mal
                    if not ok:
                        _log(f'native_model_ok mismatch: rows={r} (exp {exp_rows}) mal_rows={mr} (exp {exp_mal})')
                else:
                    _log('native_model_ok: model not loaded')
        else:
            _log('native_model_ok: lib is None')
    except BaseException as e:
        _log(f'native_model_ok exception: {e}')
        ok = False
    _PROBE[0] = 1 if ok else -1
    return ok
