import os
import base64
import zlib
import hashlib
import json
import time
from typing import List, Dict, Any, Tuple, Optional
from ..methods import get_pg_instance, find_class, load_asset_bytes
try:
    from java import jint as _jint, jlong as _jlong, jfloat as _jfloat, jboolean as _jboolean, jarray as _jarray
except Exception:
    _jint = _jlong = _jfloat = _jboolean = _jarray = None

_DEX_BL_DATA = load_asset_bytes('dex_bl.bin')
DEX_BLACKLIST_CRITICAL, DEX_BLACKLIST_HIGH, DEX_BLACKLIST_WARNING = json.loads(zlib.decompress(_DEX_BL_DATA).decode('utf-8'))
_DEX_ZLIB_BASE64 = None

def _get_dex_bridge(self):
    with self._dex_lock:
        if getattr(self, '_cached_dex_bridge', None):
            return self._cached_dex_bridge
        if getattr(self, 'is_stopped', False) or getattr(self, 'is_loading', False):
            return None
        self.is_loading = True
    try:
        global _DEX_ZLIB_BASE64
        raw_dex = getattr(self, '_DEX_ZLIB_BASE64', None) or _DEX_ZLIB_BASE64
        if not raw_dex:
            raw_dex = load_asset_bytes('bridge.dex.gz')
            _DEX_ZLIB_BASE64 = raw_dex
        if not raw_dex:
            return None
        bridge_class = None
        dex_loader = None
        try:
            dex_bytes = zlib.decompress((raw_dex if isinstance(raw_dex, bytes) else base64.b64decode(raw_dex)))
            byte_buffer = find_class('java.nio.ByteBuffer').wrap(dex_bytes)
            parent_loader = find_class('org.telegram.messenger.ApplicationLoader').applicationContext.getClassLoader()
            dex_loader = find_class('dalvik.system.InMemoryDexClassLoader')(byte_buffer, parent_loader)
            bridge_class = dex_loader.loadClass('ni.dekma.plugin_guard.VectorScannerBridge')
        except Exception as e1:
            try:
                cache_dir = self._get_cache_dir()
                dex_hash = hashlib.sha256((raw_dex if isinstance(raw_dex, bytes) else raw_dex.encode('utf-8'))).hexdigest()[:12]
                dex_path = os.path.join(cache_dir, f'vector_scanner_{dex_hash}.dex')
                opt_dir = os.path.join(cache_dir, f'dex_opt_{dex_hash}')
                os.makedirs(opt_dir, exist_ok=True)
                if not os.path.exists(dex_path):
                    with open(dex_path, 'wb') as f:
                        f.write(zlib.decompress((raw_dex if isinstance(raw_dex, bytes) else base64.b64decode(raw_dex))))
                DexClassLoader = find_class('dalvik.system.DexClassLoader')
                parent_loader = find_class('org.telegram.messenger.ApplicationLoader').applicationContext.getClassLoader()
                dex_loader = DexClassLoader(dex_path, opt_dir, None, parent_loader)
                bridge_class = dex_loader.loadClass('ni.dekma.plugin_guard.VectorScannerBridge')
            except Exception as e2:
                self.log(f'[PluginGuard DEBUG] DEX engine init failed: {e1} / {e2}')
                return None
        with self._dex_lock:
            if getattr(self, 'is_stopped', False) or bridge_class is None:
                return None
            self._cached_dex_bridge = bridge_class
            self._cached_dex_loader = dex_loader
            return bridge_class
    finally:
        with self._dex_lock:
            self.is_loading = False

def _invoke_dex(self, method_name: str, *args):
    bridge_class = self._get_dex_bridge()
    if bridge_class is None:
        return None
    key = (method_name, len(args))
    if not hasattr(self, '_cached_methods') or self._cached_methods is None:
        self._cached_methods = {}
    cached = self._cached_methods.get(key)
    if cached is None:
        try:
            for method in bridge_class.getDeclaredMethods():
                if str(method.getName()) == method_name and len(method.getParameterTypes()) == len(args):
                    method.setAccessible(True)
                    ptypes = tuple((str(pt.getName()) for pt in method.getParameterTypes()))
                    cached = (method, ptypes)
                    self._cached_methods[key] = cached
                    break
        except BaseException as e:
            self.log(f'[PluginGuard DEBUG] _invoke_dex lookup exception for {method_name}: {e}')
    if cached is not None:
        target_method, ptypes = cached
        j_args = None
        try:
            if args:
                j_args = []
                for a, pt in zip(args, ptypes):
                    if pt == '[B' and isinstance(a, (bytes, bytearray, memoryview)):
                        bb_cls = getattr(self, '_cached_bb_cls', None)
                        if bb_cls is None:
                            bb_cls = find_class('java.nio.ByteBuffer')
                            self._cached_bb_cls = bb_cls
                        j_args.append(bb_cls.wrap(a if isinstance(a, bytes) else bytes(a)).array())
                    elif pt in ('int', 'java.lang.Integer') and _jint is not None:
                        j_args.append(_jint(int(a)))
                    elif pt in ('long', 'java.lang.Long') and _jlong is not None:
                        j_args.append(_jlong(int(a)))
                    elif pt in ('float', 'java.lang.Float') and _jfloat is not None:
                        j_args.append(_jfloat(float(a)))
                    elif pt in ('boolean', 'java.lang.Boolean') and _jboolean is not None:
                        j_args.append(_jboolean(bool(a)))
                    elif pt == '[F' and _jarray is not None and _jfloat is not None and isinstance(a, (list, tuple)):
                        j_args.append(_jarray(_jfloat)(a))
                    else:
                        j_args.append(a)
                return target_method.invoke(None, *j_args)
            return target_method.invoke(None)
        except BaseException as e:
            self.log(f'[PluginGuard DEBUG] _invoke_dex exception for {method_name}: {e}')
            try:
                find_class('java.lang.System').gc()
            except BaseException:
                pass
        finally:
            if j_args is not None:
                del j_args
    return None

def _get_hook_bridge(self):
    if getattr(self, '_cached_hook_bridge', None):
        return self._cached_hook_bridge
    if not getattr(self, '_cached_dex_loader', None):
        self._get_dex_bridge()
    if getattr(self, '_cached_dex_loader', None):
        try:
            hb = self._cached_dex_loader.loadClass('ni.dekma.plugin_guard.PluginGuardHookBridge')
            self._cached_hook_bridge = hb
            return hb
        except Exception as e:
            self.log(f'[PluginGuard DEBUG] HookBridge load failed: {e}')
    return None

def _ensure_dex_model_loaded(self, vec_path: str) -> bool:
    if getattr(self, '_dex_model_loaded_path', None) == vec_path:
        return True
    try:
        res = self._invoke_dex('loadModel', vec_path)
        if res:
            self._dex_model_loaded_path = vec_path
            return True
    except BaseException:
        pass
    return False
