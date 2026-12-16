import os
import re
import json
import time
import base64
import hashlib
import zipfile
import threading
import urllib.request

_KPM_MIRRORS = (
    'https://git.kangel.xyz/KangelPlugins/Plugins-Store/raw/branch/main/store.json',
    'https://raw.githubusercontent.com/Kangel-Plugins/Plugins-Store/refs/heads/main/store.json',
    'https://raw.githubusercontent.com/Kangel-Plugins/Plugins-Store/main/store.json',
    'https://codeberg.org/Kangel/Plugins-Store/raw/branch/main/store.json',
    'https://gitverse.ru/api/repos/bigfishtheory/Plugins-Store/raw/branch/main/store.json',
)
_CATALOG_TTL = 300.0
_DISK_TTL = 3600.0
_KEY_PIN = 'd4282b1d3944a90cc3772907a09a93a015f058d2fa9d521e3a0649393a35316f'
_MAX_CATALOG_BYTES = 5 * 1024 * 1024
_KEY_CACHE = [None]
_CATALOG = [None, 0.0]
_REFRESH = [False]
_LOCK = threading.RLock()

def _parse_yaml_simple(text):
    res = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#') or line.startswith(('  ', '\t')):
            continue
        if ':' in s:
            k, v = s.split(':', 1)
            res[k.strip()] = v.strip().strip('"\'')
    return res

def read_plugin_id(file_path):
    try:
        if (not file_path) or (not os.path.exists(file_path)):
            return ''
        low = str(file_path).lower()
        if low.endswith(('.eaf', '.elyx', '.zip')) or zipfile.is_zipfile(file_path):
            with zipfile.ZipFile(file_path, 'r') as zf:
                names = set(zf.namelist())
                meta_path = ''
                for rn in ('refmap.json', 'refmap.yml', 'refmap.yaml'):
                    if rn in names:
                        try:
                            raw = zf.read(rn).decode('utf-8', 'ignore')
                            rm = json.loads(raw) if rn.endswith('.json') else _parse_yaml_simple(raw)
                            meta_path = str(rm.get('metainfo', '') or '')
                            break
                        except Exception:
                            pass
                cands = [meta_path] if meta_path else []
                cands += ['metainfo.json', 'meta.json', 'metainfo.yml', 'meta.yml', 'meta.yaml']
                for cand in cands:
                    if cand and cand in names:
                        try:
                            raw = zf.read(cand).decode('utf-8', 'ignore')
                            meta = json.loads(raw) if cand.endswith('.json') else _parse_yaml_simple(raw)
                            if isinstance(meta, dict) and meta.get('id'):
                                return str(meta['id']).strip()
                        except Exception:
                            continue
    except Exception:
        pass
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            head = f.read(16384)
        m = re.search(r'__id__\s*=\s*["\']([^"\']+)["\']', head)
        if m:
            return m.group(1).strip()
    except Exception:
        pass
    name = os.path.basename(str(file_path))
    for ext in ('.eaf', '.elyx', '.zip', '.plugin'):
        if name.endswith(ext):
            return name[:-len(ext)]
    return name

def _load_public_key():
    try:
        if _KEY_CACHE[0] is not None:
            return _KEY_CACHE[0]
        from ..methods import load_asset_bytes
        pem = load_asset_bytes('public_key.pem')
        if not pem:
            return None
        pem_text = pem.decode('utf-8', 'ignore')
        der = base64.b64decode(''.join(line for line in pem_text.splitlines() if not line.startswith('-----')))
        if hashlib.sha256(der).hexdigest() != _KEY_PIN:
            return None
        from java.security import KeyFactory
        from java.security.spec import X509EncodedKeySpec
        pub = KeyFactory.getInstance('RSA').generatePublic(X509EncodedKeySpec(der))
        _KEY_CACHE[0] = pub
        return pub
    except Exception:
        return None

def build_sign_message(plugin_id, version, file_hash):
    return f'{plugin_id}:{version}:{file_hash}'

def verify_plugin_signature(plugin_id, version, file_hash, signature_b64):
    try:
        if not signature_b64:
            return False
        pub = _load_public_key()
        if pub is None:
            return False
        from java.security import Signature
        v = Signature.getInstance('SHA256withRSA')
        v.initVerify(pub)
        v.update(build_sign_message(plugin_id, version, file_hash).encode('utf-8'))
        return bool(v.verify(base64.b64decode(signature_b64)))
    except Exception:
        return False

def _catalog_path():
    try:
        from org.telegram.messenger import ApplicationLoader
        d = os.path.join(ApplicationLoader.applicationContext.getFilesDir().getAbsolutePath(), 'plugin_guard_model')
    except Exception:
        d = os.path.join(os.getcwd(), 'plugin_guard_model')
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    return os.path.join(d, 'kpm_catalog.json')

def _store_catalog(path, data):
    with _LOCK:
        _CATALOG[0] = data
        _CATALOG[1] = time.time()
    try:
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
    except Exception:
        pass

def _download_catalog(timeout=6.0):
    for url in _KPM_MIRRORS:
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'PluginGuard'})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(_MAX_CATALOG_BYTES + 1)
            if len(raw) > _MAX_CATALOG_BYTES:
                continue
            data = json.loads(raw.decode('utf-8', 'ignore'))
            if isinstance(data, dict) and data:
                return data
        except Exception:
            continue
    return None

def _refresh_catalog_async(path):
    with _LOCK:
        if _REFRESH[0]:
            return
        _REFRESH[0] = True

    def _run():
        try:
            data = _download_catalog()
            if data:
                _store_catalog(path, data)
        except Exception:
            pass
        finally:
            with _LOCK:
                _REFRESH[0] = False
    threading.Thread(target=_run, daemon=True).start()

def _fetch_catalog(force=False):
    with _LOCK:
        cur, ts = _CATALOG
        if cur is not None and (not force) and (time.time() - ts) < _CATALOG_TTL:
            return cur
    path = _catalog_path()
    disk = None
    age = 0.0
    if os.path.exists(path):
        try:
            age = time.time() - os.path.getmtime(path)
            with open(path, 'r', encoding='utf-8') as f:
                disk = json.load(f)
            if not isinstance(disk, dict) or not disk:
                disk = None
        except Exception:
            disk = None
    if disk is not None and (not force):
        with _LOCK:
            _CATALOG[0] = disk
            _CATALOG[1] = time.time()
        if age >= _DISK_TTL:
            _refresh_catalog_async(path)
        return disk
    data = _download_catalog()
    if data:
        _store_catalog(path, data)
        return data
    if disk is not None:
        with _LOCK:
            _CATALOG[0] = disk
            _CATALOG[1] = time.time()
        return disk
    with _LOCK:
        cur, ts = _CATALOG
        return cur

def _eval_catalog_verdict(data, plugin_id, file_hash):
    if not isinstance(data, dict) or not plugin_id or not file_hash:
        return 'unknown'
    lower = {str(k).lower(): k for k in data.keys()}
    real_id = lower.get(str(plugin_id).lower())
    if not real_id:
        return 'unknown'
    info = data.get(real_id)
    if not isinstance(info, dict):
        return 'unknown'
    fh = str(file_hash).lower()
    store_hash = str(info.get('hash', '') or '')
    if store_hash and fh == store_hash.lower():
        sig = info.get('signature', '')
        if not sig:
            return 'unknown'
        return 'verified' if verify_plugin_signature(real_id, str(info.get('version', '')), file_hash, sig) else 'failed'
    legacy = info.get('legacy_version', {})
    if isinstance(legacy, dict):
        for vk, vi in legacy.items():
            if isinstance(vi, dict) and vi.get('hash') and fh == str(vi['hash']).lower():
                sig = vi.get('signature', '')
                if not sig:
                    return 'unknown'
                return 'verified' if verify_plugin_signature(real_id, str(vk), file_hash, sig) else 'failed'
    return 'unknown'

def catalog_verdict_cached(plugin_id, file_hash):
    if not plugin_id or not file_hash:
        return 'unknown'
    with _LOCK:
        cur = _CATALOG[0]
    if cur is None:
        path = _catalog_path()
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    disk = json.load(f)
                if isinstance(disk, dict) and disk:
                    with _LOCK:
                        _CATALOG[0] = disk
                        _CATALOG[1] = time.time()
                    cur = disk
            except Exception:
                cur = None
    return _eval_catalog_verdict(cur, plugin_id, file_hash)

def catalog_verdict(plugin_id, file_hash):
    if not plugin_id or not file_hash:
        return 'unknown'
    data = _fetch_catalog(False)
    return _eval_catalog_verdict(data, plugin_id, file_hash)
