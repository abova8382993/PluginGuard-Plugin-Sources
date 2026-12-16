import os
import json
import tempfile
import urllib.request
import threading
import time
import re
import zlib
from typing import Any, Tuple
from ui.alert import AlertDialogBuilder
from ui.bulletin import BulletinHelper
from client_utils import get_last_fragment
from ..core.model_store import ModelStore
from ..views.report_sheet import ReportUI
from ..methods import _tr, run_on_ui_thread
_UPDATE_LOCK = threading.Lock()
_DOWNLOAD_LOCK = threading.Lock()
_VEC = 'norm_vectors_8bit.npz'
_META = 'norm_metadata_8bit.json'
_REPO = 'https://github.com/abova8382993/PluginGuard-model-v4'

def _pair(folder):
    return os.path.join(folder, _VEC), os.path.join(folder, _META)

def _active_pair(folder):
    try:
        with open(os.path.join(folder, 'active-v4'), 'rb') as f:
            current = f.read(65).decode('ascii')
        if re.fullmatch('[0-9a-f]{64}', current):
            paths = _pair(os.path.join(folder, current))
            if ModelStore.metadata(*paths):
                return paths
    except (OSError, UnicodeError):
        pass
    paths = _pair(folder)
    return paths if ModelStore.metadata(*paths) else None

def _download_pair(folder, base_url, headers, ts):
    def request(name, timeout):
        req = urllib.request.Request(f'{base_url}{name}?t={ts}', headers=headers)
        return urllib.request.urlopen(req, timeout=timeout)
    with request(_META, 20) as response:
        raw = response.read(4096)
        if response.read(1):
            raise ValueError('Oversized metadata')
    meta = json.loads(raw)
    if not ModelStore.valid_meta(meta):
        raise ValueError('Expected an INT8 v4 model')
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        stage = os.path.join(tmp, 'model')
        os.mkdir(stage)
        vec, info = _pair(stage)
        with open(info, 'wb') as f:
            f.write(raw)
        with request(_VEC, 25) as response, open(vec, 'wb') as f:
            while block := response.read(131072):
                if f.tell() + len(block) > 64 * 1024 * 1024:
                    raise ValueError('Oversized vectors')
                f.write(block)
        if not ModelStore.get_v4_model(vec, info, cache=False):
            raise ValueError('Invalid v4 vectors')
        name = os.urandom(32).hex()
        marker = os.path.join(tmp, 'active-v4')
        with open(marker, 'wb') as f:
            f.write(name.encode('ascii'))
        dest = os.path.join(folder, name)
        os.rename(stage, dest)
        try:
            os.replace(marker, os.path.join(folder, 'active-v4'))
        except OSError:
            os.rename(dest, stage)
            raise
    return meta

class ModelMixin:

    def _get_debug_cache_dir(self) -> str:
        d = os.path.join(self._get_cache_dir(), 'debug_model')
        os.makedirs(d, exist_ok=True)
        return d

    def is_using_debug_model(self) -> bool:
        return bool(self.get_setting('debug_model_enabled', False) and _active_pair(self._get_debug_cache_dir()))

    def _resolve_model_paths(self) -> Tuple[str, str]:
        if self.get_setting('debug_model_enabled', False):
            pair = _active_pair(self._get_debug_cache_dir())
            if pair:
                return pair
        folder = self._get_cache_dir()
        return _active_pair(folder) or _pair(folder)

    def _get_active_engine_name(self) -> str:
        try:
            from ..core.accel import get_debug_stats, is_available
            if is_available() or get_debug_stats().get('rows', 0) > 0:
                return 'Argus (C++)'
        except Exception:
            pass
        bridge = self._get_dex_bridge()
        if bridge is not None:
            return 'Native Java (SIMD)'
        return 'Pure Python Engine'

    def _reset_model_state(self):
        ModelStore.clear_cache()
        try:
            if getattr(self, '_cached_dex_bridge', None):
                self._invoke_dex('unloadModel')
        except Exception:
            pass
        self._cached_dex_bridge = None
        self._dex_model_loaded_path = None
        self._clear_cache_internal()

    def _ensure_fallback_dex(self):
        try:
            from ..core.accel import get_lib
            if get_lib() is None:
                self._get_dex_bridge()
        except Exception:
            pass

    def _on_debug_model_toggle(self, enabled: bool):
        self.set_setting('debug_model_enabled', enabled, reload_settings=True)
        self._reset_model_state()
        self._ensure_fallback_dex()

    def _sync_debug_model_manual(self, custom_url: str='', target_frag: Any=None):
        url = (custom_url or self.get_setting('debug_github_repo_url', '')).strip()
        frag = target_frag or get_last_fragment()
        if not url:
            if frag:
                try:
                    BulletinHelper.show_error(_tr('model_specify_debug_model_github_url'), frag)
                except Exception:
                    pass
            return
        if frag:
            try:
                BulletinHelper.show_info(_tr('model_downloading_debug_model'), frag)
            except Exception:
                pass
        threading.Thread(target=lambda: self._download_github_model(custom_url=url, is_debug=True, target_frag=frag), daemon=True).start()

    def _reset_to_official_model(self, target_frag: Any=None):
        self.set_setting('debug_model_enabled', False, reload_settings=True)
        self._reset_model_state()
        self._ensure_fallback_dex()
        frag = target_frag or get_last_fragment()
        if frag:
            try:
                BulletinHelper.show_info(_tr('model_reverted_to_official_security_model'), frag)
            except Exception:
                pass

    def _sync_model_manual(self, target_frag: Any=None):
        fragment = target_frag or get_last_fragment()
        if fragment:
            try:
                BulletinHelper.show_info(_tr('model_downloading_security_model_from_gith'), fragment)
            except Exception:
                pass
        threading.Thread(target=lambda: self._download_github_model(is_debug=False, target_frag=fragment), daemon=True).start()

    def _download_github_model(self, custom_url: str='', is_debug: bool=False, target_frag: Any=None, silent: bool=False):
        if is_debug:
            raw_input_url = (custom_url or self.get_setting('debug_github_repo_url', '')).strip()
        else:
            raw_input_url = (custom_url or self.get_setting('github_repo_url', '') or _REPO).strip()
        if not raw_input_url:
            err_msg = _tr('model_repository_url_not_specified')
            run_on_ui_thread(lambda: BulletinHelper.show_error(err_msg, target_frag or get_last_fragment()) if target_frag or get_last_fragment() else None)
            return
        base_url = self._normalize_github_url(raw_input_url)
        ts = int(time.time())
        headers = {'User-Agent': 'Mozilla/5.0', 'Cache-Control': 'no-cache', 'Pragma': 'no-cache'}
        try:
            folder = self._get_debug_cache_dir() if is_debug else self._get_cache_dir()
            with _DOWNLOAD_LOCK:
                meta = _download_pair(folder, base_url, headers, ts)
            new_ver = meta['version']
            clean_cnt = meta['total_clean_chunks']
            mal_cnt = meta['total_malware_chunks']
            if is_debug:
                if custom_url:
                    self.set_setting('debug_github_repo_url', custom_url)
                self.set_setting('debug_model_enabled', True)
            self._reset_model_state()
            self._ensure_fallback_dex()
            if is_debug:
                success_msg = _tr('model_debug_model_active_v_clean', p0=new_ver, p1=clean_cnt, p2=mal_cnt)
            else:
                success_msg = _tr('model_model_updated_v_clean_signatures', p0=new_ver, p1=clean_cnt, p2=mal_cnt)

            if not silent:
                def _show_ui_success():
                    frag = target_frag or get_last_fragment()
                    if frag:
                        try:
                            BulletinHelper.show_success(success_msg, frag)
                        except Exception:
                            pass
                run_on_ui_thread(_show_ui_success)
            else:
                self.log(f'[PluginGuard] Auto-updated model to v{new_ver}')
        except Exception as e:
            err_msg = f"{_tr('model_model_download_error')}: {e}"
            if not silent:
                def _show_ui_error():
                    frag = target_frag or get_last_fragment()
                    if frag:
                        try:
                            BulletinHelper.show_error(err_msg, frag)
                        except Exception:
                            pass
                run_on_ui_thread(_show_ui_error)
            else:
                self.log(f'[PluginGuard] Auto-update download failed: {e}')

    def _ensure_model_downloaded(self):
        if not self._get_cached_metadata():
            threading.Thread(target=self._download_github_model, daemon=True).start()

    def _normalize_github_url(self, url: str) -> str:
        u = url.strip()
        for fn in (_META, _VEC, 'version.txt'):
            if u.endswith(fn):
                u = u[:-len(fn)]
        u = u.rstrip('/')
        if 'github.com/' in u:
            parts = u.split('github.com/', 1)[1].split('/')
            owner = parts[0]
            repo = parts[1] if len(parts) > 1 else ''
            branch_and_path = 'main'
            if len(parts) >= 4 and parts[2] in ('blob', 'tree'):
                branch_and_path = '/'.join(parts[3:])
            return f'https://raw.githubusercontent.com/{owner}/{repo}/{branch_and_path}/'
        elif 'raw.githubusercontent.com/' in u:
            return u + '/'
        return u + '/'

    def _parse_version(self, v_str: str) -> Tuple[int, ...]:
        try:
            clean_v = str(v_str).strip().lstrip('vV')
            return tuple((int(x) for x in clean_v.split('.')))
        except Exception:
            return (0, 0, 0)

    def _get_active_context(self, frag: Any=None) -> Any:
        for f in [frag, get_last_fragment()]:
            if f:
                try:
                    act = f.getParentActivity()
                    if act is not None:
                        return act
                except Exception:
                    pass
                try:
                    ctx = f.getContext()
                    if ctx is not None:
                        return ctx
                except Exception:
                    pass
        try:
            from org.telegram.messenger import ApplicationLoader
            return ApplicationLoader.applicationContext
        except Exception:
            return None

    def _check_remote_version_async(self, target_frag: Any=None, force: bool=False):
        if not self.get_setting('notify_model_updates', False) or self.is_using_debug_model():
            return
        if not _UPDATE_LOCK.acquire(blocking=False):
            return
        try:
            now_ts = time.time()
            last_chk = float(self.get_setting('last_model_update_check', 0) or 0)
            if not force and 0 < last_chk <= now_ts and (now_ts - last_chk) < 86400:
                return
            raw_input_url = (self.get_setting('github_repo_url', '') or _REPO).strip()
            base_url = self._normalize_github_url(raw_input_url)
            ts = int(now_ts)
            ver_url = f'{base_url}version.txt?t={ts}'
            headers = {'User-Agent': 'Mozilla/5.0', 'Cache-Control': 'no-cache', 'Pragma': 'no-cache'}
            remote_ver = ''
            try:
                req_ver = urllib.request.Request(ver_url, headers=headers)
                with urllib.request.urlopen(req_ver, timeout=8) as resp:
                    remote_ver = resp.read(64).decode('utf-8').strip()
            except Exception:
                pass
            if not remote_ver:
                req = urllib.request.Request(f'{base_url}{_META}?t={ts}', headers=headers)
                with urllib.request.urlopen(req, timeout=8) as resp:
                    meta = json.loads(resp.read(4096))
                if ModelStore.valid_meta(meta):
                    remote_ver = meta['version']
            if not remote_ver.startswith(('4.', 'v4.')):
                return
            self.set_setting('last_model_update_check', int(now_ts), reload_settings=False)
            local_meta = self._get_cached_metadata()
            local_ver = local_meta['version'] if local_meta else '0'
            if self._parse_version(remote_ver) > self._parse_version(local_ver):
                self.log(f'[PluginGuard] Model update detected: v{local_ver} -> v{remote_ver}, downloading automatically')
                self._download_github_model(is_debug=False, target_frag=target_frag, silent=(target_frag is None))
        except Exception as e:
            self.log(f'[PluginGuard DEBUG] Version check error: {e}')
        finally:
            _UPDATE_LOCK.release()

    def _show_auto_update_optin_dialog(self):
        if self.get_setting('auto_update_prompt_shown', False):
            return
        frag = get_last_fragment()
        context = self._get_active_context(frag)
        if not context:
            return
        self.set_setting('auto_update_prompt_shown', True, reload_settings=False)
        builder = AlertDialogBuilder(context, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
        builder.set_title(_tr('model_model_auto_update'))
        builder.set_message(_tr('model_enable_automatic_background_updates'))

        def _on_enable(d, w):
            if hasattr(d, 'dismiss'):
                d.dismiss()
            self.set_setting('notify_model_updates', True, reload_settings=True)
            f = frag or get_last_fragment()
            if f:
                try:
                    BulletinHelper.show_success(_tr('model_model_auto_update_enabled'), f)
                except Exception:
                    pass
            threading.Thread(target=lambda: self._check_remote_version_async(target_frag=f, force=True), daemon=True).start()

        def _on_decline(d, w):
            if hasattr(d, 'dismiss'):
                d.dismiss()
            self.set_setting('notify_model_updates', False, reload_settings=True)

        builder.set_positive_button(_tr('model_enable'), _on_enable)
        builder.set_negative_button(_tr('model_decline'), _on_decline)
        builder.show()

    def _check_version_update(self):
        try:
            from ..main import __version__
            meta = self._get_cached_metadata() or {}
            m_ver = meta.get('version', '')
            _rules = ReportUI._RULES_DATA
            if isinstance(_rules, str):
                _rules = _rules.encode('utf-8')
            cur_sig = f'{__version__}:v4-int8:{m_ver}:{zlib.crc32(_rules):08x}'
            last_ver = str(self.get_setting('last_plugin_version', '') or '')
            if last_ver != cur_sig:
                self.log(f"[PluginGuard] Plugin updated (from '{last_ver}' to '{cur_sig}'). Auto-clearing scan cache.")
                self._clear_cache_internal()
                self.set_setting('last_plugin_version', cur_sig)
        except Exception as e:
            self.log(f'[PluginGuard] _check_version_update failed: {e}')
