import os
import time
import re
import traceback
import json
from typing import List, Dict, Any, Tuple, Optional
from base_plugin import HookResult, HookStrategy
from ui.alert import AlertDialogBuilder
from ui.bulletin import BulletinHelper
from client_utils import get_last_fragment
from ..methods import get_pg_instance, _tr, run_on_ui_thread, post_ui, _HOOK_LOCK
from ..core.static_scanner import scan_plugin_code
from ..core.elyx_scanner import _perform_file_scan
from ..core.cache_db import _clear_cache_internal, _clear_sql_cache, _get_last_scan_stats

def _handle_debug_command(self, subcmd: str, arg: str=''):
    frag = get_last_fragment()
    ctx = self._get_active_context(frag)
    if not ctx:
        return
    if subcmd in ('update', 'upd'):
        local_meta = self._get_cached_metadata()
        local_v = 'v' + local_meta['version'] if local_meta else _tr('s_not_loaded')
        builder = AlertDialogBuilder(ctx, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
        builder.set_title(_tr('msg_pluginguard_diagnostics'))
        msg = f"{_tr('msg_model_version')}: {local_v}"
        if arg:
            msg += '\n' + _tr('msg_model_update_v_available', p0=arg.lstrip('vV'))
        builder.set_message(msg)
        builder.set_positive_button(_tr('msg_close'), lambda d, w: d.dismiss() if hasattr(d, 'dismiss') else None)
        builder.show()
    elif subcmd in ('danger', 'crit', 'malware', 'f'):
        builder = AlertDialogBuilder(ctx, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
        builder.set_title(_tr('msg_danger_score_0_100'))
        debug_info = _tr('msg_verdict_malicious_obfuscated_code_ve')
        msg = _tr('msg_verdict_malicious_plugin_warning_plu') + debug_info
        builder.set_message(msg)
        builder.set_positive_button(_tr('msg_close'), lambda d, w: d.dismiss() if hasattr(d, 'dismiss') else None)
        builder.set_cancelable(True)
        builder.set_canceled_on_touch_outside(True)
        builder.show()
    elif subcmd in ('warn', 'warning', 'b', 'c'):
        builder = AlertDialogBuilder(ctx, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
        builder.set_title(_tr('msg_pluginguard_score_74_100'))
        debug_info = _tr('msg_verdict_code_partially_unreadable_ve')
        msg = _tr('msg_verdict_minimal_risk_warning_mass') + debug_info
        builder.set_message(msg)
        builder.set_positive_button(_tr('msg_close'), lambda d, w: d.dismiss() if hasattr(d, 'dismiss') else None)
        builder.set_cancelable(True)
        builder.set_canceled_on_touch_outside(True)
        builder.show()
    elif subcmd in ('safe', 'clean', 'a', 'ok'):
        builder = AlertDialogBuilder(ctx, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
        builder.set_title(_tr('msg_pluginguard_score_100_100'))
        debug_info = _tr('msg_verdict_code_is_clean_no')
        msg = _tr('msg_verdict_safe_plugin_malicious_code') + debug_info
        builder.set_message(msg)
        builder.set_positive_button(_tr('msg_close'), lambda d, w: d.dismiss() if hasattr(d, 'dismiss') else None)
        builder.set_cancelable(True)
        builder.set_canceled_on_touch_outside(True)
        builder.show()
    elif subcmd in ('stats', 'diag', 'info'):
        meta = self._get_cached_metadata() or {}
        last = self._get_last_scan_stats() or {}
        raw_v = 'v' + meta['version'] if meta else _tr('s_not_loaded')
        builder = AlertDialogBuilder(ctx, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
        builder.set_title(_tr('msg_pluginguard_diagnostics'))
        clean_cnt = meta.get('total_clean_chunks', 0)
        mal_cnt = meta.get('total_malware_chunks', 0)
        is_dbg = self.is_using_debug_model()
        mode_str = _tr('msg_debug') if is_dbg else _tr('msg_official')
        threshold = meta.get('threshold', self.DEFAULT_VECTOR_THRESHOLD)
        msg = f"{_tr('msg_database_mode')}: {mode_str}\n{_tr('msg_model_version')}: {raw_v}\n{_tr('msg_clean_vectors')}: {clean_cnt}\n{_tr('msg_malware_signatures')}: {mal_cnt}\n{_tr('msg_compute_engine')}: {self._get_active_engine_name()}\n{_tr('msg_ram_cache')}: {len(self._hash_cache)} {_tr('msg_files')}\n{_tr('msg_last_scan')}: {last.get('scan_time_ms', 0)} {_tr('msg_ms')} ({last.get('scanned_chunks', 0)} {_tr('msg_chunks')})\n{_tr('msg_similarity_threshold')}: {threshold:.4f}"
        builder.set_message(msg)
        builder.set_positive_button(_tr('msg_close'), lambda d, w: d.dismiss() if hasattr(d, 'dismiss') else None)
        builder.set_cancelable(True)
        builder.show()
    elif subcmd in ('debug_model', 'debugmodel', 'devmodel', 'custom_model'):
        if arg:
            self.set_setting('debug_github_repo_url', arg)
            self._sync_debug_model_manual(custom_url=arg, target_frag=frag)
        else:
            cur_url = self.get_setting('debug_github_repo_url', '')
            is_dbg = self.is_using_debug_model()
            builder = AlertDialogBuilder(ctx, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
            builder.set_title(_tr('msg_debug_model'))
            status_str = _tr('msg_active') if is_dbg else _tr('msg_inactive')
            builder.set_message(_tr('msg_status_repository_url_to_download', p0=status_str, p1=cur_url or 'Не задан', p2=cur_url or 'Not set'))
            builder.set_positive_button(_tr('msg_close'), lambda d, w: d.dismiss() if hasattr(d, 'dismiss') else None)
            if cur_url:
                builder.set_neutral_button(_tr('msg_download'), lambda d, w: (d.dismiss() if hasattr(d, 'dismiss') else None, self._sync_debug_model_manual(custom_url=cur_url, target_frag=frag)))
            builder.show()
    elif subcmd in ('reset_model', 'resetmodel', 'official_model'):
        self._reset_to_official_model(target_frag=frag)
    elif subcmd in ('sync', 'download'):
        self._sync_model_manual(target_frag=frag)
    elif subcmd in ('clear', 'wipe'):
        self._clear_sql_cache()
    else:
        builder = AlertDialogBuilder(ctx, AlertDialogBuilder.ALERT_TYPE_MESSAGE)
        builder.set_title(_tr('msg_pluginguard_debug_commands'))
        msg = _tr('msg_debug_commands_plugguard_debug_model')
        builder.set_message(msg)
        builder.set_positive_button(_tr('msg_close'), lambda d, w: d.dismiss() if hasattr(d, 'dismiss') else None)
        builder.set_cancelable(True)
        builder.show()

def on_send_message_hook(self, account: int, params: Any) -> HookResult:
    if not params or getattr(_HOOK_LOCK, 'in_call', False):
        return HookResult(strategy=HookStrategy.DEFAULT)
    _HOOK_LOCK.in_call = True
    try:
        msg = getattr(params, 'message', None)
        if not msg and hasattr(params, 'text'):
            msg = params.text
        if isinstance(msg, str) and msg and (msg[0] in ('.', '/', '!')):
            text = msg.strip()
            if text.startswith(('./plugguard', '.plugguard', './guard', '.guard', '/guard', '!guard', '!plugguard')):
                parts = text.split()
                subcmd = parts[1].lower() if len(parts) > 1 else 'help'
                arg = parts[2] if len(parts) > 2 else ''
                post_ui(lambda: self._handle_debug_command(subcmd, arg))
                return HookResult(strategy=HookStrategy.CANCEL)
    except Exception as e:
        self.log(f'[PluginGuard DEBUG] on_send_message_hook error: {e}')
    finally:
        _HOOK_LOCK.in_call = False
        del params
    return HookResult(strategy=HookStrategy.DEFAULT)
