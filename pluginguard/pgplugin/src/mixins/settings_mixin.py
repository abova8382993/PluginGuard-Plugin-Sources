import os
import sqlite3
import threading
from ui.settings import Header, Input, Switch, Text
from client_utils import get_last_fragment
from ..methods import _tr
from ..core.static_scanner import DEFAULT_VECTOR_THRESHOLD
from ..core.ast_eval import get_ast_engine_info

class SettingsMixin:

    def _reload_settings(self):
        try:
            from ..compat.reflection import find_class
            PC = find_class('com.exteragram.messenger.plugins.PluginsController')
            if PC:
                PC.getInstance().loadPluginSettings('plugin_guard')
        except Exception:
            pass

    def create_settings(self):
        frag = get_last_fragment()
        threading.Thread(target=lambda: self._check_remote_version_async(frag), daemon=True).start()
        meta = self._get_cached_metadata()
        raw_ver = str(meta['version']) if meta else _tr('s_not_loaded')
        model_ver = raw_ver.lstrip('v')
        vec_dim = meta['dim'] if meta else 0
        prec_title = 'INT8'
        dim_title = f"{vec_dim}D, {_tr('s_fixed_by_model')}" if vec_dim else _tr('s_d_fixed_by_model')
        vec_count = meta['total_clean_chunks'] if meta else 0
        malware_count = meta.get('total_malware_chunks', 0) if meta else 0
        is_dbg = self.is_using_debug_model()
        model_tag = f" [{_tr('msg_debug')}]" if is_dbg else ''
        if vec_count:
            if is_dbg:
                dbg_repo = self.get_setting('debug_github_repo_url', '').strip()
                short_repo = dbg_repo[:38] + '...' if len(dbg_repo) > 40 else dbg_repo
                ver_sub = f"⚠️ {_tr('s_debug_model')} ({short_repo or 'local'}): {vec_count:,} {_tr('s_clean')} + {malware_count} {_tr('s_signatures')}"
            else:
                ver_sub = f"{_tr('s_loaded_vectors')}: {vec_count:,} ({_tr('s_clean')}) + {malware_count} ({_tr('s_signatures')})"
        else:
            ver_sub = _tr('s_vector_database_not_loaded')
        last_stats = self._get_last_scan_stats()
        engine_status = self._get_active_engine_name()
        last_status = str(last_stats.get('status') or '')
        if 'Native Engine' in last_status:
            engine_status = 'Argus (C++)'
        elif 'Python' in last_status:
            engine_status = 'Pure Python Engine'
        elif 'DEX' in last_status:
            engine_status = 'Native Java (SIMD)'
        try:
            ast_info = get_ast_engine_info()
            if ast_info.get('native_loaded'):
                ast_status = f"{ast_info['name']} ({ast_info.get('abi') or 'native'}, Py {ast_info.get('py_ver', '?')})"
            else:
                reason = ast_info.get('reason') or 'fallback'
                ast_status = f"Pure Python ({reason})"
        except Exception:
            ast_status = 'Pure Python'
        scan_time_ms = last_stats.get('scan_time_ms', 0.0)
        scanned_chunks = last_stats.get('scanned_chunks', 0)
        max_sim = last_stats.get('max_similarity', 0.0)
        threshold = last_stats.get('threshold', DEFAULT_VECTOR_THRESHOLD)
        speed_sub = f"{scan_time_ms} {_tr('msg_ms')} ({scanned_chunks} {_tr('msg_chunks')})" if scan_time_ms > 0 else _tr('s_no_benchmark_data')
        sim_sub = f"{_tr('s_similarity')}: {max_sim:.4f} | {_tr('s_threshold')}: {threshold:.4f}" if max_sim > 0 else _tr('s_no_data_from_last_scan')
        db_entries_count = 0
        try:
            db_path = self._get_db_path()
            if os.path.exists(db_path):
                with sqlite3.connect(db_path) as conn:
                    cursor = conn.cursor()
                    cursor.execute('SELECT COUNT(*) FROM scan_cache')
                    row = cursor.fetchone()
                    if row:
                        db_entries_count = row[0]
        except Exception:
            pass
        cache_sub = f"{_tr('s_reports_stored_on_disk')}: {db_entries_count}" if db_entries_count > 0 else _tr('s_cache_is_empty')
        return [Header(text=_tr('s_security_database')), Text(text=f"{_tr('msg_model_version')}: v{model_ver} ({prec_title}){model_tag}", subtext=ver_sub, icon='msg_about'), Text(text=_tr('s_vector_dimensions'), subtext=dim_title, icon='msg_about'), Header(text=_tr('s_diagnostics_speed_benchmarks')), Text(text=_tr('s_compute_engine'), subtext=engine_status, icon='msg_permissions'), Text(text=_tr('s_deobfuscator_engine_ast'), subtext=ast_status, icon='msg_permissions'), Text(text=_tr('s_last_scan_duration'), subtext=speed_sub, icon='msg_radar'), Text(text=_tr('s_top_5_similarity_metric'), subtext=sim_sub, icon='msg_stats'), Header(text=_tr('s_scan_cache_management')), Text(text=_tr('s_clear_scan_cache'), subtext=cache_sub, icon='msg_delete', red=True, on_click=lambda v: self._clear_sql_cache()), Header(text=_tr('s_debugging_dumps')), Switch(key='save_debug_dumps', text=_tr('s_save_dumps_for_debugging'), default=False, subtext=_tr('s_export_decompiled_dex_and_reports')), Switch(key='debug_model_enabled', text=_tr('s_debug_model_mode'), default=False, subtext=_tr('s_you_clearly_don_t_need'), on_change=self._on_debug_model_toggle), Input(key='debug_github_repo_url', text=_tr('s_debug_model_github_url'), default='', subtext=_tr('s_link_to_repository_with_test')), Text(text=_tr('s_download_debug_model'), icon='msg_download', accent=True, on_click=lambda v: self._sync_debug_model_manual()), Text(text=_tr('s_reset_to_official_model'), icon='msg_delete', red=True, on_click=lambda v: self._reset_to_official_model()), Header(text=_tr('s_database_update_settings')), Input(key='github_repo_url', text='GitHub Base URL', default='https://github.com/abova8382993/PluginGuard-model-v4', subtext=_tr('s_link_to_repository_with_norm')), Switch(key='auto_block', text=_tr('s_block_malicious_plugins'), default=True, subtext=_tr('s_automatically_abort_installation_of')), Switch(key='notify_model_updates', text=_tr('s_auto_update_model'), default=False, subtext=_tr('s_automatically_download_new_security')), Text(text=_tr('s_sync_model_with_github'), icon='msg_retry', accent=True, on_click=lambda v: self._sync_model_manual())]
