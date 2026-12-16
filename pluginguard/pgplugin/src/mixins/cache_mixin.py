from ..core.cache_db import _get_cache_dir, _get_dumps_dir, _save_debug_dump, _get_db_path, _init_cache_db, _get_cached_scan_result, _save_cached_scan_result, _clear_cache_internal, _clear_sql_cache, _save_last_scan_stats, _get_last_scan_stats, _get_cached_metadata

class CacheMixin:
    _get_cache_dir = _get_cache_dir
    _get_dumps_dir = _get_dumps_dir
    _save_debug_dump = _save_debug_dump
    _get_db_path = _get_db_path
    _init_cache_db = _init_cache_db
    _get_cached_scan_result = _get_cached_scan_result
    _save_cached_scan_result = _save_cached_scan_result
    _clear_cache_internal = _clear_cache_internal
    _clear_sql_cache = _clear_sql_cache
    _save_last_scan_stats = _save_last_scan_stats
    _get_last_scan_stats = _get_last_scan_stats
    _get_cached_metadata = _get_cached_metadata
