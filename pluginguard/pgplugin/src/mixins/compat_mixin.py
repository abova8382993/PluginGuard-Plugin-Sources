from ..compat.reflection import _FIELD_CACHE, _get_field_deep, _set_field_deep, _invoke_method_deep, _extract_file_path_from_any, _extract_path_from_object, _resolve_full_msg_path
from ..compat.dex_bridge import _DEX_BL_DATA, _DEX_ZLIB_BASE64, _get_dex_bridge, _invoke_dex, _get_hook_bridge, _ensure_dex_model_loaded

class CompatMixin:
    _FIELD_CACHE = _FIELD_CACHE
    _DEX_BL_DATA = _DEX_BL_DATA
    _DEX_ZLIB_BASE64 = _DEX_ZLIB_BASE64
    _get_field_deep = _get_field_deep
    _set_field_deep = _set_field_deep
    _invoke_method_deep = _invoke_method_deep
    _extract_file_path_from_any = _extract_file_path_from_any
    _extract_path_from_object = _extract_path_from_object
    _resolve_full_msg_path = _resolve_full_msg_path
    _get_dex_bridge = _get_dex_bridge
    _invoke_dex = _invoke_dex
    _get_hook_bridge = _get_hook_bridge
    _ensure_dex_model_loaded = _ensure_dex_model_loaded
