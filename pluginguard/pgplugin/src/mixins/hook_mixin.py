from ..hooks.install_sheet import _hook_install_ui, _inject_guard_ui, _block_unverified_install, _unlock_trusted_install, _check_kpm_signature_async, _show_kpm_sign_notice, _suppress_sheet_analysis, _on_sheet_created_native, _track_hooks, _cleanup_sheet_views, _disable_extera_analysis, _is_kpm_present, _is_kpm_active, _is_trusted_source, _is_etg_native_trusted, _is_plugin_trusted, _check_message_is_kpm_topic_69, _is_kpm_hash_verified, _is_kpm_topic_trusted, _check_is_kpm_topic_69_context, _resolve_sheet_file
from ..hooks.message_hook import _handle_debug_command, on_send_message_hook

class HookMixin:
    _hook_install_ui = _hook_install_ui
    _inject_guard_ui = _inject_guard_ui
    _block_unverified_install = _block_unverified_install
    _unlock_trusted_install = _unlock_trusted_install
    _check_kpm_signature_async = _check_kpm_signature_async
    _show_kpm_sign_notice = _show_kpm_sign_notice
    _suppress_sheet_analysis = _suppress_sheet_analysis
    _on_sheet_created_native = _on_sheet_created_native
    _track_hooks = _track_hooks
    _cleanup_sheet_views = _cleanup_sheet_views
    _disable_extera_analysis = _disable_extera_analysis
    _is_kpm_present = _is_kpm_present
    _is_kpm_active = _is_kpm_active
    _is_trusted_source = _is_trusted_source
    _is_etg_native_trusted = _is_etg_native_trusted
    _is_plugin_trusted = _is_plugin_trusted
    _check_message_is_kpm_topic_69 = _check_message_is_kpm_topic_69
    _is_kpm_hash_verified = _is_kpm_hash_verified
    _is_kpm_topic_trusted = _is_kpm_topic_trusted
    _check_is_kpm_topic_69_context = _check_is_kpm_topic_69_context
    _resolve_sheet_file = _resolve_sheet_file
    _handle_debug_command = _handle_debug_command
    on_send_message_hook = on_send_message_hook
