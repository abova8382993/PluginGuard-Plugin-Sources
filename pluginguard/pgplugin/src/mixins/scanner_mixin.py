from ..core.static_scanner import scan_plugin_code, _calculate_security_score, _scan_v4, DEFAULT_VECTOR_THRESHOLD, NETWORK_SINKS, DYNAMIC_EXEC_NAMES, SAFE_IMPORTS, TG_SQL_STRICT, TG_SQL_CTX, TERMINATION_CALLS, SECURITY_KEYWORDS, MANGLED_VAR_REGEX, RE_BASE64_LONG, RE_HEX_LONG, RE_BASE64_STRICT, RE_BASE64_WITH_WS, RE_BOT_TOKEN, RE_SO_LIB, RE_HEX_KEY, RE_WALLET_BTC, RE_WALLET_ETH, RE_WALLET_TON, RE_WALLET_TRX, RE_2FA_CODE_KEYWORD, RE_COMMENT_B64, RE_IPV4_C2
from ..core.binary_scanner import _scan_embedded_dex, _scan_embedded_so, _extract_dex_bytes, _disassemble_dex_tables
from ..compat.dex_bridge import DEX_BLACKLIST_CRITICAL, DEX_BLACKLIST_HIGH, DEX_BLACKLIST_WARNING
from ..core.ast_eval import ASTEval
from ..core.elyx_scanner import _perform_file_scan, _perform_elyx_scan, _scan_file_and_show_alert, _is_elyx_plugin, _parse_yaml_simple, _read_elyx_metadata, _read_elyx_metadata_from_file
from ..core.deobfuscator import _unpack_recursive_payloads, _resolve_string_decoders, _extract_deobfuscated_payloads, _extract_remote_payloads, _analyze_obfuscation, _is_safe_imp, _is_known_binary_asset, _is_safe_ast_node, _safe_sandbox_import, _has_stager_call, _count_ops

class ScannerMixin:
    ASTEval = ASTEval
    DEX_BLACKLIST_CRITICAL = DEX_BLACKLIST_CRITICAL
    DEX_BLACKLIST_HIGH = DEX_BLACKLIST_HIGH
    DEX_BLACKLIST_WARNING = DEX_BLACKLIST_WARNING
    DEFAULT_VECTOR_THRESHOLD = DEFAULT_VECTOR_THRESHOLD
    NETWORK_SINKS = NETWORK_SINKS
    DYNAMIC_EXEC_NAMES = DYNAMIC_EXEC_NAMES
    SAFE_IMPORTS = SAFE_IMPORTS
    TG_SQL_STRICT = TG_SQL_STRICT
    TG_SQL_CTX = TG_SQL_CTX
    TERMINATION_CALLS = TERMINATION_CALLS
    SECURITY_KEYWORDS = SECURITY_KEYWORDS
    MANGLED_VAR_REGEX = MANGLED_VAR_REGEX
    RE_BASE64_LONG = RE_BASE64_LONG
    RE_HEX_LONG = RE_HEX_LONG
    RE_BASE64_STRICT = RE_BASE64_STRICT
    RE_BASE64_WITH_WS = RE_BASE64_WITH_WS
    RE_BOT_TOKEN = RE_BOT_TOKEN
    RE_SO_LIB = RE_SO_LIB
    RE_HEX_KEY = RE_HEX_KEY
    RE_WALLET_BTC = RE_WALLET_BTC
    RE_WALLET_ETH = RE_WALLET_ETH
    RE_WALLET_TON = RE_WALLET_TON
    RE_WALLET_TRX = RE_WALLET_TRX
    RE_2FA_CODE_KEYWORD = RE_2FA_CODE_KEYWORD
    RE_COMMENT_B64 = RE_COMMENT_B64
    RE_IPV4_C2 = RE_IPV4_C2
    scan_plugin_code = scan_plugin_code
    _calculate_security_score = _calculate_security_score
    _scan_v4 = _scan_v4
    _scan_embedded_dex = _scan_embedded_dex
    _scan_embedded_so = _scan_embedded_so
    _extract_dex_bytes = _extract_dex_bytes
    _disassemble_dex_tables = _disassemble_dex_tables
    _perform_file_scan = _perform_file_scan
    _perform_elyx_scan = _perform_elyx_scan
    _scan_file_and_show_alert = _scan_file_and_show_alert
    _is_elyx_plugin = _is_elyx_plugin
    _parse_yaml_simple = staticmethod(_parse_yaml_simple)
    _read_elyx_metadata = _read_elyx_metadata
    _read_elyx_metadata_from_file = _read_elyx_metadata_from_file
    _unpack_recursive_payloads = _unpack_recursive_payloads
    _resolve_string_decoders = _resolve_string_decoders
    _extract_deobfuscated_payloads = _extract_deobfuscated_payloads
    _extract_remote_payloads = _extract_remote_payloads
    _analyze_obfuscation = _analyze_obfuscation
    _is_safe_imp = classmethod(_is_safe_imp)
    _is_known_binary_asset = staticmethod(_is_known_binary_asset)
    _is_safe_ast_node = _is_safe_ast_node
    _safe_sandbox_import = _safe_sandbox_import
    _has_stager_call = staticmethod(_has_stager_call)
    _count_ops = _count_ops
