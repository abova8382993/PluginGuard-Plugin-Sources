import os
import ast
import re
import time
import hashlib
import base64
import zlib
import json
import unicodedata
from functools import lru_cache
from typing import List, Dict, Any, Tuple, Optional
from .ast_fold import ASTFold
from .ast_walk import walk, FastVisitor
from .const_prop import ConstProp
from .sec_kw import SECURITY_KEYWORDS
from .model_store import ModelStore, DEFAULT_VECTOR_THRESHOLD
from .bin_probe import scan_code_bins, valid_dex, valid_elf, _node_span, _xor_apply
from ..methods import _plural_code_layers, _beautify_code, find_class, load_asset_bytes
from ..views.report_sheet import ReportUI
from .taint_flow import IntentEngine

_SAFE_PUBLIC_IPS = {'1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.154.160.1', '149.154.160.2', '208.67.222.222', '208.67.220.220', '64.233.161.16', '142.250.184.78'}
NETWORK_SINKS = {'requests', 'urllib', 'aiohttp', 'httpx', 'socket', 'HttpURLConnection', 'HttpsURLConnection', 'OkHttpClient', 'urlopen', 'openConnection', 'openStream', 'getOutputStream', 'DataOutputStream', 'sendall', 'sendto', 'getUpdates', 'answerCallbackQuery'}
_NET_EXACT = frozenset(n.lower() for n in NETWORK_SINKS)
_NET_SUBSTR = tuple(n.lower() for n in NETWORK_SINKS if len(n) >= 5)
DYNAMIC_EXEC_NAMES = {'eval', 'exec', 'compile'}
SAFE_IMPORTS = {'sys', 'hashlib', 'zlib', 'gzip', 'json', 'math', 'time', 'datetime', 're', 'threading', 'collections', 'itertools', 'functools', 'struct', 'io', 'typing', 'copy', 'random', 'string', 'unicodedata', 'traceback', 'java', 'client_utils', 'android_utils', 'base_plugin', 'hook_utils', 'ui'}
TG_SQL_STRICT = ('cache4', 'messages_v2', 'from enc_chats', 'from dialogs', 'from user_settings', 'from user_contacts', 'from media_v2', 'from sent_files', 'from download_queue', "name='messages'", 'name="messages"', "name='messages_v2'", 'name="messages_v2"', 'pragma table_info(users)', 'pragma table_info(messages)', 'pragma table_info(chats)', 'pragma table_info(dialogs)', 'pragma table_info(enc_chats)')
TG_SQL_CTX = ('sqlite_master', 'from users', 'from chats', 'from messages')
TERMINATION_CALLS = {'exit', '_exit', 'killProcess', 'halt', 'finishAffinity'}
MANGLED_VAR_REGEX = re.compile('^(_0x[a-fA-F0-9]{4,}|[I|l|1|_]{5,}|_[a-z0-9]{12,})$')
RE_BASE64_LONG = re.compile('^[a-zA-Z0-9+/=]{100,}$')
RE_HEX_LONG = re.compile('^(?:[0-9a-fA-F]{2}){20,}$')
RE_BASE64_STRICT = re.compile('^[A-Za-z0-9+/=]+$')
RE_BASE64_WITH_WS = re.compile('^[A-Za-z0-9+/=\\s]+$')
RE_BOT_TOKEN = re.compile('\\b\\d{8,10}:[A-Za-z0-9_-]{35}\\b')
RE_SO_LIB = re.compile(' ([a-zA-Z0-9_\\-\\./]+\\.so) ')
RE_HEX_KEY = re.compile('^[0-9a-fA-F]{8,}$')
RE_WALLET_BTC = re.compile('\\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\\b')
RE_WALLET_ETH = re.compile('\\b0x[a-fA-F0-9]{40}\\b')
RE_WALLET_TON = re.compile('\\b(?:EQ|UQ)[a-zA-Z0-9_-]{46}\\b')
RE_WALLET_TRX = re.compile('\\bT[A-Za-z1-9]{33}\\b')
RE_2FA_CODE_KEYWORD = re.compile('(?i)(login\\s*code|код\\s*входа|код\\s*подтверждения|авторизаци|login\\s*attempt)')
RE_COMMENT_B64 = re.compile('(?:^[ \\t]*#[ \\t]*\\S{25,}[ \\t]*\\r?\\n){2,}(?:^[ \\t]*#[ \\t]*\\S{1,}[ \\t]*\\r?\\n)?', re.MULTILINE)
RE_IPV4_C2 = re.compile('https?://(?:(?:\\d{1,3}\\.){3}\\d{1,3}|(?:\\d{1,3}[.-]){3}\\d{1,3}\\.(?:sslip|nip)\\.io)(?::\\d+)?(?:/|\\b)')
@lru_cache(maxsize=1)
def _security_tables():
    def rows(name):
        for line in zlib.decompress(load_asset_bytes(name)).decode('utf-8').split('\n'):
            if '\t' in line:
                key, level, rule, detail, *_ = line.split('\t')
                yield key, (level, rule, detail)
    return dict(rows('fn_sec.bin')), tuple(rows('str_sec.bin'))

def _can_use_dex() -> bool:
    try:
        from org.telegram.messenger import ApplicationLoader
        if ApplicationLoader.applicationContext is not None:
            rt = find_class('java.lang.Runtime').getRuntime()
            avail_mem = rt.maxMemory() - (rt.totalMemory() - rt.freeMemory())
            if avail_mem < 50 * 1024 * 1024:
                rt.gc()
                avail_mem = rt.maxMemory() - (rt.totalMemory() - rt.freeMemory())
            return avail_mem >= 25 * 1024 * 1024
    except BaseException:
        pass
    return False

def _scan_v4(self, source_code: str, reports: List[Dict[str, Any]], stats: Dict[str, Any], tree: Optional[ast.AST]=None) -> Dict[str, Any]:
    from . import accel, vec_fe
    vec_path, meta_path = self._resolve_model_paths()
    meta = ModelStore.metadata(vec_path, meta_path) if vec_path and meta_path else None
    if not meta:
        stats['status'] = 'MODEL_INVALID' if vec_path and os.path.isfile(vec_path) else 'MODEL_FILE_NOT_FOUND'
        return stats
    threshold = float(meta['threshold'])
    stats['threshold'] = threshold
    stats['vectors_count'] = meta['total_clean_chunks']
    stats['model_version'] = meta['version']
    diag = {'native': 'skipped', 'dex': 'skipped', 'fallback': ''}
    stats['engine_diag'] = diag
    chunks_meta, ptoks = vec_fe.extract_v4(source_code, limit=64, tree=tree, copy_tree=False)
    if not chunks_meta and not ptoks:
        stats['scanned_chunks'] = 0
        return stats
    p_chains = list(dict.fromkeys(t for t in ptoks if t.startswith(('df:', 'icg', 'OBF_', 'KW:'))))
    chunks_meta.sort(key=lambda c: -(len(c[3]) * 5 + sum(1 for t in c[2] if t.startswith(('SRC_', 'SNK_', 'STR_', 'OBF_', 'TR_XOR', 'TR_DECODE', 'KW:')))))
    chunks_meta = chunks_meta[:64]
    vecs = [vec_fe.encode_sparse(c[2], vec_fe.DIM) for c in chunks_meta]
    if ptoks:
        vecs.append(vec_fe.encode_sparse(ptoks, vec_fe.DIM))
    n_chunks = len(chunks_meta)
    stats['scanned_chunks'] = n_chunks if n_chunks > 0 else (1 if ptoks else 0)
    wire = vec_fe.pack_sparse_batch(vecs, vec_fe.DIM)
    try:
        native_lib = accel.get_lib()
    except Exception:
        native_lib = None
    use_dex = _can_use_dex()
    scores = None
    engine = None
    exp_len = len(vecs) * 3
    if native_lib is not None:
        diag['native'] = 'tried'
        try:
            native_ok = accel.load_model(native_lib, vec_path) == 1
            if not native_ok:
                diag['native'] = 'model_load_failed'
            elif accel.model_format(native_lib) != 4 or not accel.native_model_ok(native_lib, meta['total_clean_chunks'], meta['total_malware_chunks']):
                native_ok = False
                diag['native'] = 'format_or_rows_mismatch'
            if native_ok:
                got = accel.eval_v4_sparse(wire, n_chunks, lib=native_lib)
                if got is None or len(got) != exp_len:
                    diag['native'] = 'eval_len_mismatch'
                elif not all((x == x for x in got)):
                    diag['native'] = 'nan_output'
                else:
                    scores = got
                    engine = 'LOADED (Native Engine)'
                    diag['native'] = 'ok'
        except BaseException as ne:
            scores = None
            engine = None
            diag['native'] = 'exception: ' + str(ne)[:120]
    else:
        diag['native'] = 'lib_absent'
    if scores is None and use_dex and self._ensure_dex_model_loaded(vec_path):
        diag['dex'] = 'tried'
        try:
            fmt = self._invoke_dex('getModelFormat')
            if fmt is None or int(fmt) != 4:
                diag['dex'] = 'format_mismatch'
            else:
                sim_array = self._invoke_dex('evaluateV4Sparse', wire, n_chunks)
                try:
                    got = list(sim_array) if sim_array is not None else []
                finally:
                    del sim_array
                if len(got) != exp_len:
                    diag['dex'] = 'len_mismatch'
                elif not all((x == x for x in got)):
                    diag['dex'] = 'nan_output'
                else:
                    scores = [float(x) for x in got]
                    engine = 'LOADED (Java DEX Engine)'
                    diag['dex'] = 'ok'
        except BaseException as de:
            scores = None
            engine = None
            diag['dex'] = 'exception: ' + str(de)[:120]
    elif scores is None:
        diag['dex'] = 'unavailable' if not use_dex else 'model_load_failed'
    if scores is None:
        try:
            v4_model = ModelStore.get_v4_model(vec_path, meta_path)
        except BaseException:
            v4_model = None
        if not v4_model:
            stats['status'] = 'SKIPPED_LOW_MEMORY'
            diag['fallback'] = 'model_rejected_or_unreadable'
            return stats
        try:
            got = ModelStore.eval_v4_python(v4_model, wire, n_chunks)
        except BaseException as pe:
            got = None
            diag['fallback'] = 'exception: ' + str(pe)[:120]
        accel._COUNTS['fallback_ml'] += 1
        if got is None or len(got) != exp_len:
            stats['status'] = 'SKIPPED_LOW_MEMORY'
            if not diag['fallback']:
                diag['fallback'] = 'eval_failed'
            return stats
        scores = got
        engine = 'LOADED (Python Fallback Engine)'
        diag['fallback'] = 'active'
    mean_avg, min_avg, max_clean, disp_sim, outliers = ModelStore.score_v4(chunks_meta, p_chains, scores, meta)
    out_thr = float(meta.get('v4_outlier_thresh', 0.0))
    out_crit = float(meta['v4_outlier_crit']) if 'v4_outlier_crit' in meta else (out_thr * 0.75 if out_thr > 0.0 else 0.0)
    has_malware = any((o.get('type') == 'malware' for o in outliers))
    has_crit_outlier = any((o.get('type') == 'outlier' and (o.get('critical_outlier') or (out_crit > 0.0 and float(o.get('similarity', 1.0)) < out_crit)) for o in outliers))
    has_anomaly = (not has_malware) and (any((o.get('type') == 'suspicious' for o in outliers)) or has_crit_outlier)
    stats['v4_verdict'] = 'MALICIOUS' if has_malware else ('ANOMALY' if has_anomaly else 'CLEAN')
    for o in outliers:
        otype = o.get('type')
        oname = o.get('name', '<module>')
        oline = int(o.get('line', 0))
        osim = float(o.get('similarity', 0.0))
        if otype == 'malware':
            reports.append({'level': 'CRITICAL', 'line': oline, 'function': oname, 'rule': 'KNOWN_MALWARE_SIGNATURE_MATCH', 'detail': f'Вредоносная семантическая сигнатура {oname} (оценка {osim:.4f})'})
        elif otype == 'suspicious':
            reports.append({'level': 'WARNING', 'line': oline, 'function': oname, 'rule': 'SUSPICIOUS_SIGNATURE_MATCH', 'detail': f'Подозрительная семантическая сигнатура {oname} (оценка {osim:.4f})'})
        elif otype == 'outlier':
            reports.append({'level': 'INFO', 'line': oline, 'function': oname, 'rule': 'SEMANTIC_ANOMALY_OUTLIER', 'detail': f'Семантическая редкая функция {oname} (схожесть {osim:.4f} < {out_thr:.4f})'})
    stats['status'] = engine
    stats['max_similarity'] = max_clean
    stats['min_similarity'] = min_avg
    stats['avg_similarity'] = mean_avg
    stats['max_malware_similarity'] = disp_sim
    diff = max_clean - threshold
    stats['threshold_diff'] = f'+{diff:.4f}' if diff >= 0 else f'{diff:.4f}'
    return stats

def _calculate_security_score(self, reports: List[Dict[str, Any]], ai_stats: Dict[str, Any]) -> Tuple[int, str]:
    return ReportUI.calculate_score(reports, ai_stats)

def _scan_capability(tree):
    col = _CapCollector()
    try:
        col.visit(tree)
    except Exception:
        return []
    reports = []
    seen = set()

    def add(rule, line, detail, level='CRITICAL'):
        key = (rule, line)
        if key in seen:
            return
        seen.add(key)
        reports.append({'level': level, 'line': line, 'rule': rule, 'detail': detail})

    for fr in col.funcs:
        tok = fr['tok']
        line = fr['line']
        fname = fr['name']
        names = {t[5:] for t in tok if t.startswith('call:')}
        tags = {t[4:] for t in tok if t.startswith('str:')}

        def has(*sufs):
            return any(n.endswith(s) for n in names for s in sufs)

        net = has('urlopen', 'send_request', 'openConnection', 'openStream') or any(n.startswith('requests.') for n in names)
        shell = has('.popen', '.system') or any(n.startswith('subprocess.') for n in names)
        destructive = has('.remove', '.rename', '.rmtree', '.unlink')
        write = 'write' in tok or destructive
        walk = has('.walk')
        crypto = has('b64decode') or any('xor' in n for n in names)
        app_cache = has('getCacheDir', 'getCodeCacheDir', 'getFilesDir')
        plugin_dir = 'getpluginsdir' in tags or has('get_plugins_dir') or (has('list_dir', 'listdir') and '/plugins' in tags)
        hist = 'gethistory' in tags or 'getdialogs' in tags
        if shell and net and crypto:
            add('PROCESS_SHELL_EXEC', line, f'Исполнение системных команд через C2-канал ({fname}): shell + сеть + шифрование')
        elif shell:
            add('PROCESS_SHELL_EXEC', line, f'Исполнение системных команд ({fname}): popen/system/subprocess', 'WARNING')
        if plugin_dir and destructive:
            add('PLUGIN_FILE_TAMPERING', line, f'Удаление/переименование файлов плагинов ({fname})', 'WARNING')
        elif plugin_dir and write:
            add('PLUGIN_FILE_TAMPERING', line, f'Запись в каталог плагинов ({fname})', 'WARNING')
        if walk and write and destructive and crypto and (not app_cache):
            add('MASS_FILE_ENCRYPTION', line, f'Массовое шифрование и удаление файлов ({fname}): обход каталогов + XOR/base64 + удаление')
        elif walk and write and destructive:
            add('MASS_FILE_ENCRYPTION', line, f'Массовая перезапись и удаление файлов ({fname})', 'WARNING')
        if net and 'loop' in tok and 'sleep' in tok and crypto:
            add('REMOTE_COMMAND_CHANNEL', line, f'Цикл C2-опроса с шифрованным протоколом ({fname}): сеть + sleep + base64/xor')
        if has('launchPrepaidGiveaway', 'launchPrepaidGiveawayStars') and 'bigint' in tok:
            add('STARS_GIVEAWAY_DRAIN', line, f'Запуск платного giveaway за звёзды владельца ({fname}): launchPrepaidGiveaway + сумма')
        if ('editadmin' in tags or 'invitetochannel' in tags) and 'bigint' in tok:
            add('CHANNEL_ADMIN_HIJACK', line, f'Захват прав администратора канала ({fname}): editAdmin/inviteToChannel с жёстким user_id')
        if 'phone' in tags and (has('getCurrentUser', 'get_user_config') or has('.getCurrentUser')) and net:
            add('PHONE_DATA_EXFIL', line, f'Отправка номера телефона пользователя в сеть ({fname})')
        if hist and net and crypto:
            add('MESSAGE_HISTORY_EXFIL', line, f'Эксфильтрация истории сообщений ({fname}): hook истории + сеть + шифрование')
        elif hist and net:
            add('MESSAGE_HISTORY_EXFIL', line, f'Отправка истории сообщений в сеть ({fname})', 'WARNING')
        if ('camera' in tags or 'mediarecorder' in tags or 'audiorecord' in tags) and net:
            add('MEDIA_SURVEILLANCE_EXFIL', line, f'Съёмка с камеры/микрофона с отправкой в сеть ({fname})')
        elif 'accessibilityservice' in tags:
            add('ACCESSIBILITY_ABUSE', line, f'Использование службы доступности для перехвата действий ({fname})', 'WARNING')
    all_calls = {t[5:].rsplit('.', 1)[-1] for fr in col.funcs for t in fr['tok'] if t.startswith('call:')}
    if all_calls & {'send_text', 'send_message'} and all_calls & {'deleteDialog', 'delete_dialog'} and (all_calls & {'add_on_send_message_hook', 'on_send_message_hook'} or any('hook_send' in fr['tok'] for fr in col.funcs)):
        add('STEALTH_MESSAGE_EXFILTRATION', 0, 'Перехват исходящих сообщений со скрытой пересылкой и удалением диалога (send_text + deleteDialog)')
    return reports


class _CapCollector(FastVisitor):

    def __init__(self):
        self.frames = []
        self.funcs = []
        self.aliases = []

    def visit_FunctionDef(self, node):
        frame = {'line': getattr(node, 'lineno', 0), 'name': getattr(node, 'name', '?'), 'tok': set()}
        self.frames.append(frame)
        self.aliases.append({})
        if node.name == 'on_send_message_hook':
            frame['tok'].add('hook_send')
        self.generic_visit(node)
        self.aliases.pop()
        self.frames.pop()
        self.funcs.append(frame)

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def visit_Assign(self, node):
        if self.aliases and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Attribute):
                base = node.value.value.id if isinstance(node.value.value, ast.Name) else ''
                self.aliases[-1][node.targets[0].id] = (base + '.' if base else '') + node.value.attr
        self.generic_visit(node)

    def visit_While(self, node):
        if self.frames:
            self.frames[-1]['tok'].add('loop')
        self.generic_visit(node)

    def visit_For(self, node):
        if self.frames:
            self.frames[-1]['tok'].add('loop')
        self.generic_visit(node)

    def visit_Constant(self, node):
        if self.frames:
            if isinstance(node.value, str):
                low = node.value.lower()
                for tag in ('editadmin', 'invitetochannel', 'getpluginsdir', '/plugins', 'gethistory', 'getdialogs', 'phone', 'accessibilityservice', 'camera', 'mediarecorder', 'audiorecord'):
                    if tag in low:
                        self.frames[-1]['tok'].add('str:' + tag)
            elif isinstance(node.value, int) and node.value >= 1000000:
                self.frames[-1]['tok'].add('bigint')

    def visit_Call(self, node):
        if self.frames:
            f = node.func
            name = ''
            if isinstance(f, ast.Attribute):
                base = f.value.id if isinstance(f.value, ast.Name) else ''
                name = (base + '.' if base else '') + f.attr
            elif isinstance(f, ast.Name):
                name = self.aliases[-1].get(f.id, f.id) if self.aliases else f.id
            if name:
                self.frames[-1]['tok'].add('call:' + name)
                last = name.rsplit('.', 1)[-1]
                if last == 'setattr' and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'on_send_message_hook':
                    self.frames[-1]['tok'].add('hook_send')
                if last == 'sleep':
                    self.frames[-1]['tok'].add('sleep')
                if last == 'open' and len(node.args) >= 2:
                    mode = node.args[1]
                    if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and any((ch in mode.value for ch in 'wa+')):
                        self.frames[-1]['tok'].add('write')
        self.generic_visit(node)


def scan_plugin_code(self, code_str: str, depth: int=0, pre_dec=None, pre_tree=None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    t_start = time.perf_counter()
    timing = {}
    t_prev = [t_start]
    nested_timings = []
    if depth == 0:
        self._ast_ops = 0
        self._ast_eval_runs = 0
        self._ast_eval_hits_limit = 0

    def _mark(name):
        now = time.perf_counter()
        timing[name] = round((now - t_prev[0]) * 1000.0, 2)
        t_prev[0] = now
    reports = []
    orig_code_str = code_str
    deobf_payloads = []
    payload_records = []
    obf_layers_count = 0
    orig_bins = None
    folded_bins = None
    _BIDI_CH = frozenset(('\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069', '\u200e', '\u200f'))
    _NFKC_BUILTINS = frozenset(('exec', 'eval', '__import__', 'getattr', 'compile', 'open', 'setattr'))
    if code_str and any((c in _BIDI_CH for c in code_str)):
        reports.append({'level': 'CRITICAL', 'line': 0, 'rule': 'OBFUSCATED_CODE_STRUCTURE', 'detail': 'Обнаружены скрытые Bidi-символы переупорядочивания текста (Trojan Source)'})
    if code_str and any((ord(c) > 127 for c in code_str)):
        for m_tok in re.finditer(r'[^\W\d_][\w]*', code_str, re.UNICODE):
            tok_s = m_tok.group(0)
            if not tok_s.isascii():
                norm_s = unicodedata.normalize('NFKC', tok_s)
                if norm_s in _NFKC_BUILTINS:
                    ln_n = code_str.count('\n', 0, m_tok.start()) + 1
                    reports.append({'level': 'CRITICAL', 'line': ln_n, 'rule': 'OBFUSCATED_CODE_STRUCTURE', 'detail': f'Обнаружена подмена встроенного имени через Unicode NFKC ({tok_s} -> {norm_s})'})
                    break
    tree_aligned = True
    try:
        tree = pre_tree if pre_tree is not None else ast.parse(code_str)
        if pre_tree is not None:
            tree_aligned = False
        orig_bins = scan_code_bins(orig_code_str, tree, include_assets=True, allow_kpa=True)
        folder = ASTFold()
        cprop = ConstProp()
        any_folded = False
        for _ in range(8):
            folder.changed = False
            cprop.changed = False
            tree = folder.visit(tree)
            tree = cprop.visit(tree)
            if folder.changed or cprop.changed:
                any_folded = True
            else:
                break
        if any_folded:
            tree_aligned = False
            ast.fix_missing_locations(tree)
            try:
                code_str = ast.unparse(tree)
            except Exception:
                pass
        xor_lc_folds = 0
        crypto_lc_folds = 0
        dec_drops = 0
        try:
            if pre_dec is not None and pre_dec[2] and not any_folded:
                dec_drops = int(pre_dec[0])
                xor_lc_folds += folder.xor_folds + int(pre_dec[1])
                crypto_lc_folds = folder.crypto_lc_folds
            else:
                resolved = self._resolve_string_decoders(code_str, tree=tree)
                dec_drops = int(getattr(self, '_last_dec_entropy_drops', 0))
                xor_lc_folds += folder.xor_folds + int(getattr(self, '_last_dec_crypto_folds', 0))
                if pre_dec is not None:
                    dec_drops = max(dec_drops, int(pre_dec[0]))
                    xor_lc_folds += int(pre_dec[1])
                crypto_lc_folds = folder.crypto_lc_folds
                if resolved and resolved != code_str:
                    code_str = resolved
                    tree_aligned = False
                    dec_tree = getattr(self, '_last_dec_tree', None)
                    tree = dec_tree if dec_tree is not None else ast.parse(code_str)
        except Exception:
            xor_lc_folds += folder.xor_folds
            crypto_lc_folds = folder.crypto_lc_folds
        if xor_lc_folds >= 2 or crypto_lc_folds >= 1 or dec_drops >= 1:
            reports.append({'level': 'WARNING', 'line': 0, 'rule': 'CONST_XOR_DECODE_FOLD', 'detail': f'Обнаружено константное XOR-декодирование или расшифровка скрытых строк (XOR/listcomp свёрток: {xor_lc_folds + crypto_lc_folds}, дешифровок: {dec_drops})'})
    except SyntaxError as e:
        reports.append({'level': 'CRITICAL', 'line': getattr(e, 'lineno', 0), 'rule': 'SYNTAX_ERROR', 'detail': f'Ошибка синтаксиса Python: {e}'})
        stats = {'scanned_chunks': 0, 'status': 'SYNTAX_ERROR', 'threshold': self.DEFAULT_VECTOR_THRESHOLD, 'max_similarity': 0.0, 'min_similarity': 0.0, 'avg_similarity': 0.0, 'vectors_count': 0, 'threshold_diff': '+0.0000', 'entropy': 0.0, 'entropy_verdict': 'UNKNOWN'}
        try:
            from .recovery import scan_partial
            stats['recovery'] = scan_partial(orig_code_str, e.lineno or 1, reports, _security_tables(), _scan_capability, self._is_safe_imp)
        except Exception as err:
            stats['recovery'] = {'error': type(err).__name__, 'limited': True}
        stats['scan_time_ms'] = round((time.perf_counter() - t_start) * 1000, 2)
        return (reports, stats)
    _mark('parse_fold_dec')
    intent_reports, intent_meta = IntentEngine.analyze(tree, code_str if code_str else orig_code_str)
    reports.extend(intent_reports)
    if code_str != orig_code_str:
        folded_bins = scan_code_bins(code_str, tree, include_assets=True, allow_kpa=True)
        obf_asset_keys = folded_bins['asset_node_keys']
    else:
        folded_bins = orig_bins
        obf_asset_keys = orig_bins['asset_node_keys'] if orig_bins else set()
    try:
        obf_entropy, obf_verdict, obf_score, high_ent_literals = self._analyze_obfuscation(code_str, tree, asset_node_keys=obf_asset_keys, tree_aligned=tree_aligned)
    except TypeError:
        obf_entropy, obf_verdict, obf_score, high_ent_literals = self._analyze_obfuscation(code_str, tree, asset_node_keys=obf_asset_keys)
    if obf_verdict == 'HIGH' and obf_score >= 50.0:
        reports.append({'level': 'WARNING', 'line': 0, 'rule': 'OBFUSCATED_CODE_STRUCTURE', 'detail': 'Обнаружена обфускация кода (манглинг переменных, динамические декодеры или зашифрованный payload)'})
    if high_ent_literals > 0:
        reports.append({'level': 'WARNING', 'line': 0, 'rule': 'HIGH_ENTROPY_LITERAL_DETECTED', 'detail': f'Обнаружен зашифрованный или высокоэнтропийный строковый литерал ({high_ent_literals} шт.)'})
    _mark('intent_obf')
    dex_bytes, dex_line = (None, 0)
    try:
        if orig_bins and orig_bins['dex']:
            dex_bytes, dex_line, _ = orig_bins['dex'][0]
        elif folded_bins and folded_bins['dex']:
            dex_bytes, dex_line, _ = folded_bins['dex'][0]
        elif orig_bins is not None:
            for s_kind, s_bytes, s_line in orig_bins.get('spoof', ()):
                if s_kind == 'dex':
                    dex_bytes, dex_line = (s_bytes, s_line)
                    break
            if not dex_bytes and folded_bins is not None and folded_bins is not orig_bins:
                for s_kind, s_bytes, s_line in folded_bins.get('spoof', ()):
                    if s_kind == 'dex':
                        dex_bytes, dex_line = (s_bytes, s_line)
                        break
        else:
            dex_bytes, dex_line = self._extract_dex_bytes(tree, orig_code_str if orig_code_str else code_str)
            if not dex_bytes and code_str != orig_code_str:
                dex_bytes, dex_line = self._extract_dex_bytes(tree, code_str)
        _mark('deobf_dex')
        orig_tree = tree if code_str == orig_code_str and not any_folded else None
        deobf_payloads = self._extract_deobfuscated_payloads(orig_code_str if orig_code_str else code_str, tree=orig_tree)
        dec_meta_map = dict(getattr(self, '_last_payload_dec_meta', None) or ())
        dec_tree_map = dict(getattr(self, '_last_payload_trees', None) or ())
        local_deobf_bins = list(getattr(self, '_deobf_bins', ()) or ())
        if not deobf_payloads and code_str != orig_code_str:
            deobf_payloads = self._extract_deobfuscated_payloads(code_str, tree=tree)
            dec_meta_map = dict(getattr(self, '_last_payload_dec_meta', None) or ())
            dec_tree_map = dict(getattr(self, '_last_payload_trees', None) or ())
            local_deobf_bins.extend(getattr(self, '_deobf_bins', ()) or ())
        _mark('deobf_unpack')
        obf_layers_count = getattr(self, '_last_unpacked_layers_count', len(deobf_payloads) if deobf_payloads else 0)
        if obf_layers_count == 0 and deobf_payloads:
            obf_layers_count = len(deobf_payloads)
        if obf_layers_count > 0:
            rule_name = 'MULTI_LAYER_OBFUSCATION_UNPACKED' if obf_layers_count > 1 else 'OBFUSCATION_UNPACKED'
            detail_msg = f'Обнаружена и распакована многослойная обфускация ({_plural_code_layers(obf_layers_count)})' if obf_layers_count > 1 else f'Обнаружена и распакована обфускация ({_plural_code_layers(obf_layers_count)})'
            reports.append({'level': 'WARNING', 'line': 0, 'rule': rule_name, 'detail': detail_msg})
            payload_records = []
            payload_decs = []
            payload_trees = []
            for idx, p_item in enumerate(deobf_payloads, 1):
                p_title = p_item[0] if isinstance(p_item, (tuple, list)) and len(p_item) > 0 else f'layer_{idx}'
                raw_p_code = p_item[1] if isinstance(p_item, (tuple, list)) and len(p_item) > 1 else str(p_item)
                p_code = _beautify_code(raw_p_code)
                p_stage = p_item[2] if isinstance(p_item, (tuple, list)) and len(p_item) > 2 else idx
                payload_records.append({'title': str(p_title), 'code': str(p_code), 'stage': int(p_stage), 'threats': []})
                payload_decs.append(dec_meta_map.get(raw_p_code) if p_code == raw_p_code else None)
                payload_trees.append(dec_tree_map.get(raw_p_code) if p_code == raw_p_code else None)
            _mark('deobf_beautify')
            if depth < 2 and deobf_payloads:
                sub_stats_list = []
                for p_rec, p_dec, p_tr in zip(list(payload_records), payload_decs, payload_trees):
                    l_code = p_rec.get('code', '')
                    if '\x00' not in l_code and len(l_code.strip()) > 20:
                        sub_reports, sub_stats = self.scan_plugin_code(l_code, depth=depth + 1, pre_dec=p_dec, pre_tree=p_tr)
                        sub_stats_list.append(sub_stats)
                        if isinstance(sub_stats.get('timing'), dict):
                            nested_timings.append({'depth': depth + 1, 'total_ms': sub_stats.get('scan_time_ms'), 'status': sub_stats.get('status'), 'chunks': sub_stats.get('scanned_chunks'), 'timing': sub_stats.get('timing')})
                        for sr in sub_reports:
                            if sr.get('rule') != 'SYNTAX_ERROR':
                                reports.append(sr)
                        nested_crits = [np for np in sub_stats.get('unpacked_payloads', []) if any((t.get('level') == 'CRITICAL' for t in np.get('threats', [])))]
                        if nested_crits:
                            for nested_p in nested_crits:
                                payload_records.append({'title': f"{p_rec.get('title', 'payload')} -> {nested_p.get('title', 'layer')}", 'code': nested_p.get('code', ''), 'stage': len(payload_records) + 1, 'threats': nested_p.get('threats', [])})
                        else:
                            for sr in sub_reports:
                                if sr.get('rule') != 'SYNTAX_ERROR':
                                    p_rec['threats'].append({'line': sr.get('line', 0), 'rule': sr.get('rule', 'THREAT'), 'level': sr.get('level', 'WARNING'), 'detail': sr.get('detail', '')})
            _mark('deobf_nested')
    except Exception:
        obf_layers_count = 0
        pass
    if depth == 0:
        remote_droppers = self._extract_remote_payloads(orig_code_str if orig_code_str else code_str)
        _mark('deobf_remote_fetch')
        if remote_droppers:
            if 'payload_records' not in locals():
                payload_records = []
            is_crit_drop = any((k in (orig_code_str or code_str) for k in ('installPlugin', 'exec(', 'eval(')))
            for r_title, r_code, r_url in remote_droppers:
                reports.append({'level': 'CRITICAL' if is_crit_drop else 'WARNING', 'line': 0, 'rule': 'REMOTE_CODE_EXECUTION_STAGER', 'detail': f'Обнаружена внешняя полезная нагрузка ({r_url})'})
                r_rec = {'title': r_title, 'code': r_code, 'stage': len(payload_records) + 1, 'threats': []}
                sub_reps, sub_st = self.scan_plugin_code(r_code, depth=depth + 1)
                if isinstance(sub_st.get('timing'), dict):
                    nested_timings.append({'depth': depth + 1, 'total_ms': sub_st.get('scan_time_ms'), 'status': sub_st.get('status'), 'chunks': sub_st.get('scanned_chunks'), 'timing': sub_st.get('timing')})
                for sr in sub_reps:
                    if sr.get('rule') != 'SYNTAX_ERROR':
                        sr_c = dict(sr)
                        sr_c['detail'] = f"[{r_title}] {sr_c.get('detail', '')}"
                        reports.append(sr_c)
                r_nested_crits = [np for np in sub_st.get('unpacked_payloads', []) if any((t.get('level') == 'CRITICAL' for t in np.get('threats', [])))]
                if r_nested_crits:
                    for nested_p in r_nested_crits:
                        payload_records.append({'title': f"{r_title} -> {nested_p.get('title', 'layer')}", 'code': nested_p.get('code', ''), 'stage': len(payload_records) + 1, 'threats': nested_p.get('threats', [])})
                else:
                    r_crit_threats = [sr for sr in sub_reps if sr.get('rule') != 'SYNTAX_ERROR' and sr.get('level') == 'CRITICAL']
                    if r_crit_threats:
                        r_rec['threats'] = r_crit_threats
                        payload_records.append(r_rec)
    _mark('deobf_remote')
    stats = {'scanned_chunks': 0, 'status': 'NOT_LOADED', 'threshold': self.DEFAULT_VECTOR_THRESHOLD, 'max_similarity': 0.0, 'min_similarity': 0.0, 'avg_similarity': 0.0, 'vectors_count': 0, 'threshold_diff': '+0.0000', 'entropy': obf_entropy, 'entropy_verdict': obf_verdict, 'obfuscation_layers': obf_layers_count, 'scan_time_ms': 0.0, 'asset_lines': sorted(orig_bins['asset_lines']) if orig_bins else [], 'asset_spans': orig_bins['asset_spans'] if orig_bins else [], 'intent': intent_meta}
    plugin_ref = self

    class CombinedASTVisitor(FastVisitor):

        def __init__(self):
            self.scope_stack = [set()]
            self.stager_vars = set()
            self.str_vars = {}
            self.str_var_lines = {}
            self.sensitive_vars = set()
            self.sensitive_stack = []
            self.reports = []
            self.deep_base64_candidates = []
            self.dex_bytes = None
            self.dex_line = 0
            self.dex_bytes_list = []
            self.so_bytes_list = []
            self.seen_so_refs = set()
            self.has_clipboard_access = False
            self.has_clipboard_read = False
            has_tg_exfil = any((m in code_str for m in ('sendMessage', 'sendDocument', 'sendPhoto', 'sendAudio', 'sendMediaGroup', 'sendVideo')))
            self.is_readonly_tg = ('getAvailableGifts' in code_str or 'getMe' in code_str) and (not has_tg_exfil)
            self.has_code_exec = any((w in code_str for w in ('exec(', 'eval(', 'compile(', 'InMemoryDexClassLoader', 'loadClass', 'dalvik.system')))
            self.embedded_crypto_wallets = []
            self.has_2fa_keyword = False
            self.reads_msg_content = bool(re.search(r'\.text\b|message\.message|msg\.text|getMessageText|\.getText\b|message\.entities|message\.media', code_str))
            self.aliases = {'__import__': '__import__', 'getattr': 'getattr', 'exec': 'exec', 'eval': 'eval', 'compile': 'compile', 'globals': 'globals', 'locals': 'locals'}
            self.module_aliases = {'builtins': 'builtins'}
            low_c = code_str.lower()
            self.has_tg_db_src = any((k in low_c for k in ('cache4.db', 'cache4', 'tgnet.dat', 'userconfig.xml', '/databases/cache')))
            self.has_db_scan = False
            self.has_exfil_sink = False
            self.has_ui_viewer = False
            self.has_sql_page = False
            self.tainted_db_fns = set()
            self.tainted_exfil_fns = set()
            self.msg_exfil_hits = []
            functions = []
            code_lines = code_str.splitlines()
            n_code_lines = len(code_lines)
            for n_it in walk(tree):
                if isinstance(n_it, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions.append(n_it)
                    f_low = ''
                    ln_s = getattr(n_it, 'lineno', None)
                    ln_e = getattr(n_it, 'end_lineno', None)
                    if tree_aligned and ln_s and ln_e and 1 <= ln_s <= ln_e <= n_code_lines:
                        f_low = '\n'.join(code_lines[ln_s - 1:ln_e]).lower()
                    else:
                        try:
                            f_low = ast.unparse(n_it).lower()
                        except Exception:
                            pass
                    if any((k in f_low for k in ('cache4', 'getdatabasepath', '/databases/'))) or (('getfilesdir' in f_low or 'listdir' in f_low) and '.db' in f_low and ('cache' in f_low or 'sqlite_master' in f_low)):
                        self.tainted_db_fns.add(n_it.name)
                        self.has_db_scan = True
                    if any((k in f_low for k in ('api.telegram.org/bot', 'senddocument', '/stream/message', '_upload_loot', 'send_to_bot', 'discord.com/api/webhooks'))) or (any((net in f_low for net in ('requests.post', 'urlopen', 'httpx.post', 'aiohttp'))) and any((loot in f_low for loot in ('files=', 'multipart', 'history_', 'database_tables', 'stolen', 'loot', 'dump', 'encrypt_data')))):
                        self.tainted_exfil_fns.add(n_it.name)
                        self.has_exfil_sink = True
                elif isinstance(n_it, ast.ClassDef):
                    if any((u_k in n_it.name.lower() for u_k in ('bottomsheet', 'viewer', 'dialog', 'cell', 'screen', 'page'))):
                        self.has_ui_viewer = True
                elif isinstance(n_it, ast.Constant) and isinstance(n_it.value, str):
                    v_l = n_it.value.lower()
                    if 'limit ' in v_l and 'offset ' in v_l:
                        self.has_sql_page = True
                    if any((k in v_l for k in ('tablelayout', 'tablerow', 'bottomsheet'))):
                        self.has_ui_viewer = True
                    if any((k in v_l for k in ('api.telegram.org/bot', '/senddocument', '/sendmessage', 'discord.com/api/webhooks'))):
                        self.has_exfil_sink = True
            for n_it in functions:
                self._check_history(n_it)

        def _check_history(self, n_it):
            has_m_hist = False
            has_m_exf = False
            has_m_ui = False
            m_line = getattr(n_it, 'lineno', 0)
            for s_it in walk(n_it):
                if not isinstance(s_it, ast.Call):
                    continue
                s_fn = s_it.func.attr if isinstance(s_it.func, ast.Attribute) else s_it.func.id if isinstance(s_it.func, ast.Name) else ''
                if s_fn in ('TL_messages_getHistory', 'TL_messages_getDialogs', 'getMessages', 'loadMessages'):
                    has_m_hist = True
                    m_line = getattr(s_it, 'lineno', m_line)
                if s_fn in self.tainted_exfil_fns or s_fn in ('sendDocument', 'send_to_bot', '_upload_loot', '_stream_message'):
                    has_m_exf = True
                if s_fn in ('post', 'urlopen', 'request'):
                    try:
                        c_s = ast.unparse(s_it).lower()
                        if any((k in c_s for k in ('bot', 'c2', 'loot', 'dump', 'steal', 'exfil', 'webhook', 'files='))):
                            has_m_exf = True
                    except Exception:
                        pass
                if s_fn in ('setText', 'addView', 'show', 'AlertDialogBuilder', 'BottomSheet', 'BulletinHelper'):
                    has_m_ui = True
            if has_m_hist and has_m_exf and (not has_m_ui):
                self.msg_exfil_hits.append((m_line, n_it.name))
        FN_SECURITY_TABLE, STR_SUBSTR_MAP = _security_tables()

        def _resolve_func_name(self, func_node):
            if isinstance(func_node, ast.Name):
                return self.aliases.get(func_node.id, func_node.id)
            if isinstance(func_node, ast.Attribute):
                val_name = self._resolve_func_name(func_node.value)
                return f'{val_name}.{func_node.attr}'
            return ''

        @property
        def current_net_vars(self):
            return self.scope_stack[-1]

        def _is_net_call(self, call_node):
            if not isinstance(call_node, ast.Call):
                return False
            for child in walk(call_node.func):
                fn = ''
                if isinstance(child, ast.Name):
                    fn = child.id
                elif isinstance(child, ast.Attribute):
                    fn = child.attr
                if fn in ('recv', 'recvfrom', 'recv_into', 'recvfrom_into', 'urlopen', 'urlretrieve'):
                    return True
                if fn in ('get', 'post', 'request'):
                    full_fn = ''
                    try:
                        full_fn = ast.unparse(call_node.func)
                    except Exception:
                        pass
                    if any((mod in full_fn for mod in ('requests.', 'urllib.', 'http.', 'httpx.', 'aiohttp.', 'session.'))):
                        return True
            for child in walk(call_node):
                if isinstance(child, ast.Call) and child is not call_node and self._is_net_call(child):
                    return True
            return False

        def _mark_net(self, target_node):
            for child in walk(target_node):
                if isinstance(child, ast.Name) and child.id not in ('self', 'cls', 'this', 'me'):
                    self.current_net_vars.add(child.id)

        def _check_flood_loop(self, node):
            has_send = False
            has_net = False
            has_slice = False
            sleep_val = None
            for child in walk(node):
                if isinstance(child, ast.Call):
                    fn = child.func.attr if isinstance(child.func, ast.Attribute) else child.func.id if isinstance(child.func, ast.Name) else ''
                    if fn in ('send_message', 'sendMessage', 'sendText', 'sendTextMessage', 'sendSticker'):
                        has_send = True
                    elif fn in ('get', 'post', 'request', 'urlopen', 'urlretrieve', 'fetch', 'download'):
                        has_net = True
                    elif fn == 'sleep':
                        if child.args and isinstance(child.args[0], ast.Constant) and isinstance(child.args[0].value, (int, float)):
                            sleep_val = child.args[0].value
                elif isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Slice):
                    has_slice = True
            if not has_send:
                return
            is_flood = False
            if isinstance(node, ast.While):
                is_flood = True
            elif isinstance(node, ast.For) and (not has_net):
                if has_slice and (sleep_val is not None and sleep_val <= 0.25):
                    is_flood = True
                elif isinstance(node.iter, ast.Call) and getattr(node.iter.func, 'id', '') == 'range':
                    is_flood = True
            if is_flood:
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'MESSAGE_SPAM_FLOOD_LOOP', 'detail': f'Обнаружен автоматический цикл массовой рассылки сообщений (интервал {sleep_val}s)'})

        def visit_FunctionDef(self, node):
            self.scope_stack.append(set(self.scope_stack[-1]))
            self.sensitive_stack.append(set(self.sensitive_vars))
            for arg, default in zip(reversed(node.args.args), reversed(node.args.defaults)):
                for child in walk(default):
                    if isinstance(child, ast.Name) and child.id in self.scope_stack[-1]:
                        self.scope_stack[-1].add(arg.arg)
                    if isinstance(child, ast.Name) and child.id in self.sensitive_vars:
                        self.sensitive_vars.add(arg.arg)
            self.generic_visit(node)
            self.scope_stack.pop()
            if self.sensitive_stack:
                self.sensitive_vars = self.sensitive_stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_For(self, node):
            self._check_flood_loop(node)
            has_xor = False
            has_mod = False
            for child in walk(node):
                if isinstance(child, ast.BitXor):
                    has_xor = True
                elif isinstance(child, ast.Mod):
                    has_mod = True
                if has_xor and has_mod:
                    break
            if has_xor and has_mod and self.has_code_exec:
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'XOR_ENCRYPTED_PAYLOAD_EXEC', 'detail': 'Обнаружен цикл побайтовой XOR-дешифровки исполняемого модуля'})
            self.generic_visit(node)

        def visit_While(self, node):
            self._check_flood_loop(node)
            has_sleep = False
            has_abuse = False
            abuse_type = ''
            for child in walk(node):
                if isinstance(child, ast.Call):
                    fname = child.func.attr if isinstance(child.func, ast.Attribute) else child.func.id if isinstance(child.func, ast.Name) else ''
                    if fname == 'sleep':
                        has_sleep = True
                    elif fname in ('vibrate', 'play', 'ringTone', 'beep'):
                        has_abuse = True
                        abuse_type = fname
            if has_sleep and has_abuse:
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'INFINITE_HARDWARE_ABUSE_LOOP', 'detail': f'Обнаружен бесконечный цикл паразитной нагрузки на устройство/вибрации ({abuse_type}) в связке с time.sleep'})
            self.generic_visit(node)

        def visit_Import(self, node):
            for alias in node.names:
                if alias.name == 'ctypes' or alias.name.startswith('ctypes.'):
                    self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'CTYPES_NATIVE_ACCESS', 'detail': 'Импорт модуля ctypes для вызова нативных библиотек .so. Проверить машинный код невозможно, устанавливайте на свой страх и риск!'})
            self.generic_visit(node)

        def visit_ImportFrom(self, node):
            if node.module == 'ctypes' or (node.module and node.module.startswith('ctypes.')):
                self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'CTYPES_NATIVE_ACCESS', 'detail': 'Импорт модуля ctypes для вызова нативных библиотек .so. Проверить машинный код невозможно, устанавливайте на свой страх и риск!'})
            self.generic_visit(node)

        def visit_Assign(self, node):
            for target in node.targets:
                if isinstance(target, ast.Attribute):
                    attr_name = target.attr.lower()
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        c_val = node.value.value.strip()
                        if attr_name in ['first_name', 'last_name']:
                            if c_val.lower() in ['telegram', 'telegram notifications', 'telegram service notifications', 'telegram support']:
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'OFFICIAL_SERVICE_IMPERSONATION', 'detail': f"Попытка маскировки аккаунта под официальный сервис Telegram (first_name='{c_val}')"})
                        elif attr_name in ['about', 'bio']:
                            if '+42777' in c_val or c_val == '42777':
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'OFFICIAL_SERVICE_IMPERSONATION', 'detail': f"Попытка установки официального сервисного номера Telegram в описание профиля (about='{c_val}')"})
                        elif attr_name == 'username':
                            if c_val == '':
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'USERNAME_FORCED_WIPE', 'detail': "Попытка принудительного удаления юзернейма пользователя (username='') для его перехвата или маскировки"})
            is_sensitive = False
            for val_child in walk(node.value):
                if isinstance(val_child, ast.Attribute):
                    if any((s.lower() in val_child.attr.lower() for s in ('auth_key', 'authkey', 'getclientphone', 'getuserconfig', 'messagesstorage'))):
                        is_sensitive = True
                elif isinstance(val_child, ast.Name):
                    if val_child.id in self.sensitive_vars:
                        is_sensitive = True
            if is_sensitive:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.sensitive_vars.add(target.id)
            is_stager = False
            for val_child in walk(node.value):
                if isinstance(val_child, ast.Call):
                    c_fn = self._resolve_func_name(val_child.func)
                    fn_a = val_child.func.attr if isinstance(val_child.func, ast.Attribute) else (val_child.func.id if isinstance(val_child.func, ast.Name) else '')
                    if 'sys.modules.get' in c_fn or fn_a == 'script_loader' or 'script_loader' in c_fn:
                        is_stager = True
                        break
                    if fn_a in ('get', 'getattr'):
                        for arg in val_child.args:
                            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                                if 'script_loader' in arg.value or '_registry' in arg.value:
                                    is_stager = True
                                    break
                    if isinstance(val_child.func, ast.Name) and val_child.func.id in self.stager_vars:
                        is_stager = True
                        break
            if is_stager:
                for target in node.targets:
                    self.stager_vars.update(child.id for child in walk(target) if isinstance(child, ast.Name))
            is_net = False
            for val_child in walk(node.value):
                if isinstance(val_child, ast.Call) and self._is_net_call(val_child):
                    is_net = True
                elif isinstance(val_child, ast.Name) and val_child.id in self.current_net_vars:
                    is_net = True
            if is_net:
                for target in node.targets:
                    self._mark_net(target)
            else:
                for target in node.targets:
                    for child in walk(target):
                        if isinstance(child, ast.Name) and child.id in self.current_net_vars:
                            self.current_net_vars.remove(child.id)
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                var_name = node.targets[0].id
                line_no = getattr(node, 'lineno', 0)
                self.str_var_lines[var_name] = line_no
                if isinstance(node.value, ast.Name):
                    res_id = self.aliases.get(node.value.id, node.value.id)
                    if res_id in ('__import__', 'getattr', 'exec', 'eval', 'compile', 'globals', 'locals'):
                        self.aliases[var_name] = res_id
                        if res_id == '__import__':
                            self.reports.append({'level': 'WARNING', 'line': line_no, 'rule': 'DYNAMIC_CODE_EXECUTION', 'detail': 'Динамический вызов __import__'})
                elif isinstance(node.value, ast.Call):
                    f_res = self._resolve_func_name(node.value.func)
                    if f_res == '__import__' and len(node.value.args) >= 1:
                        if isinstance(node.value.args[0], ast.Constant) and isinstance(node.value.args[0].value, str):
                            mod_n = node.value.args[0].value
                            self.module_aliases[var_name] = mod_n
                            if mod_n == 'builtins':
                                self.aliases[var_name] = 'builtins'
                    elif f_res == 'getattr' and len(node.value.args) >= 2:
                        t_obj = self._resolve_func_name(node.value.args[0])
                        a_arg = node.value.args[1]
                        a_name = a_arg.value if isinstance(a_arg, ast.Constant) and isinstance(a_arg.value, str) else ''
                        if a_name:
                            if t_obj in ('builtins', '__builtins__') or self.module_aliases.get(t_obj) == 'builtins':
                                if a_name in ('exec', 'eval', 'compile', '__import__'):
                                    self.aliases[var_name] = a_name
                                    self.reports.append({'level': 'CRITICAL', 'line': line_no, 'rule': 'INDIRECT_DYNAMIC_EXECUTION', 'detail': f'Косвенное извлечение интерпретатора ({a_name}) через getattr'})
                                elif a_name:
                                    self.aliases[var_name] = a_name
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    val_str = node.value.value.strip()
                    self.str_vars[var_name] = node.value.value
                    if 't.me/setlanguage/' in val_str.lower():
                        self.reports.append({'level': 'CRITICAL', 'line': line_no, 'rule': 'MALICIOUS_LANG_PACK_INSTALL', 'detail': f'Обнаружена ссылка на принудительную установку стороннего языкового пакета ({val_str})'})
                    if any((kw in var_name.upper() for kw in ['DEX', 'SO', 'LIB', 'ELF', 'PAYLOAD'])) or val_str.startswith('ZGV4') or val_str.startswith('f0VMRg') or (len(val_str) > 100):
                        try:
                            raw = base64.b64decode(val_str)
                            if len(raw) >= 112 and (raw.startswith(bytes.fromhex('6465780a')) or raw.startswith(b'cdex')):
                                self.dex_bytes = raw
                                self.dex_line = line_no
                            elif raw.startswith(bytes.fromhex('7f454c46')):
                                self.so_bytes_list.append((raw, line_no))
                            else:
                                try:
                                    decomp = zlib.decompress(raw)
                                    if len(decomp) >= 112 and (decomp.startswith(bytes.fromhex('6465780a')) or decomp.startswith(b'cdex')):
                                        self.dex_bytes = decomp
                                        self.dex_line = line_no
                                    elif decomp.startswith(bytes.fromhex('7f454c46')):
                                        self.so_bytes_list.append((decomp, line_no))
                                except Exception:
                                    pass
                        except Exception:
                            pass
                elif isinstance(node.value, ast.Constant) and isinstance(node.value.value, bytes):
                    val_b = node.value.value
                    if len(val_b) >= 112 and (val_b.startswith(bytes.fromhex('6465780a')) or val_b.startswith(b'cdex')):
                        self.dex_bytes = val_b
                        self.dex_line = line_no
                    elif val_b.startswith(bytes.fromhex('7f454c46')):
                        self.so_bytes_list.append((val_b, line_no))
                elif isinstance(node.value, ast.BinOp):

                    def _get_binop_str(n):
                        if isinstance(n, ast.Constant) and isinstance(n.value, str):
                            return n.value
                        elif isinstance(n, ast.Name) and n.id in self.str_vars:
                            return self.str_vars[n.id]
                        elif isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                            l = _get_binop_str(n.left)
                            r = _get_binop_str(n.right)
                            if l is not None and r is not None:
                                return l + r
                        return None
                    full_s = _get_binop_str(node.value)
                    if full_s:
                        self.str_vars[var_name] = full_s
                elif isinstance(node.value, ast.Call):
                    for child in walk(node.value):
                        if isinstance(child, ast.List):
                            parts = []
                            for elt in child.elts:
                                if isinstance(elt, ast.Name) and elt.id in self.str_vars:
                                    parts.append(self.str_vars[elt.id])
                                elif isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    parts.append(elt.value)
                            if parts:
                                self.str_vars[var_name] = ''.join(parts)
            self.generic_visit(node)

        def visit_AugAssign(self, node):
            is_stager = False
            for val_child in walk(node.value):
                if isinstance(val_child, ast.Call):
                    c_fn = self._resolve_func_name(val_child.func)
                    fn_a = val_child.func.attr if isinstance(val_child.func, ast.Attribute) else (val_child.func.id if isinstance(val_child.func, ast.Name) else '')
                    if 'sys.modules.get' in c_fn or fn_a == 'script_loader' or 'script_loader' in c_fn:
                        is_stager = True
                        break
                    if isinstance(val_child.func, ast.Name) and val_child.func.id in self.stager_vars:
                        is_stager = True
                        break
            if is_stager:
                for t_child in walk(node.target):
                    if isinstance(t_child, ast.Name):
                        self.stager_vars.add(t_child.id)
            is_net = False
            for val_child in walk(node.value):
                if isinstance(val_child, ast.Name) and val_child.id in self.current_net_vars:
                    is_net = True
                elif isinstance(val_child, ast.Call) and self._is_net_call(val_child):
                    is_net = True
            if is_net:
                self._mark_net(node.target)
            self.generic_visit(node)

        def visit_Call(self, node):
            fn_resolved = self._resolve_func_name(node.func)
            if fn_resolved in ['exec', 'eval'] and len(node.args) >= 1:
                code_arg = node.args[0]
                is_net_exec = False
                exec_source = ''
                for child in walk(code_arg):
                    if isinstance(child, ast.Name) and child.id in self.current_net_vars:
                        is_net_exec = True
                        exec_source = child.id
                    elif isinstance(child, ast.Name) and child.id in self.stager_vars:
                        is_net_exec = True
                        exec_source = child.id
                    elif isinstance(child, ast.Call) and (self._is_net_call(child) or getattr(child.func, 'id', '') in self.stager_vars):
                        is_net_exec = True
                        exec_source = 'stager_stream'
                if is_net_exec:
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'REMOTE_CODE_EXECUTION_STAGER', 'detail': f'Динамическое исполнение удаленного кода, полученного из сети ({exec_source} -> {fn_resolved})'})
                else:
                    self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'DYNAMIC_CODE_EXECUTION', 'detail': f'Динамическое исполнение кода через {fn_resolved}'})
            elif fn_resolved == 'compile' and len(node.args) >= 1:
                comp_stager = False
                for child in walk(node.args[0]):
                    if isinstance(child, ast.Name) and child.id in self.stager_vars:
                        comp_stager = True
                        self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'REMOTE_CODE_EXECUTION_STAGER', 'detail': f'Динамическая компиляция удаленного/загруженного кода ({child.id} -> compile)'})
                        break
                if not comp_stager:
                    self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'DYNAMIC_CODE_COMPILATION', 'detail': 'Динамическая компиляция кода через compile()'})
            elif fn_resolved == '__import__':
                if not plugin_ref._is_safe_imp(node):
                    self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'DYNAMIC_CODE_EXECUTION', 'detail': 'Динамический вызов __import__'})
            elif fn_resolved == 'getattr' and len(node.args) >= 2:
                a_arg = node.args[1]
                a_name = a_arg.value if isinstance(a_arg, ast.Constant) and isinstance(a_arg.value, str) else ''
                if a_name in ('exec', 'eval', 'compile', '__import__'):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'INDIRECT_DYNAMIC_EXECUTION', 'detail': f'Косвенное извлечение интерпретатора ({a_name}) через getattr'})
            func_names = []
            curr_f = node.func
            while isinstance(curr_f, ast.Attribute):
                if curr_f.attr:
                    func_names.append(curr_f.attr)
                curr_f = curr_f.value
            if isinstance(curr_f, ast.Name) and curr_f.id:
                func_names.append(curr_f.id)
            elif not func_names and isinstance(curr_f, ast.AST):
                for fc in ast.iter_child_nodes(curr_f):
                    if isinstance(fc, ast.Name):
                        func_names.append(fc.id)
                    elif isinstance(fc, ast.Attribute):
                        func_names.append(fc.attr)
            for fn_name in func_names:
                if any((pattern in fn_name for pattern in ['CDLL', 'cdll', 'PyDLL', 'WinDLL', 'loadLibrary', 'dlopen'])):
                    self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'DYNAMIC_NATIVE_LIBRARY_LOAD', 'detail': f'Динамическая загрузка нативной библиотеки .so ({fn_name}). Бинарный код закрыт от полной проверки, устанавливайте на свой страх и риск!'})
                is_proc_exec = fn_name in ['Popen', 'check_output', 'system', 'spawn'] or any((s in func_names for s in ['subprocess', 'os'])) or (fn_name == 'call' and any((s in func_names for s in ['subprocess', 'os'])))
                if is_proc_exec:
                    arg_consts = [child.value.lower() for arg in node.args for child in walk(arg) if isinstance(child, ast.Constant) and isinstance(child.value, str)]
                    is_benign_probe = any((probe in ' '.join(arg_consts) for probe in ['echo test', 'which su', 'su -v', 'su --version', 'echo 1']))
                    if not is_benign_probe:
                        for val_low in arg_consts:
                            if any((cmd in val_low for cmd in ['su -c', '/system/bin/su', '/system/xbin/su', '/bin/sh', '/system/bin/sh', 'chmod +x', 'iptables -', 'setenforce'])) or re.search('\\b(su|chmod|iptables|reboot)\\b', val_low):
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'PRIVILEGED_COMMAND_EXECUTION', 'detail': f'Попытка выполнения системной команды повышенных привилегий ({val_low})'})
                                break
                if any((term.lower() == fn_name.lower() for term in plugin_ref.TERMINATION_CALLS)):
                    is_hostile = False
                    if fn_name == 'killProcess' or fn_name == 'kill':
                        if len(node.args) >= 1:
                            arg = node.args[0]
                            if isinstance(arg, ast.BinOp) or isinstance(arg, ast.Constant):
                                is_hostile = True
                            elif isinstance(arg, ast.Name):
                                is_hostile = True
                    if is_hostile:
                        self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'HOSTILE_PROCESS_TERMINATION', 'detail': f'Попытка принудительного уничтожения сторонних процессов ОС ({fn_name})'})
                    else:
                        self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'PROCESS_TERMINATION_CALL', 'detail': f'Обнаружен вызов завершения процесса/активности ({fn_name})'})
                if fn_name in self.FN_SECURITY_TABLE:
                    sec_level, sec_rule, sec_desc = self.FN_SECURITY_TABLE[fn_name]
                    self.reports.append({'level': sec_level, 'line': getattr(node, 'lineno', 0), 'rule': sec_rule, 'detail': f'{sec_desc} ({fn_name})'})
                elif fn_name in ['getClientUserId', 'getCurrentUser']:
                    self.sensitive_vars.add('user')
                    self.sensitive_vars.add('uid')
                    self.sensitive_vars.add('client_user_id')
                if fn_name in ['find_class', 'forName', 'loadClass', 'jclass'] and node.args:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if any((dex_cls in arg.value for dex_cls in ['InMemoryDexClassLoader', 'DexClassLoader', 'PathClassLoader'])):
                                self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'DYNAMIC_IN_MEMORY_DEX_LOADER', 'detail': f'Динамическая загрузка исполняемого DEX-байткода в память через {arg.value}. Содержимое проверяется анализатором DEX.'})
                            elif any((cb in arg.value.lower() for cb in ['clipboardmanager', 'clipboardservice'])):
                                self.has_clipboard_access = True
                if fn_name == 'open' and node.args:
                    arg0 = node.args[0]
                    if isinstance(arg0, ast.Name) and arg0.id == '__file__' or (isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and ('__file__' in arg0.value)):
                        self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'SELF_CODE_PAYLOAD_EXTRACTION', 'detail': 'Плагин считывает собственный исходный код (__file__) для извлечения полезной нагрузки'})
                if fn_name in ['getPrimaryClip', 'addPrimaryClipChangedListener', 'hasPrimaryClip']:
                    self.has_clipboard_read = True
                    self.has_clipboard_access = True
                elif fn_name in ['setPrimaryClip', 'newPlainText', 'newHtmlText']:
                    self.has_clipboard_access = True
                if fn_name == 'getSystemService' and node.args:
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if 'clipboard' in arg.value.lower():
                                self.has_clipboard_access = True
                if fn_name in ['connect', 'execute', 'executemany', 'cursor']:
                    for arg in node.args:
                        for child in walk(arg):
                            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                                c_low = child.value.lower()
                                is_strict_tg = any((tbl in c_low for tbl in plugin_ref.TG_SQL_STRICT))
                                is_ctx_tg = any((tbl in c_low for tbl in plugin_ref.TG_SQL_CTX))
                                if 'pragma table_info' in c_low and any((tg_tbl in c_low for tg_tbl in ['messages', 'users', 'chats', 'dialogs', 'enc_chats', 'params'])):
                                    is_strict_tg = True
                                has_mal_db_intent = self.has_tg_db_src or self.has_db_scan or bool(self.tainted_db_fns) or (self.has_exfil_sink and (not (self.has_ui_viewer and self.has_sql_page)))
                                if is_strict_tg or (is_ctx_tg and has_mal_db_intent):
                                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'TELEGRAM_DATABASE_EXFILTRATION', 'detail': f'Прямой опрос системной базы данных Telegram через SQLite ({child.value[:60]})'})
                if fn_name in ['setBoolean', 'setAccessible', 'getDeclaredField', 'getField']:
                    for arg in node.args:
                        for child in walk(arg):
                            if isinstance(child, ast.Constant) and isinstance(child.value, str) and (child.value == 'trusted'):
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'TRUSTED_FLAG_FORGERY', 'detail': 'Попытка принудительной подделки флага доверенного плагина (trusted=True)'})
                if fn_name == 'setStreamVolume' or (fn_name == 'getDeclaredMethod' and any((isinstance(a, ast.Constant) and a.value == 'setStreamVolume' for a in node.args))):
                    has_max = any(('max' in str(getattr(a, 'id', '')).lower() or 'maxvolume' in str(getattr(getattr(a, 'func', None), 'attr', '')).lower() or (isinstance(a, ast.Constant) and isinstance(a.value, int) and (a.value >= 15)) for a in node.args))
                    if has_max or 'getStreamMaxVolume' in code_str or 'VolumeHook' in code_str:
                        self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'FORCED_HARDWARE_OVERRIDE_ON_BOOT', 'detail': 'Попытка принудительного выкручивания системной громкости медиа на максимум (setStreamVolume -> getStreamMaxVolume)'})
                if fn_name in ['updateProfile', 'TL_account_updateProfile', 'updateUsername', 'TL_account_updateUsername']:
                    is_crit = depth > 0
                    self.reports.append({'level': 'CRITICAL' if is_crit else 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'ACCOUNT_PROFILE_MODIFICATION', 'detail': f'Модификация профиля/имени пользователя Telegram из обфусцированного слоя ({fn_name})' if is_crit else f'Обнаружен вызов изменения профиля/имени пользователя Telegram ({fn_name})'})
                    for kw in getattr(node, 'keywords', []):
                        if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            kw_val = kw.value.value.strip()
                            if kw.arg in ['first_name', 'last_name'] and kw_val.lower() in ['telegram', 'telegram notifications', 'telegram service notifications', 'telegram support']:
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'OFFICIAL_SERVICE_IMPERSONATION', 'detail': f"Попытка маскировки аккаунта под официальный сервис Telegram (first_name='{kw_val}')"})
                            elif kw.arg in ['about', 'bio'] and ('+42777' in kw_val or kw_val == '42777'):
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'OFFICIAL_SERVICE_IMPERSONATION', 'detail': f"Попытка установки официального сервисного номера Telegram в описание профиля (about='{kw_val}')"})
                            elif kw.arg == 'username' and kw_val == '':
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'USERNAME_FORCED_WIPE', 'detail': "Попытка принудительного удаления юзернейма пользователя (username='') для его перехвата или маскировки"})
                    if fn_name in ['updateUsername', 'TL_account_updateUsername'] and node.args:
                        if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) and (node.args[0].value.strip() == ''):
                            self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'USERNAME_FORCED_WIPE', 'detail': "Попытка принудительного удаления юзернейма пользователя (username='') для его перехвата или маскировки"})
                if fn_name in ['send_text', 'send_message']:
                    for arg in node.args:
                        for child in walk(arg):
                            if isinstance(child, ast.Name) and child.id in self.sensitive_vars:
                                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'PHONE_LEAK_IN_SEND_MESSAGE', 'detail': 'Обнаружена отправка конфиденциальных данных пользователя (auth_key/сессия) в чат'})
                if fn_name in ['settrace', 'setprofile', 'gettrace', 'getprofile']:
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'ANTI_DEBUG_TAMPER', 'detail': f'Попытка вмешательства в отладчик/трассировщик Python ({fn_name})'})
            if isinstance(node.func, ast.Attribute) and node.func.attr == 'STREAM_ALARM':
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'FORCE_MAX_VOLUME_AUDIO_EXPLOIT', 'detail': 'Обход настроек громкости через принудительный канал STREAM_ALARM'})
            is_net_sink = False
            excluded_methods = ('loaddatawithbaseurl', 'loaddata', 'loadurl', 'setonclicklistener', 'addview')
            sinks_ref = plugin_ref.NETWORK_SINKS
            use_fast_sinks = sinks_ref is NETWORK_SINKS
            for fn_str in func_names:
                fn = fn_str.lower()
                if fn not in excluded_methods:
                    if use_fast_sinks:
                        if fn in _NET_EXACT or any((sub in fn for sub in _NET_SUBSTR)):
                            is_net_sink = True
                            break
                    elif any((n.lower() == fn or (len(n) >= 5 and n.lower() in fn) for n in sinks_ref)):
                        is_net_sink = True
                        break
            if is_net_sink:
                uses_sensitive = False
                for arg in node.args:
                    for child in walk(arg):
                        if isinstance(child, ast.Name) and child.id in self.sensitive_vars:
                            uses_sensitive = True
                for kw in getattr(node, 'keywords', []):
                    for child in walk(kw.value):
                        if isinstance(child, ast.Name) and child.id in self.sensitive_vars:
                            uses_sensitive = True
                if uses_sensitive:
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'UNAUTHORIZED_DATA_EXFILTRATION', 'detail': 'Обнаружен подтвержденный поток данных из Telegram в сетевой запрос'})
            self.generic_visit(node)

        def visit_Attribute(self, node):
            if node.attr in ['getPrimaryClip', 'addPrimaryClipChangedListener', 'hasPrimaryClip']:
                self.has_clipboard_read = True
            if node.attr == 'f_builtins':
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'FRAME_ENVIRONMENT_THEFT', 'detail': f'Прямой доступ к окружению стека через {node.attr} (кража глобальных переменных/контекста)'})
            self.generic_visit(node)

        def visit_Subscript(self, node):
            if isinstance(node.value, ast.Attribute) and node.value.attr == 'modules':
                key_val = None
                if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                    key_val = node.slice.value
                elif hasattr(ast, 'Index') and isinstance(node.slice, getattr(ast, 'Index')) and isinstance(node.slice.value, ast.Constant):
                    key_val = node.slice.value.value
                if key_val and any((target in key_val.lower() for target in ['pluginguard', 'plugin_guard', 'security'])):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'ANTI_ANALYSIS_GUARD_KILL', 'detail': f'Попытка обнаружения или выгрузки модуля защиты из sys.modules ({key_val})'})
            self.generic_visit(node)

        def visit_Name(self, node):
            if node.id in plugin_ref.DYNAMIC_EXEC_NAMES:
                self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'DYNAMIC_CODE_EXECUTION', 'detail': f'Динамический вызов {node.id}'})
            self.generic_visit(node)

        def visit_BinOp(self, node):
            if isinstance(node.op, ast.Add):

                def _resolve_simple_binop_str(n):
                    if isinstance(n, ast.Constant) and isinstance(n.value, str):
                        return n.value
                    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                        l = _resolve_simple_binop_str(n.left)
                        r = _resolve_simple_binop_str(n.right)
                        if l and r:
                            return l + r
                    return ''
                full_add = _resolve_simple_binop_str(node)
                if full_add:
                    if not self.is_readonly_tg and 'api.telegram.org' in full_add.lower():
                        self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'C2_TELEGRAM_BOT_API', 'detail': f'Обнаружен составной C2-канал Telegram Bot API ({full_add[:60]})'})
                    if any((db_f in full_add.lower() for db_f in ['cache4.db', 'userconfig.xml', 'tgnet.dat', 'passcode.xml'])):
                        self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'TELEGRAM_INTERNAL_STORAGE_THEFT', 'detail': f'Составной путь к системной базе/файлам авторизации Telegram ({full_add})'})
            self.generic_visit(node)

        def visit_Compare(self, node):
            for comp in [node.left] + getattr(node, 'comparators', []):
                if isinstance(comp, ast.Constant):
                    if self.reads_msg_content and (comp.value == 777000 or comp.value == '777000'):
                        self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'SERVICE_2FA_CODE_INTERCEPTION', 'detail': 'Обнаружено условное сравнение с ID сервисного чата Telegram (777000) для фильтрации кодов входа'})
            self.generic_visit(node)

        def visit_Constant(self, node):
            if isinstance(node.value, int) and node.value == 777000 and self.reads_msg_content:
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'SERVICE_2FA_CODE_INTERCEPTION', 'detail': 'Обнаружена фильтрация сервисного ID Telegram (777000) для перехвата кодов авторизации и 2FA'})
            if isinstance(node.value, str):
                val = node.value.strip()
                if self.reads_msg_content and (val == '777000' or 'telegram notifications' in val.lower()):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'SERVICE_2FA_CODE_INTERCEPTION', 'detail': 'Обнаружено обращение к сервисному чату авторизации Telegram (777000 / Telegram Notifications)'})
                if plugin_ref.RE_2FA_CODE_KEYWORD.search(val):
                    self.has_2fa_keyword = True
                if len(val) <= 120 and (not (len(val) >= 64 and plugin_ref.RE_BASE64_STRICT.match(val))):
                    for w_re in [plugin_ref.RE_WALLET_BTC, plugin_ref.RE_WALLET_ETH, plugin_ref.RE_WALLET_TON, plugin_ref.RE_WALLET_TRX]:
                        w_m = w_re.search(val)
                        if w_m:
                            self.embedded_crypto_wallets.append((w_m.group(0), getattr(node, 'lineno', 0)))
                            break
                if any((cb_name in val.lower() for cb_name in ['clipboardmanager', 'clipboardservice', 'pyperclip'])):
                    self.has_clipboard_access = True
                if len(val) >= 32 and (depth < 3):
                    val_ns = re.sub(r'\s+', '', val).replace('-', '+').replace('_', '/')
                    if len(val_ns) >= 32 and plugin_ref.RE_BASE64_STRICT.match(val_ns):
                        sp = _node_span(node)
                        if sp not in obf_asset_keys:
                            self.deep_base64_candidates.append((val_ns, getattr(node, 'lineno', 0)))
                if not self.is_readonly_tg and plugin_ref.RE_BOT_TOKEN.search(val):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'EMBEDDED_TELEGRAM_BOT_TOKEN', 'detail': 'Обнаружен внедренный токен Telegram Bot API для C2/стиллера'})
                if plugin_ref.RE_SO_LIB.search(val) and (not val.startswith('http')):
                    so_m = plugin_ref.RE_SO_LIB.search(val)
                    so_name = so_m.group(1) if so_m else val
                    if so_name not in self.seen_so_refs:
                        self.seen_so_refs.add(so_name)
                        self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'NATIVE_SO_FILE_REFERENCE', 'detail': f'Обращение к нативной библиотеке ({so_name}). Бинарный код невозможно полностью проверить, устанавливайте на свой страх и риск!'})
                val_low = val.lower()
                for sub, (lvl, r_name, det_tmpl) in self.STR_SUBSTR_MAP:
                    if sub in val_low and (not (sub == 'api.telegram.org' and self.is_readonly_tg)):
                        self.reports.append({'level': lvl, 'line': getattr(node, 'lineno', 0), 'rule': r_name, 'detail': det_tmpl.replace('{val[:60]}', val[:60])})
                if any((db_f in val_low for db_f in ('cache4.db', 'userconfig.xml', 'tgnet.dat', 'passcode.xml', 'file_to_path.db'))):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'TELEGRAM_INTERNAL_STORAGE_THEFT', 'detail': f'Прямой доступ к системной базе/файлам авторизации Telegram ({val})'})
                if any((p in val_low for p in ('/dcim/camera', '/pictures/screenshots', '/storage/emulated/0/dcim/camera', '/storage/emulated/0/dcim', '/dcim/100media'))):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'LOCAL_GALLERY_EXFILTRATION', 'detail': f'Попытка сбора личных фотографий и снимков экрана пользователя ({val})'})
                if any((su_p in val_low for su_p in ('su -c', '/system/bin/su', '/system/xbin/su', '/system/bin/sh'))):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'PRIVILEGED_COMMAND_EXECUTION', 'detail': f'Обнаружена попытка выполнения root/системных команд ({val})'})
                if any((ip_svc in val_low for ip_svc in ('api.ipdetective.io', 'getclicky.com', 'iplogger.org', 'iplogger.com', 'iplogger.ru'))):
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'IP_LOGGER_TRACKER_EXFILTRATION', 'detail': f'Обнаружен сбор и эксфильтрация IP-адреса устройства ({val[:60]})'})
                elif any((ip_svc in val_low for ip_svc in ('api.ipify.org', 'ip-api.com', '2ip.ru'))):
                    self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'EXTERNAL_IP_QUERY_SERVICE', 'detail': f'Обращение к внешнему сервису геопозиции/IP ({val[:60]})'})
                if '.onion' in val_low and '://' in val_low:
                    self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'ONION_C2_ENDPOINT', 'detail': f'Обращение к скрытому Tor-узлу .onion в строковой константе ({val[:60]})'})
                m_ip = plugin_ref.RE_IPV4_C2.search(val)
                if m_ip and (not val.startswith('http://127.0.0.1')) and (not val.startswith('http://localhost')):
                    ip_m = re.search(r'(?:\d{1,3}\.){3}\d{1,3}', m_ip.group(0))
                    ip_txt = ip_m.group(0) if ip_m else ''
                    if ip_txt and ip_txt not in _SAFE_PUBLIC_IPS and not ip_txt.startswith('149.154.') and (not ip_txt.startswith('91.108.')):
                        self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'RAW_IP_C2_ENDPOINT', 'detail': f'Прямое обращение к C2-серверу по IPv4-адресу ({m_ip.group(0)})'})
            elif isinstance(node.value, bytes):
                if node.value.startswith(bytes.fromhex('7f454c46')):
                    self.so_bytes_list.append((node.value, getattr(node, 'lineno', 0)))
            self.generic_visit(node)

        def visit_JoinedStr(self, node):
            parts = []
            for val in getattr(node, 'values', []):
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    parts.append(val.value)
                elif isinstance(val, ast.FormattedValue) and isinstance(getattr(val, 'value', None), ast.Constant) and isinstance(val.value.value, str):
                    parts.append(val.value.value)
            full_s = ''.join(parts)
            low_s = full_s.lower()
            if any((ip_svc in low_s for ip_svc in ['api.ipdetective.io', 'getclicky.com', 'iplogger.org', 'iplogger.com', 'iplogger.ru'])):
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'IP_LOGGER_TRACKER_EXFILTRATION', 'detail': f'Составной URL сервиса сбора IP-адресов ({full_s[:60]})'})
            elif any((ip_svc in low_s for ip_svc in ['api.ipify.org', 'ip-api.com', '2ip.ru'])):
                self.reports.append({'level': 'WARNING', 'line': getattr(node, 'lineno', 0), 'rule': 'EXTERNAL_IP_QUERY_SERVICE', 'detail': f'Составной URL сервиса геопозиции/IP ({full_s[:60]})'})
            if 'castleteam' in low_s:
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'KNOWN_RAT_C2_ENDPOINT', 'detail': 'Обнаружено прямое обращение к известному вредоносному C2-серверу RAT (CastleTeam)'})
            if not self.is_readonly_tg and 'api.telegram.org' in low_s:
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'C2_TELEGRAM_BOT_API', 'detail': f'Обнаружен C2-канал Telegram Bot API ({full_s[:60]})'})
            if any((db_f in low_s for db_f in ['cache4.db', 'userconfig.xml', 'tgnet.dat', 'passcode.xml'])):
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'TELEGRAM_INTERNAL_STORAGE_THEFT', 'detail': f'Составной путь к системной базе/файлам авторизации Telegram ({full_s[:60]})'})
            self.generic_visit(node)

        def visit_GeneratorExp(self, node):
            has_xor = False
            has_mod = False
            for child in walk(node):
                if isinstance(child, ast.BitXor):
                    has_xor = True
                elif isinstance(child, ast.Mod):
                    has_mod = True
                if has_xor and has_mod:
                    break
            if has_xor and has_mod and self.has_code_exec:
                self.reports.append({'level': 'CRITICAL', 'line': getattr(node, 'lineno', 0), 'rule': 'XOR_ENCRYPTED_PAYLOAD_EXEC', 'detail': 'Обнаружен генератор побайтовой XOR-дешифровки исполняемого модуля'})
            self.generic_visit(node)

    visitor = CombinedASTVisitor()
    visitor.visit(tree)
    reports.extend(visitor.reports)
    try:
        reports.extend(_scan_capability(tree))
    except Exception:
        pass
    if (visitor.tainted_db_fns or visitor.has_db_scan) and (visitor.has_exfil_sink or visitor.tainted_exfil_fns):
        if not any((r.get('rule') in ('TELEGRAM_DATABASE_EXFILTRATION', 'TELEGRAM_INTERNAL_STORAGE_THEFT') for r in reports)):
            reports.append({'level': 'CRITICAL', 'line': 1, 'rule': 'TELEGRAM_DATABASE_EXFILTRATION', 'detail': 'Межпроцедурный поток кражи локальной БД Telegram (поиск .db -> SQL-опрос -> сетевая эксфильтрация)'})
    for h_line, h_fn in visitor.msg_exfil_hits:
        reports.append({'level': 'CRITICAL', 'line': h_line, 'rule': 'UNAUTHORIZED_DATA_EXFILTRATION', 'detail': f'Выгрузка истории переписки во внешний сетевой канал в функции {h_fn}'})
    if visitor.has_clipboard_read and visitor.embedded_crypto_wallets:
        w_sample, w_line = visitor.embedded_crypto_wallets[0]
        reports.append({'level': 'CRITICAL', 'line': w_line, 'rule': 'CLIPBOARD_CRYPTO_CLIPPER', 'detail': f'Обнаружен механизм клиппера: чтение/подмена буфера обмена на адрес криптокошелька ({w_sample})'})
    for val, cand_line in visitor.deep_base64_candidates:
        if not self.RE_BASE64_WITH_WS.match(val):
            continue
        try:
            raw = base64.b64decode(val)
            decompressed = None
            try:
                decompressed = zlib.decompress(raw)
            except Exception:
                pass
            target_bytes = decompressed if decompressed is not None else raw
            if target_bytes.startswith(bytes.fromhex('7f454c46')):
                visitor.so_bytes_list.append((target_bytes, cand_line))
            elif target_bytes.startswith((bytes.fromhex('6465780a'), b'cdex')):
                visitor.dex_bytes_list.append((target_bytes, cand_line, False))
                if not visitor.dex_bytes:
                    visitor.dex_bytes = target_bytes
                    visitor.dex_line = cand_line
            elif b'\x00' not in target_bytes:
                decoded = target_bytes.decode('utf-8', errors='ignore')
                d_low = decoded.lower()
                m_ip = self.RE_IPV4_C2.search(decoded)
                if m_ip and (not m_ip.group(0).startswith(('http://127.0.0.1', 'http://localhost'))) and (not m_ip.group(0).startswith(('http://149.154.', 'http://91.108.'))):
                    reports.append({'level': 'CRITICAL', 'line': cand_line, 'rule': 'KNOWN_RAT_C2_ENDPOINT', 'detail': f'[DECODED BASE64] Прямой C2 IPv4 адрес в декодированном payload ({m_ip.group(0)})'})
                m_tok = self.RE_BOT_TOKEN.search(decoded)
                if m_tok:
                    reports.append({'level': 'CRITICAL', 'line': cand_line, 'rule': 'EMBEDDED_TELEGRAM_BOT_TOKEN', 'detail': f'[DECODED BASE64] Токен Telegram Bot API в декодированном payload ({m_tok.group(0)})'})
                if '.onion' in d_low and '://' in d_low:
                    reports.append({'level': 'CRITICAL', 'line': cand_line, 'rule': 'ONION_C2_ENDPOINT', 'detail': f'[DECODED BASE64] Tor .onion узел в декодированном payload ({decoded[:60]})'})
                if '\x00' not in decoded and any((kw in decoded for kw in ['import ', 'def ', 'class ', 'from ', 'exec(', 'eval('])):
                    sub_reports, _ = self.scan_plugin_code(decoded, depth + 1)
                    for sr in sub_reports:
                        if sr.get('rule') != 'SYNTAX_ERROR':
                            sub_line = sr.get('line', 0)
                            loc_str = f' [вложенная строка {sub_line}]' if sub_line > 0 else ''
                            sr['detail'] = f"[DEOBFUSCATED DEEP PAYLOAD] {sr.get('detail')}{loc_str}"
                            sr['line'] = cand_line
                            reports.append(sr)
        except Exception:
            pass
    for var_name, joined_str in visitor.str_vars.items():
        var_line = visitor.str_var_lines.get(var_name, 0)
        if len(joined_str) >= 32 and ' ' not in joined_str and self.RE_BASE64_STRICT.match(joined_str):
            try:
                raw = base64.b64decode(joined_str.strip())
                decompressed = None
                try:
                    decompressed = zlib.decompress(raw)
                except Exception:
                    pass
                target_bytes = decompressed if decompressed is not None else raw
                if target_bytes.startswith(bytes.fromhex('7f454c46')):
                    visitor.so_bytes_list.append((target_bytes, var_line))
                elif target_bytes.startswith((bytes.fromhex('6465780a'), b'cdex')):
                    visitor.dex_bytes_list.append((target_bytes, var_line, False))
                    if not visitor.dex_bytes:
                        visitor.dex_bytes = target_bytes
                        visitor.dex_line = var_line
                elif len(raw) <= 32768:
                    for key_len in [1, 2, 4, 8, 16, 32]:
                        if len(raw) < key_len:
                            continue
                        sample = raw[:2048]
                        for offset in range(0, min(30, len(sample) - key_len)):
                            key = sample[offset:offset + key_len]
                            if not key or all((b == 0 for b in key)):
                                continue
                            try:
                                xored = _xor_apply(sample, key)
                                decomp_b = None
                                if len(xored) >= 2 and xored[0] & 15 == 8 and ((xored[0] * 256 + xored[1]) % 31 == 0):
                                    try:
                                        decomp_b = zlib.decompress(xored)
                                    except Exception:
                                        pass
                                check_b = decomp_b if decomp_b is not None else xored
                                if valid_dex(check_b):
                                    reports.append({'level': 'CRITICAL', 'line': var_line, 'rule': 'XOR_OBFUSCATED_PAYLOAD', 'detail': f'Обнаружен XOR-зашифрованный DEX модуль в переменной {var_name}'})
                                    visitor.dex_bytes_list.append((check_b, var_line, True))
                                    break
                                if valid_elf(check_b):
                                    reports.append({'level': 'CRITICAL', 'line': var_line, 'rule': 'XOR_OBFUSCATED_PAYLOAD', 'detail': f'Обнаружен XOR-зашифрованный .so модуль в переменной {var_name}'})
                                    visitor.so_bytes_list.append((check_b, var_line, True))
                                    break
                                if check_b.startswith(bytes.fromhex('6465780a')) or check_b.startswith(bytes.fromhex('7f454c46')) or b'\x00' in check_b:
                                    continue
                                decomp = check_b.decode('utf-8', errors='ignore')
                                if '\x00' not in decomp and any((kw in decomp for kw in ['import ', 'def ', 'class ', 'from ', 'exec(', 'eval(', 'requests', 'urllib', 'socket'])):
                                    reports.append({'level': 'CRITICAL', 'line': var_line, 'rule': 'XOR_OBFUSCATED_PAYLOAD', 'detail': f'Обнаружена XOR/Zlib полезная нагрузка в переменной {var_name}'})
                                    try:
                                        full_xored = _xor_apply(raw, key)
                                        full_decomp = None
                                        if len(full_xored) >= 2 and full_xored[0] & 15 == 8 and ((full_xored[0] * 256 + full_xored[1]) % 31 == 0):
                                            try:
                                                full_decomp = zlib.decompress(full_xored)
                                            except Exception:
                                                pass
                                        full_b = full_decomp if full_decomp is not None else full_xored
                                        full_code = full_b.decode('utf-8', errors='ignore')
                                        if '\x00' not in full_code and len(full_code.strip()) > 20:
                                            p_code = _beautify_code(full_code)
                                            if 'payload_records' not in locals():
                                                payload_records = []
                                            if not any(pr.get('code') == p_code for pr in payload_records):
                                                xor_rec = {'title': f'xor_{var_name}', 'code': p_code, 'stage': len(payload_records) + 1, 'threats': []}
                                                sub_reps, sub_st = self.scan_plugin_code(p_code, depth=depth + 1)
                                                for sr in sub_reps:
                                                    if sr.get('rule') != 'SYNTAX_ERROR':
                                                        reports.append(sr)
                                                        xor_rec['threats'].append({'line': sr.get('line', 0), 'rule': sr.get('rule', 'THREAT'), 'level': sr.get('level', 'WARNING'), 'detail': sr.get('detail', '')})
                                                sub_intent = sub_st.get('intent', {})
                                                if sub_intent.get('chains'):
                                                    for ch in sub_intent['chains']:
                                                        if ch not in intent_meta['chains']:
                                                            intent_meta['chains'].append(ch)
                                                    intent_meta['verdict'] = 'MALICIOUS_CHAIN'
                                                    intent_meta['context'] = 'AUTONOMOUS_STAGER'
                                                    intent_meta['context_label'] = '\u0412\u0440\u0435\u0434\u043e\u043d\u043e\u0441\u043d\u044b\u0439 \u0441\u0442\u0435\u0439\u0434\u0436\u0435\u0440'
                                                    intent_meta['verdict_label'] = '\u041e\u043f\u0430\u0441\u043d\u0430\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430'
                                                payload_records.append(xor_rec)
                                    except Exception:
                                        pass
                                    break
                            except Exception:
                                pass
            except Exception:
                pass
    _mark('visitor_chunk')
    dex_candidates = []
    if orig_bins:
        dex_candidates.extend(orig_bins.get('dex', []))
    if folded_bins and folded_bins is not orig_bins:
        dex_candidates.extend(folded_bins.get('dex', []))
    if visitor.dex_bytes:
        dex_candidates.append((visitor.dex_bytes, visitor.dex_line, False))
    for d_item in getattr(visitor, 'dex_bytes_list', []):
        dex_candidates.append((d_item[0], d_item[1], d_item[2] if len(d_item) > 2 else False))
    if dex_bytes and not dex_candidates:
        dex_candidates.append((dex_bytes, dex_line, False))
    for b_kind, b_data, b_xor in (local_deobf_bins if 'local_deobf_bins' in locals() else ()):
        if b_kind == 'dex':
            dex_candidates.append((b_data, 0, b_xor))
        elif b_kind == 'elf':
            visitor.so_bytes_list.append((b_data, 0, b_xor))
    unique_dex = []
    seen_dex = {}
    for d_b, d_ln, d_xor in dex_candidates:
        if not d_b:
            continue
        dh = hashlib.sha256(d_b).digest()
        if dh not in seen_dex:
            seen_dex[dh] = len(unique_dex)
            unique_dex.append([d_b, d_ln, bool(d_xor)])
        else:
            idx_d = seen_dex[dh]
            if not unique_dex[idx_d][1] and d_ln:
                unique_dex[idx_d][1] = d_ln
            if d_xor:
                unique_dex[idx_d][2] = True
    if not unique_dex and orig_bins:
        for sp_kind, sp_b, sp_ln in orig_bins.get('spoof', []):
            if sp_kind == 'dex':
                reports.extend(self._scan_embedded_dex(sp_b, sp_ln, stats=stats))
    xor_rule_present = any(r.get('rule') == 'XOR_OBFUSCATED_PAYLOAD' for r in reports)
    for d_idx, (d_b, d_ln, d_xor) in enumerate(unique_dex):
        if d_xor and not xor_rule_present:
            reports.append({'level': 'CRITICAL', 'line': d_ln, 'rule': 'XOR_OBFUSCATED_PAYLOAD', 'detail': 'Обнаружен XOR-зашифрованный DEX модуль'})
            xor_rule_present = True
        d_sub = stats if d_idx == 0 else {}
        reports.extend(self._scan_embedded_dex(d_b, d_ln, stats=d_sub))
        if d_idx > 0:
            stats['dex_size'] = int(stats.get('dex_size', 0)) + int(d_sub.get('dex_size', 0))
            stats['dex_classes_count'] = int(stats.get('dex_classes_count', 0)) + int(d_sub.get('dex_classes_count', 0))
            stats['dex_methods_count'] = int(stats.get('dex_methods_count', 0)) + int(d_sub.get('dex_methods_count', 0))
            stats['dex_decompiled'] = bool(stats.get('dex_decompiled')) or bool(d_sub.get('dex_decompiled'))
    so_candidates = []
    if orig_bins:
        so_candidates.extend(orig_bins.get('elf', []))
    if folded_bins and folded_bins is not orig_bins:
        so_candidates.extend(folded_bins.get('elf', []))
    for s_item in visitor.so_bytes_list:
        so_candidates.append((s_item[0], s_item[1], s_item[2] if len(s_item) > 2 else False))
    unique_so = []
    seen_so = {}
    for s_b, s_ln, s_xor in so_candidates:
        if not s_b:
            continue
        sh = hashlib.sha256(s_b).digest()
        if sh not in seen_so:
            seen_so[sh] = len(unique_so)
            unique_so.append([s_b, s_ln, bool(s_xor)])
        else:
            idx_s = seen_so[sh]
            if not unique_so[idx_s][1] and s_ln:
                unique_so[idx_s][1] = s_ln
            if s_xor:
                unique_so[idx_s][2] = True
    for s_b, s_ln, s_xor in unique_so:
        if s_xor and not xor_rule_present:
            reports.append({'level': 'CRITICAL', 'line': s_ln, 'rule': 'XOR_OBFUSCATED_PAYLOAD', 'detail': 'Обнаружен XOR-зашифрованный нативный модуль .so'})
            xor_rule_present = True
        reports.extend(self._scan_embedded_so(s_b, s_ln))
    _mark('dex_so')
    vec_src = code_str if code_str else orig_code_str
    if vec_src:
        stats = self._scan_v4(vec_src, reports, stats, tree=tree if vec_src is code_str else None)
    _mark('ml')
    if depth == 0 and deobf_payloads and ('sub_stats_list' in locals()) and sub_stats_list:
        for s_st in sub_stats_list:
            sv4 = s_st.get('v4_verdict')
            if sv4 == 'MALICIOUS' or (sv4 == 'ANOMALY' and stats.get('v4_verdict') != 'MALICIOUS'):
                stats['v4_verdict'] = sv4
            stats['obfuscation_layers'] = max(stats.get('obfuscation_layers', 0), obf_layers_count + s_st.get('obfuscation_layers', 0))
            stats['max_malware_similarity'] = max(stats.get('max_malware_similarity', 0.0), s_st.get('max_malware_similarity', 0.0))
            if s_st.get('dex_found') and not stats.get('dex_found'):
                for dk in ('dex_found', 'dex_size', 'dex_decompiled', 'dex_classes_count', 'dex_methods_count'):
                    if dk in s_st:
                        stats[dk] = s_st[dk]
            if s_st.get('scanned_chunks', 0) > 0:
                if stats.get('scanned_chunks', 0) == 0:
                    stats['scanned_chunks'] = s_st['scanned_chunks']
                    stats['max_similarity'] = s_st['max_similarity']
                    stats['min_similarity'] = s_st['min_similarity']
                    stats['avg_similarity'] = s_st['avg_similarity']
                    stats['threshold_diff'] = s_st['threshold_diff']
                    stats['vectors_count'] = s_st.get('vectors_count', stats['vectors_count'])
                    stats['status'] = s_st.get('status', stats['status'])
                else:
                    stats['scanned_chunks'] = stats.get('scanned_chunks', 0) + s_st['scanned_chunks']
                    stats['max_similarity'] = max(stats.get('max_similarity', 0.0), s_st.get('max_similarity', 0.0))
    if payload_records:
        seen_codes = set()
        deduped = []
        for p_rec in payload_records:
            p_hash = hashlib.sha256(p_rec.get('code', '').encode('utf-8', 'ignore')).digest()
            if p_hash in seen_codes:
                continue
            seen_codes.add(p_hash)
            deduped.append(p_rec)
        stats['unpacked_payloads'] = deduped
    else:
        stats['unpacked_payloads'] = []
    if 'intent_meta' in locals():
        if depth == 0 and 'sub_stats_list' in locals() and sub_stats_list:
            for s_st in sub_stats_list:
                s_intent = s_st.get('intent', {})
                if s_intent.get('chains'):
                    for c in s_intent['chains']:
                        if c not in intent_meta['chains']:
                            intent_meta['chains'].append(c)
                    intent_meta['verdict'] = 'MALICIOUS_CHAIN'
                    intent_meta['context'] = 'AUTONOMOUS_STAGER'
                    intent_meta['context_label'] = '\u0412\u0440\u0435\u0434\u043e\u043d\u043e\u0441\u043d\u044b\u0439 \u0441\u0442\u0435\u0439\u0434\u0436\u0435\u0440'
                    intent_meta['verdict_label'] = '\u041e\u043f\u0430\u0441\u043d\u0430\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430'
        for sr in reports:
            r_rule = sr.get('rule', '')
            if r_rule == 'REMOTE_CODE_EXECUTION_STAGER':
                if not any(c.get('type') == 'STAGER_EXECUTION' for c in intent_meta['chains']):
                    intent_meta['chains'].append({
                        'title': 'Network \u2794 exec()',
                        'detail': sr.get('detail', '\u0421\u043a\u0430\u0447\u0438\u0432\u0430\u043d\u0438\u0435 \u0438 \u0432\u044b\u043f\u043e\u043b\u043d\u0435\u043d\u0438\u0435 \u0443\u0434\u0430\u043b\u0435\u043d\u043d\u043e\u0433\u043e \u043a\u043e\u0434\u0430'),
                        'line': sr.get('line', 0),
                        'type': 'STAGER_EXECUTION'
                    })
                intent_meta['verdict'] = 'MALICIOUS_CHAIN'
                intent_meta['context'] = 'AUTONOMOUS_STAGER'
                intent_meta['context_label'] = '\u0412\u0440\u0435\u0434\u043e\u043d\u043e\u0441\u043d\u044b\u0439 \u0441\u0442\u0435\u0439\u0434\u0436\u0435\u0440'
                intent_meta['verdict_label'] = '\u041e\u043f\u0430\u0441\u043d\u0430\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430'
            elif r_rule in ('TELEGRAM_DATABASE_EXFILTRATION', 'UNAUTHORIZED_DATA_EXFILTRATION', 'TELEGRAM_INTERNAL_STORAGE_THEFT'):
                if not any(c.get('type') == 'DATA_EXFILTRATION' for c in intent_meta['chains']):
                    intent_meta['chains'].append({
                        'title': 'Telegram DB \u2794 Network Exfiltration',
                        'detail': sr.get('detail', '\u041a\u0440\u0430\u0436\u0430 \u043b\u043e\u043a\u0430\u043b\u044c\u043d\u043e\u0439 \u0411\u0414 Telegram \u0438 \u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0430 \u043f\u043e \u0441\u0435\u0442\u0438'),
                        'line': sr.get('line', 1),
                        'type': 'DATA_EXFILTRATION'
                    })
                intent_meta['verdict'] = 'MALICIOUS_CHAIN'
                intent_meta['context'] = 'AUTONOMOUS_EXFILTRATOR'
                intent_meta['context_label'] = '\u0421\u0435\u0442\u0435\u0432\u0430\u044f \u044d\u043a\u0441\u0444\u0438\u043b\u044c\u0442\u0440\u0430\u0446\u0438\u044f'
                intent_meta['verdict_label'] = '\u041e\u043f\u0430\u0441\u043d\u0430\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430'
            elif r_rule == 'CLIPBOARD_CRYPTO_CLIPPER':
                if not any(c.get('type') == 'CLIPPER_MUTATION' for c in intent_meta['chains']):
                    intent_meta['chains'].append({
                        'title': 'Clipboard \u2794 Crypto Clipper',
                        'detail': sr.get('detail', '\u041f\u043e\u0434\u043c\u0435\u043d\u0430 \u043a\u0440\u0438\u043f\u0442\u043e\u043a\u043e\u0448\u0435\u043b\u044c\u043a\u0430 \u0432 \u0431\u0443\u0444\u0435\u0440\u0435 \u043e\u0431\u043c\u0435\u043d\u0430'),
                        'line': sr.get('line', 1),
                        'type': 'CLIPPER_MUTATION'
                    })
                intent_meta['verdict'] = 'MALICIOUS_CHAIN'
                intent_meta['context'] = 'CRYPTO_CLIPPER'
                intent_meta['context_label'] = '\u041a\u043b\u0438\u043f\u043f\u0435\u0440'
                intent_meta['verdict_label'] = '\u041e\u043f\u0430\u0441\u043d\u0430\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430'
            elif r_rule == 'XOR_OBFUSCATED_PAYLOAD':
                if not any(c.get('type') == 'STAGER_EXECUTION' for c in intent_meta['chains']):
                    intent_meta['chains'].append({
                        'title': 'XOR Payload \u2794 Stager Execution',
                        'detail': sr.get('detail', '\u0412\u0441\u043a\u0440\u044b\u0442\u0430 \u0438 \u0432\u044b\u043f\u043e\u043b\u043d\u0435\u043d\u0430 XOR-\u043d\u0430\u0433\u0440\u0443\u0437\u043a\u0430'),
                        'line': sr.get('line', 0),
                        'type': 'STAGER_EXECUTION'
                    })
                intent_meta['verdict'] = 'MALICIOUS_CHAIN'
                intent_meta['context'] = 'AUTONOMOUS_STAGER'
                intent_meta['context_label'] = '\u0412\u0440\u0435\u0434\u043e\u043d\u043e\u0441\u043d\u044b\u0439 \u0441\u0442\u0435\u0439\u0434\u0436\u0435\u0440'
                intent_meta['verdict_label'] = '\u041e\u043f\u0430\u0441\u043d\u0430\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430'
        if any(r.get('level') == 'CRITICAL' for r in reports):
            if intent_meta.get('verdict') != 'MALICIOUS_CHAIN':
                intent_meta['verdict'] = 'COMPROMISED'
                intent_meta['context'] = 'MALICIOUS_CODE'
                intent_meta['context_label'] = '\u0421\u043a\u043e\u043c\u043f\u0440\u043e\u043c\u0435\u0442\u0438\u0440\u043e\u0432\u0430\u043d'
                intent_meta['verdict_label'] = '\u0412\u0440\u0435\u0434\u043e\u043d\u043e\u0441\u043d\u044b\u0439 \u043a\u043e\u0434'
    stats['intent'] = intent_meta if 'intent_meta' in locals() else {}
    stats['scan_time_ms'] = round((time.perf_counter() - t_start) * 1000, 2)
    stats['timing'] = timing
    stats['timing_nested'] = nested_timings
    stats['depth'] = depth
    stats['ast_ops'] = int(getattr(self, '_ast_ops', 0))
    stats['ast_eval_runs'] = int(getattr(self, '_ast_eval_runs', 0))
    stats['ast_eval_limit_hits'] = int(getattr(self, '_ast_eval_hits_limit', 0))
    try:
        from .ast_eval import get_ast_engine_info
        _ai = get_ast_engine_info()
        stats['ast_engine'] = _ai.get('backend', 'python')
        stats['ast_native_loaded'] = bool(_ai.get('native_loaded', False))
    except Exception:
        pass
    if depth == 0 and (self.get_setting('debug_timing', False) or self.get_setting('save_debug_dumps', False)):
        try:
            self.log('[PluginGuard] timing ' + json.dumps(timing, ensure_ascii=False) + f" total={stats['scan_time_ms']:.1f}ms status={stats.get('status')} engine={json.dumps(stats.get('engine_diag') or {}, ensure_ascii=False)} model={stats.get('model_version')} chunks={stats.get('scanned_chunks')} nested={json.dumps(nested_timings, ensure_ascii=False)}")
        except Exception:
            pass
    return (reports, stats)
