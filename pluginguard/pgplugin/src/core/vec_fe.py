import ast
import base64
import copy
import math
import re
import struct
import textwrap
import zlib
from typing import Dict, List, Optional, Set, Tuple
from .ast_walk import Transform, walk, _CY_CHILDREN, _CY_COPY, _CY_WALK

DIM = 1536

SRC_PATTERNS = {
    "SRC_DB": ("cache4.db", "tgnet.dat", "userconfig.xml", "userconfing.xml", "passcode.xml", "key_datas", "messages_v2", "sqlite3", "getdatabasepath", "opendatabase"),
    "SRC_AUTH": ("getauthkey", "auth_key", "getsecretpkeys", "getactivesessions", "getauthorizations", "777000", "string_session"),
    "SRC_DEV": ("getdeviceid", "getimei", "android_id", "getclientphone", "getprop", "ro.serialno", "telephonymanager"),
    "SRC_CLIP": ("getprimaryclip", "clipboard", "pyperclip"),
    "SRC_MSG": ("gethistory", "getdialogs", "loadmessages", "tl_messages_gethistory"),
    "SRC_FILES": ("/dcim/", "/screenshots", "/downloads", "listdir", "scandir", "getfilesdir", "getpluginsdir", "readbytes"),
    "SRC_NET": ("urlopen", "urlretrieve", "recvfrom", "getresponse"),
}

TRANS_PATTERNS = {
    "TR_DECODE": ("b64decode", "b85decode", "a85decode", "urlsafe_b64decode", "b16decode", "b32decode", "fromhex", "unhexlify", "decompress", "maketrans", "rc4"),
    "TR_ENCODE": ("b64encode", "b85encode", "a85encode", "b16encode", "b32encode", "compress"),
    "TR_XOR": ("bitxor",),
}

SINK_PATTERNS = {
    "SNK_NET": ("urlopen", "urlretrieve", "sendall", "sendto", "api.telegram.org", "discord.com/api/webhooks", "httpsconnection", "httpconnection", "create_connection", "poolmanager"),
    "SNK_TG": ("send_message", "send_document", "send_file", "sendmessage", "senddocument", "sendphoto", "forwardmessages"),
    "SNK_EXEC": ("exec", "eval", "__import__", "import_module", "execfile", "evaluatejavascript", "loadurl", "dup2", "spec_from_file_location", "exec_module"),
    "SNK_DEX": ("dexclassloader", "inmemorydexclassloader", "pathclassloader"),
    "SNK_DESTRUCT": ("deleteaccount", "resetauthorizations", "changephone", "rmtree", "killprocess", "deletedialog", "logout"),
    "SNK_STARS": ("sendpaidreaction", "transferstargift", "sendstargift", "updatestargiftprice", "inputsavedstargift", "paidreactionprivacy", "starscontroller", "stargiftunique", "convertstargift", "sendpaymentform", "sendstarsform", "tl_payments_send"),
    "SNK_ABUSE": ("setstreamvolume", "stream_alarm", "setprimaryclip", "setpluginenabled", "loadpluginfromfile", "installpluginbottomsheet", "settrusted"),
    "SNK_HOOK": ("hook_method", "add_hook", "before_hooked_method", "after_hooked_method", "xposed"),
}

SEC_KW = (
    "socket", "connect", "sendall", "recv", "eval", "exec", "__import__", "import_module",
    "spec_from_file_location", "exec_module",
    "userconfig", "messagesstorage", "accountinstance", "killprocess", "database", "sqlite3",
    "urlopen", "urlretrieve", "requests", "aiohttp", "httpx", "urllib3", "http.client",
    "httpsconnection", "httpconnection", "poolmanager", "create_connection",
    "base64", "zlib", "sys.modules", "find_class", "dup2", "subprocess", "pty", "spawn",
    "popen", "system", "cache4.db", "tgnet.dat", "userconfig.xml", "getactivesessions",
    "installpluginbottomsheet", "trusted", "b85decode", "b64decode", "rc4", "marshal",
    "dexclassloader", "inmemorydexclassloader", "pathclassloader", "clipboard",
    "getprimaryclip", "setprimaryclip", "sendpaidreaction", "updatestargiftprice",
    "paidreactionprivacy", "transferstargift", "inputsavedstargift", "stargift",
    "sendpaymentform", "sendstarsform", "tl_payments_send",
    "telegram", "webhook", "discord", "send_message", "sendmessage", "senddocument",
    "android_id", "getdeviceid", "getimei", "functiontype", "/bin/sh", "shell",
)

PRESERVED_NAMES = {
    "os", "sys", "socket", "subprocess", "urllib", "urllib3", "http", "requests", "aiohttp", "httpx",
    "sqlite3", "zlib", "base64", "struct", "hashlib", "hmac", "uuid", "threading",
    "time", "re", "json", "math", "glob", "traceback", "importlib", "binascii", "pty", "types", "ctypes",
    "UserConfig", "MessagesStorage", "MessagesController", "SendMessagesHelper",
    "AccountInstance", "ExteraConfig", "TLRPC", "ApplicationLoader", "NotificationCenter",
    "BasePlugin", "MethodHook", "HookResult", "HookStrategy", "AppEvent",
    "BulletinHelper", "AlertDialogBuilder", "Header", "Input", "Switch", "Text",
    "find_class", "dynamic_proxy", "run_on_queue", "run_on_ui_thread", "log", "PLUGINS_QUEUE",
    "eval", "exec", "__import__", "compile", "getattr", "setattr", "hasattr", "open",
    "globals", "locals", "int", "str", "float", "bytes", "bytearray", "len", "range",
    "print", "sum", "min", "max", "super", "self", "cls", "Exception", "BaseException",
    "RuntimeError", "TypeError", "ValueError", "KeyError", "AttributeError", "True", "False", "None",
    "phone", "current_user", "currentUser", "get_user_config", "getCurrentUser",
    "send_message", "send_text", "send_request", "InstallPluginBottomSheet", "trusted",
    "b85decode", "b64decode", "rc4", "marshal", "loads", "chr", "ord",
}

TARGET_CLEAR_KEYS = ("DEX", "SO", "LIB", "PAYLOAD", "BASE64", "ELF", "BINARY", "ZIP", "APK", "JAR")
_META_NAMES = {"__id__", "__name__", "__description__", "__version__", "__author__", "__min_version__", "__icon__", "__all__"}
LONG_STR_TOKS = re.compile(
    r"(?:api\.telegram\.org|discord\.com/api/webhooks|fetch\(|xmlhttprequest|eval\(|document\.cookie|localstorage|sessionstorage|webview|javascript:|onkeyup|keydown|addEventListener|sqlite3|cache4\.db|tgnet\.dat|\.session|sendmessage|senddocument|fromcharcode|dexclassloader|inmemorydexclassloader|getactivesessions|/bin/sh)",
    re.I,
)
RAW_TOK_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}|[a-zA-Z0-9_]+\.[a-zA-Z0-9_]+")
_G3_WORD_RE = re.compile(r"[a-z0-9_.]{3,40}")
_B64_BLOB_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_=-")
_SUBSTR_SRC = {k: v for k, v in SRC_PATTERNS.items() if k not in ("SRC_NET", "SRC_FILES")}
_SUBSTR_LIT = (
    "cache4.db", "tgnet.dat", "userconfig.xml", "userconfing.xml", "passcode.xml", "key_datas",
    "api.telegram.org", "discord.com/api/webhooks", "/dcim/", "/screenshots",
    "777000", "string_session", "ro.serialno", "getactivesessions",
    "dexclassloader", "inmemorydexclassloader", "pathclassloader",
    "sendpaidreaction", "transferstargift", "sendstargift", "updatestargiftprice",
    "inputsavedstargift", "paidreactionprivacy", "stargiftunique", "installpluginbottomsheet",
    "sendpaymentform", "sendstarsform", "tl_payments_send",
)
_NET_CLIENT_HINTS = ("requests", "httpx", "aiohttp", "urllib", "urllib3", "http", "http.client", "pool", "pm", "conn", "client", "session", "sess")

def _kw_re(kws):
    return re.compile("|".join(re.escape(k) for k in kws))

_LIT_HIT_RE = _kw_re(_SUBSTR_LIT)
_SRC_LIT_RES = tuple((t, _kw_re(kws)) for t, kws in SRC_PATTERNS.items())
_SNK_LIT_RES = tuple((t, _kw_re(kws)) for t, kws in SINK_PATTERNS.items())
_SNK_EXEC_LIT_RE = _kw_re(("exec(", "eval(", "compile(", "__import__", "import_module", "subprocess.", "os.system", "os.popen", "/bin/sh"))
_SNK_DEX_RE = _kw_re(SINK_PATTERNS["SNK_DEX"])
_SNK_STARS_RE = _kw_re(SINK_PATTERNS["SNK_STARS"])
_SNK_ABUSE_RE = _kw_re(SINK_PATTERNS["SNK_ABUSE"])
_SUB_SRC_RES = tuple((t, _kw_re(kws)) for t, kws in _SUBSTR_SRC.items())
_NET_HINT_RE = _kw_re(_NET_CLIENT_HINTS)
_SEC_KW_RE = _kw_re(SEC_KW)
_EMPTY_FS = frozenset()
_TR_DECODE_SET = frozenset(TRANS_PATTERNS["TR_DECODE"])
_TR_ENCODE_SET = frozenset(TRANS_PATTERNS["TR_ENCODE"])
_TR_XOR_SET = frozenset(TRANS_PATTERNS["TR_XOR"])
_SNK_TG_SET = frozenset(SINK_PATTERNS["SNK_TG"])
_SNK_EXEC_SET = frozenset(SINK_PATTERNS["SNK_EXEC"])
_SNK_DESTRUCT_SET = frozenset(SINK_PATTERNS["SNK_DESTRUCT"])
_SNK_HOOK_SET = frozenset(SINK_PATTERNS["SNK_HOOK"])


_TOK_CLS_CACHE: Dict[Tuple[str, bool], Tuple[str, ...]] = {}

def classify_token(tok_low: str, is_literal: bool = False) -> List[str]:
    if not tok_low:
        return []
    ck = (tok_low, is_literal)
    cached = _TOK_CLS_CACHE.get(ck)
    if cached is not None:
        return list(cached)
    res = _classify_token_raw(tok_low, is_literal)
    if len(_TOK_CLS_CACHE) > 8192:
        _TOK_CLS_CACHE.clear()
    _TOK_CLS_CACHE[ck] = tuple(res)
    return res

def _classify_token_raw(tok_low: str, is_literal: bool = False) -> List[str]:
    tags: List[str] = []
    if is_literal:
        if _LIT_HIT_RE.search(tok_low) is not None or tok_low.endswith(".session") or ".session'" in tok_low or '.session"' in tok_low:
            for tag, rx in _SRC_LIT_RES:
                if rx.search(tok_low) is not None:
                    tags.append(tag)
            if tok_low.endswith(".session") or ".session'" in tok_low or '.session"' in tok_low:
                tags.append("SRC_AUTH")
            for tag, rx in _SNK_LIT_RES:
                if rx.search(tok_low) is not None:
                    tags.append(tag)
        if _SNK_EXEC_LIT_RE.search(tok_low) is not None:
            tags.append("SNK_EXEC")
        if _SNK_DEX_RE.search(tok_low) is not None:
            tags.append("SNK_DEX")
        if "api.telegram.org" in tok_low or "discord.com/api/webhooks" in tok_low:
            tags.append("SNK_NET")
        return list(dict.fromkeys(tags))

    parts = tok_low.split(".")
    tail = parts[-1]
    head = parts[0]

    for tag, rx in _SUB_SRC_RES:
        if rx.search(tok_low) is not None:
            tags.append(tag)
    if tail in ("listdir", "scandir", "getfilesdir", "getpluginsdir", "readbytes") or (tail == "walk" and head == "os") or (tail == "glob" and head in ("glob", "path")):
        tags.append("SRC_FILES")
    if (
        tail in ("urlopen", "urlretrieve", "recvfrom", "recv", "getresponse")
        or (tail == "get" and head in ("requests", "httpx", "aiohttp", "urllib3"))
        or (tail == "request" and _NET_HINT_RE.search(head) is not None)
    ):
        tags.append("SRC_NET")

    if tail in _TR_DECODE_SET or (tail == "loads" and head in ("marshal", "pickle", "cpickle", "dill")) or (tail == "decode" and head in ("codecs", "base64", "binascii", "zlib")):
        tags.append("TR_DECODE")
    if tail in _TR_ENCODE_SET or (tail == "dumps" and head in ("marshal", "pickle", "cpickle")):
        tags.append("TR_ENCODE")
    if tail in _TR_XOR_SET:
        tags.append("TR_XOR")

    if (
        tail in ("urlopen", "urlretrieve", "sendall", "sendto", "httpsconnection", "httpconnection", "create_connection", "poolmanager")
        or (tail in ("post", "put", "request", "patch", "clientsession") and _NET_HINT_RE.search(head) is not None)
        or (tail == "get" and head in ("requests", "httpx", "aiohttp", "urllib", "urllib3", "http"))
        or (tail in ("connect", "send") and ("socket" in tok_low or head in ("sock", "socket")))
    ):
        tags.append("SNK_NET")
    if tail in _SNK_TG_SET:
        tags.append("SNK_TG")
    if _SNK_DEX_RE.search(tok_low) is not None:
        tags.append("SNK_DEX")
    if (
        tail in _SNK_EXEC_SET
        or (tail == "compile" and head not in ("re", "regex", "pattern", "_re") and "regex" not in tok_low and "pattern" not in tok_low)
        or (tail in ("system", "popen", "spawnl", "spawnlp", "spawnv", "spawnvp", "execl", "execv", "execle", "execve", "execvp", "execvpe") and head in ("os", "subprocess", "commands", "runtime", "pty"))
        or (tail == "spawn" and head in ("pty", "os"))
        or (tail == "functiontype" and head in ("types", ""))
        or (tail in ("run", "popen", "call", "check_output", "check_call") and head in ("subprocess", "runtime", "processbuilder", "commands"))
        or "processbuilder" in tok_low
        or "runtime.exec" in tok_low
    ):
        tags.append("SNK_EXEC")
    if tail in _SNK_DESTRUCT_SET or (tail == "unlink" and head in ("os", "path")) or (tail == "exit" and head in ("system", "sys")) or tok_low.startswith("tl_account.deleteaccount") or tok_low.startswith("tl_auth.resetauthorizations"):
        tags.append("SNK_DESTRUCT")
    if _SNK_STARS_RE.search(tok_low) is not None:
        tags.append("SNK_STARS")
    if _SNK_ABUSE_RE.search(tok_low) is not None:
        tags.append("SNK_ABUSE")
    if tail in _SNK_HOOK_SET:
        tags.append("SNK_HOOK")
    return list(dict.fromkeys(tags))


def safe_parse(src: str):
    try:
        return ast.parse(src)
    except SyntaxError:
        lines = src.splitlines()
        cur: List[str] = []
        blocks: List[str] = []
        for ln in lines:
            if ln and not ln[0].isspace() and cur:
                if re.match(r"^(?:async\s+)?def\s+\w+\s*\(|^class\s+\w+|^(?:try|for|while|with|if)\b|^@", ln):
                    blocks.append("\n".join(cur))
                    cur = [ln]
                    continue
            elif re.match(r"^\s+(?:async\s+)?def\s+\w+\s*\(", ln) and cur:
                blocks.append("\n".join(cur))
                cur = [ln]
                continue
            cur.append(ln)
        if cur:
            blocks.append("\n".join(cur))
        body: List[ast.stmt] = []
        for blk in blocks:
            try:
                body.extend(ast.parse(textwrap.dedent(blk)).body)
            except Exception:
                for sub_ln in blk.splitlines():
                    s_ln = sub_ln.strip()
                    if s_ln and not s_ln.startswith("#"):
                        try:
                            body.extend(ast.parse(s_ln).body)
                        except Exception:
                            pass
        if body:
            return ast.Module(body=body, type_ignores=[])
    return None


def _try_decode_b64_bytes(raw_v, fn_name: str = "b64decode") -> bytes:
    try:
        if isinstance(raw_v, str):
            raw_b = raw_v.encode("ascii")
        elif isinstance(raw_v, bytes):
            raw_b = raw_v
        else:
            return b""
        if not raw_b or len(raw_b) > 4096:
            return b""
        if fn_name == "b85decode":
            dec = base64.b85decode(raw_b)
        elif fn_name == "urlsafe_b64decode":
            dec = base64.urlsafe_b64decode(raw_b)
        elif fn_name == "b32decode":
            dec = base64.b32decode(raw_b)
        elif fn_name == "b16decode":
            dec = base64.b16decode(raw_b)
        else:
            dec = base64.b64decode(raw_b, validate=True)
        if dec and len(dec) <= 2048 and all(32 <= b < 127 or b in (9, 10, 13) for b in dec):
            return dec
    except Exception:
        pass
    return b""


class DeobfFold(Transform):
    MAX_INT = 10 ** 9

    def visit_JoinedStr(self, node: ast.JoinedStr):
        self.generic_visit(node)
        parts: List[ast.AST] = []
        all_const = True
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                if v.conversion == -1 and v.format_spec is None and isinstance(v.value, ast.Constant):
                    c = ast.Constant(value=str(v.value.value))
                    if parts and isinstance(parts[-1], ast.Constant):
                        parts[-1] = ast.Constant(value=str(parts[-1].value) + c.value)
                    else:
                        parts.append(c)
                else:
                    all_const = False
                    parts.append(v)
            elif isinstance(v, ast.Constant) and isinstance(v.value, str):
                if parts and isinstance(parts[-1], ast.Constant):
                    parts[-1] = ast.Constant(value=str(parts[-1].value) + v.value)
                else:
                    parts.append(v)
            else:
                all_const = False
                parts.append(v)
        if all_const:
            joined = "".join(str(p.value) for p in parts if isinstance(p, ast.Constant))
            if len(joined) <= 2048:
                return ast.Constant(value=joined)
        node.values = parts
        return node

    def visit_ListComp(self, node: ast.ListComp):
        self.generic_visit(node)
        if len(node.generators) == 1:
            gen = node.generators[0]
            if isinstance(gen.target, ast.Name) and not gen.ifs and isinstance(gen.iter, (ast.List, ast.Tuple)) and len(gen.iter.elts) <= 512:
                items = []
                for elt in gen.iter.elts:
                    if isinstance(elt, ast.Constant):
                        items.append(elt.value)
                    else:
                        items = None
                        break
                if items is not None:
                    vname = gen.target.id
                    out_elts = []
                    for item in items:
                        fe = self._eval_with_var(node.elt, vname, item)
                        if fe is None:
                            out_elts = None
                            break
                        out_elts.append(fe)
                    if out_elts is not None:
                        return ast.List(elts=out_elts, ctx=ast.Load())
        return node

    def _eval_with_var(self, expr: ast.AST, vname: str, val):
        class _VarSub(ast.NodeTransformer):
            def visit_Name(self, n):
                if isinstance(n.ctx, ast.Load) and n.id == vname:
                    return ast.Constant(value=val)
                return n
        try:
            cloned = _VarSub().visit(copy.deepcopy(expr))
            folder = DeobfFold()
            for _ in range(4):
                nxt = folder.visit(cloned)
                cloned = nxt
                if isinstance(cloned, ast.Constant):
                    return cloned
        except Exception:
            pass
        return None

    def visit_Call(self, node: ast.Call):
        self.generic_visit(node)
        fn = node.func
        if isinstance(fn, ast.Name):
            if fn.id == "chr" and len(node.args) == 1:
                a0 = node.args[0]
                if isinstance(a0, ast.Constant) and isinstance(a0.value, int) and 0 <= a0.value <= 0x10FFFF:
                    return ast.Constant(value=chr(a0.value))
            elif fn.id == "ord" and len(node.args) == 1:
                a0 = node.args[0]
                if isinstance(a0, ast.Constant) and isinstance(a0.value, str) and len(a0.value) == 1:
                    return ast.Constant(value=ord(a0.value))
            elif fn.id == "len" and len(node.args) == 1:
                a0 = node.args[0]
                if isinstance(a0, ast.Constant) and isinstance(a0.value, (str, bytes)):
                    return ast.Constant(value=len(a0.value))
            elif fn.id == "getattr" and len(node.args) == 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str) and node.args[1].value.isidentifier():
                return ast.copy_location(ast.Attribute(value=node.args[0], attr=node.args[1].value, ctx=ast.Load()), node)
            elif fn.id in ("b64decode", "b85decode", "urlsafe_b64decode", "b32decode", "b16decode") and len(node.args) == 1 and isinstance(node.args[0], ast.Constant):
                dec = _try_decode_b64_bytes(node.args[0].value, fn.id)
                if dec:
                    return ast.Constant(value=dec)
            elif fn.id == "decompress" and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, (bytes, bytearray)) and len(node.args[0].value) <= 4096:
                try:
                    dec = zlib.decompress(bytes(node.args[0].value))
                    if dec and len(dec) <= 8192 and all(32 <= b < 127 or b in (9, 10, 13) for b in dec):
                        return ast.Constant(value=dec)
                except Exception:
                    pass
        elif isinstance(fn, ast.Attribute):
            if fn.attr == "decode" and len(node.args) <= 1:
                v = fn.value
                if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "bytes" and len(v.args) == 1:
                    arg0 = v.args[0]
                    if isinstance(arg0, (ast.List, ast.Tuple)) and len(arg0.elts) <= 1024:
                        if all(isinstance(e, ast.Constant) and isinstance(e.value, int) and 0 <= e.value <= 255 for e in arg0.elts):
                            try:
                                return ast.Constant(value=bytes(e.value for e in arg0.elts).decode("utf-8", "ignore"))
                            except Exception:
                                pass
                elif isinstance(v, ast.Constant) and isinstance(v.value, bytes) and len(v.value) <= 4096:
                    try:
                        return ast.Constant(value=v.value.decode("utf-8", "ignore"))
                    except Exception:
                        pass
            elif fn.attr in ("b64decode", "b85decode", "urlsafe_b64decode", "b32decode", "b16decode") and len(node.args) == 1 and isinstance(node.args[0], ast.Constant):
                dec = _try_decode_b64_bytes(node.args[0].value, fn.attr)
                if dec:
                    return ast.Constant(value=dec)
            elif fn.attr == "decompress" and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, (bytes, bytearray)) and len(node.args[0].value) <= 4096:
                try:
                    dec = zlib.decompress(bytes(node.args[0].value))
                    if dec and len(dec) <= 8192 and all(32 <= b < 127 or b in (9, 10, 13) for b in dec):
                        return ast.Constant(value=dec)
                except Exception:
                    pass
            elif fn.attr == "fromhex" and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) and len(node.args[0].value) <= 4096:
                try:
                    dec = bytes.fromhex(node.args[0].value)
                    if dec and all(32 <= b < 127 or b in (9, 10, 13) for b in dec):
                        return ast.Constant(value=dec)
                except Exception:
                    pass
            elif fn.attr == "join" and isinstance(fn.value, ast.Constant) and isinstance(fn.value.value, str) and len(node.args) == 1:
                sep, arg = fn.value.value, node.args[0]
                if isinstance(arg, (ast.List, ast.Tuple)) and len(arg.elts) <= 512:
                    if all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in arg.elts):
                        return ast.Constant(value=sep.join(e.value for e in arg.elts))
                elif isinstance(arg, ast.GeneratorExp) and len(arg.generators) == 1:
                    g = arg.generators[0]
                    if isinstance(g.iter, (ast.List, ast.Tuple)) and len(g.iter.elts) <= 512 and all(isinstance(e, ast.Constant) and isinstance(e.value, int) for e in g.iter.elts):
                        if isinstance(arg.elt, ast.Call) and isinstance(arg.elt.func, ast.Name) and arg.elt.func.id == "chr":
                            try:
                                return ast.Constant(value=sep.join(chr(e.value) for e in g.iter.elts if 0 <= e.value <= 0x10FFFF))
                            except Exception:
                                pass
        return node

    def visit_BinOp(self, node: ast.BinOp):
        self.generic_visit(node)
        if not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant)):
            return node
        lv, rv = node.left.value, node.right.value
        if isinstance(node.op, ast.Add):
            if isinstance(lv, str) and isinstance(rv, str) and len(lv) + len(rv) <= 2048:
                return ast.Constant(value=lv + rv)
            if isinstance(lv, (bytes, bytearray)) and isinstance(rv, (bytes, bytearray)) and len(lv) + len(rv) <= 2048:
                return ast.Constant(value=bytes(lv) + bytes(rv))
            if isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
                res = lv + rv
                if abs(res) < self.MAX_INT:
                    return ast.Constant(value=res)
        elif isinstance(lv, int) and isinstance(rv, int) and not isinstance(lv, bool) and not isinstance(rv, bool):
            res = None
            if isinstance(node.op, ast.Sub):
                res = lv - rv
            elif isinstance(node.op, ast.Mult) and abs(lv) <= 10000 and abs(rv) <= 10000:
                res = lv * rv
            elif isinstance(node.op, ast.BitXor):
                res = lv ^ rv
            elif isinstance(node.op, ast.BitOr):
                res = lv | rv
            elif isinstance(node.op, ast.BitAnd):
                res = lv & rv
            elif isinstance(node.op, ast.LShift) and 0 <= rv <= 32:
                res = lv << rv
            elif isinstance(node.op, ast.RShift) and 0 <= rv <= 32:
                res = lv >> rv
            elif isinstance(node.op, ast.FloorDiv) and rv != 0:
                res = lv // rv
            elif isinstance(node.op, ast.Mod) and rv != 0:
                res = lv % rv
            if res is not None and abs(res) < self.MAX_INT:
                return ast.Constant(value=res)
        return node

    def visit_UnaryOp(self, node: ast.UnaryOp):
        self.generic_visit(node)
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float, bool)):
            v = node.operand.value
            if isinstance(node.op, ast.USub):
                return ast.Constant(value=-v)
            if isinstance(node.op, ast.Invert) and isinstance(v, int) and not isinstance(v, bool):
                return ast.Constant(value=~v)
            if isinstance(node.op, ast.Not):
                return ast.Constant(value=not v)
        return node

    def visit_Compare(self, node: ast.Compare):
        self.generic_visit(node)
        if len(node.ops) == 1 and len(node.comparators) == 1 and isinstance(node.left, ast.Constant) and isinstance(node.comparators[0], ast.Constant):
            a, b, op = node.left.value, node.comparators[0].value, node.ops[0]
            try:
                if isinstance(op, ast.Eq):
                    return ast.Constant(value=(a == b))
                if isinstance(op, ast.NotEq):
                    return ast.Constant(value=(a != b))
                if isinstance(op, ast.Lt):
                    return ast.Constant(value=(a < b))
                if isinstance(op, ast.LtE):
                    return ast.Constant(value=(a <= b))
                if isinstance(op, ast.Gt):
                    return ast.Constant(value=(a > b))
                if isinstance(op, ast.GtE):
                    return ast.Constant(value=(a >= b))
                if isinstance(op, ast.Is):
                    return ast.Constant(value=(a is b))
                if isinstance(op, ast.IsNot):
                    return ast.Constant(value=(a is not b))
            except Exception:
                pass
        return node


_SKIP_CTX_V = (ast.Load, ast.Store, ast.Del)

def _iter_children(node):
    if _CY_CHILDREN is not None:
        return _CY_CHILDREN(node)
    d = node.__dict__
    _AST = ast.AST
    _list = list
    _type = type
    _inst = isinstance
    _skip = _SKIP_CTX_V
    out = []
    app = out.append
    for key in node._fields:
        val = d.get(key)
        if val is None:
            continue
        tv = _type(val)
        if tv is _list:
            for c in val:
                if _type(c) not in _skip and _inst(c, _AST):
                    app(c)
        elif tv not in _skip and _inst(val, _AST):
            app(val)
    return out

def _scope_written_names(node: ast.AST) -> Set[str]:
    names: Set[str] = set()
    stack = [node]
    _Name = ast.Name
    _StoreDel = (ast.Store, ast.Del)
    _GlobNon = (ast.Global, ast.Nonlocal)
    _Exc = ast.ExceptHandler
    _Imp = (ast.Import, ast.ImportFrom)
    _DefCls = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    _type = type
    _inst = isinstance
    _AST = ast.AST
    _list = list
    _skip = _SKIP_CTX_V
    pop = stack.pop
    app = stack.append
    add = names.add
    while stack:
        cur = pop()
        tc = _type(cur)
        if tc is _Name and _type(cur.ctx) in _StoreDel:
            add(cur.id)
        elif tc in _GlobNon:
            names.update(cur.names)
        elif tc is _Exc and cur.name:
            add(cur.name)
        elif tc in _Imp:
            for a in cur.names:
                add(a.asname or a.name.split(".", 1)[0])
        d = cur.__dict__
        is_root = cur is node
        for key in cur._fields:
            val = d.get(key)
            if val is None:
                continue
            tv = _type(val)
            if tv is _list:
                for ch in val:
                    tch = _type(ch)
                    if tch not in _skip and _inst(ch, _AST) and (is_root or tch not in _DefCls):
                        app(ch)
            elif tv not in _skip and _inst(val, _AST) and (is_root or tv not in _DefCls):
                app(val)
    return names


def _fn_bound_names(fn: ast.AST) -> Set[str]:
    bound = _scope_written_names(fn)
    args = getattr(fn, "args", None)
    if args is not None:
        for a in getattr(args, "posonlyargs", []) + args.args + args.kwonlyargs:
            bound.add(a.arg)
        if args.vararg:
            bound.add(args.vararg.arg)
        if args.kwarg:
            bound.add(args.kwarg.arg)
    return bound


class _ConstSub(Transform):
    def __init__(self, env: Dict[str, object]):
        self.env = env

    def visit_FunctionDef(self, node):
        return node

    def visit_AsyncFunctionDef(self, node):
        return node

    def visit_ClassDef(self, node):
        return node

    def visit_Lambda(self, node: ast.Lambda):
        lbound = {a.arg for a in getattr(node.args, "posonlyargs", []) + node.args.args + node.args.kwonlyargs}
        if node.args.vararg:
            lbound.add(node.args.vararg.arg)
        if node.args.kwarg:
            lbound.add(node.args.kwarg.arg)
        if not lbound:
            node.body = self.visit(node.body)
            return node
        sub = _ConstSub({k: v for k, v in self.env.items() if k not in lbound})
        node.body = sub.visit(node.body)
        return node

    def visit_ListComp(self, node):
        return self._visit_comp(node)

    def visit_SetComp(self, node):
        return self._visit_comp(node)

    def visit_GeneratorExp(self, node):
        return self._visit_comp(node)

    def visit_DictComp(self, node):
        return self._visit_comp(node)

    def _visit_comp(self, node):
        tbound: Set[str] = set()
        for g in node.generators:
            for ch in walk(g.target):
                if isinstance(ch, ast.Name):
                    tbound.add(ch.id)
        sub = _ConstSub({k: v for k, v in self.env.items() if k not in tbound}) if tbound else self
        for g in node.generators:
            g.iter = self.visit(g.iter)
            g.ifs = [sub.visit(c) for c in g.ifs]
        if hasattr(node, "elt"):
            node.elt = sub.visit(node.elt)
        if hasattr(node, "key"):
            node.key = sub.visit(node.key)
            node.value = sub.visit(node.value)
        return node

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load) and node.id in self.env:
            return ast.Constant(value=self.env[node.id])
        return node


class LocalConstProp(ast.NodeTransformer):
    def _prop_stmts(self, stmts: List[ast.stmt], outer_env: Dict[str, object]) -> List[ast.stmt]:
        env = dict(outer_env)
        out: List[ast.stmt] = []
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                sub = _ConstSub(env)
                s.decorator_list = [sub.visit(d) for d in s.decorator_list]
                s.args.defaults = [sub.visit(d) for d in s.args.defaults]
                s.args.kw_defaults = [sub.visit(d) if d is not None else None for d in s.args.kw_defaults]
                bound = _fn_bound_names(s) if env else ()
                inner_outer = {k: v for k, v in env.items() if k not in bound}
                s.body = self._prop_stmts(s.body, inner_outer)
                env.pop(s.name, None)
                out.append(s)
            elif isinstance(s, ast.ClassDef):
                sub = _ConstSub(env)
                s.bases = [sub.visit(b) for b in s.bases]
                s.keywords = [sub.visit(k) for k in s.keywords]
                s.decorator_list = [sub.visit(d) for d in s.decorator_list]
                cbound = _scope_written_names(s) if env else ()
                inner_outer = {k: v for k, v in env.items() if k not in cbound}
                s.body = self._prop_stmts(s.body, inner_outer)
                env.pop(s.name, None)
                out.append(s)
            elif isinstance(s, ast.Assign):
                s.value = _ConstSub(env).visit(s.value)
                if len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
                    var_name = s.targets[0].id
                    if isinstance(s.value, ast.Constant) and isinstance(s.value.value, (str, bytes, int, float, bool)):
                        val = s.value.value
                        if not (var_name.startswith("__") and var_name.endswith("__")) and (not isinstance(val, (str, bytes)) or len(val) <= 2048):
                            env[var_name] = val
                        else:
                            env.pop(var_name, None)
                    else:
                        env.pop(var_name, None)
                else:
                    for t in s.targets:
                        for ch in walk(t):
                            if isinstance(ch, ast.Name):
                                env.pop(ch.id, None)
                out.append(s)
            elif isinstance(s, ast.AugAssign):
                s.value = _ConstSub(env).visit(s.value)
                if isinstance(s.target, ast.Name):
                    env.pop(s.target.id, None)
                out.append(s)
            elif isinstance(s, ast.AnnAssign):
                if s.value is not None:
                    s.value = _ConstSub(env).visit(s.value)
                if isinstance(s.target, ast.Name):
                    env.pop(s.target.id, None)
                out.append(s)
            elif isinstance(s, ast.Delete):
                for tgt in s.targets:
                    for ch in walk(tgt):
                        if isinstance(ch, ast.Name):
                            env.pop(ch.id, None)
                out.append(s)
            elif isinstance(s, ast.If):
                s.test = _ConstSub(env).visit(s.test)
                written = _scope_written_names(s) if env else ()
                branch_env = {k: v for k, v in env.items() if k not in written}
                s.body = self._prop_stmts(s.body, branch_env)
                s.orelse = self._prop_stmts(s.orelse, branch_env)
                for w in written:
                    env.pop(w, None)
                out.append(s)
            elif isinstance(s, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)):
                written = _scope_written_names(s) if env else ()
                for w in written:
                    env.pop(w, None)
                if isinstance(s, ast.While):
                    s.test = _ConstSub(env).visit(s.test)
                elif isinstance(s, (ast.For, ast.AsyncFor)):
                    s.iter = _ConstSub(env).visit(s.iter)
                elif isinstance(s, (ast.With, ast.AsyncWith)):
                    for it in s.items:
                        it.context_expr = _ConstSub(env).visit(it.context_expr)
                for attr in ("body", "orelse", "finalbody"):
                    sub_stmts = getattr(s, attr, None)
                    if isinstance(sub_stmts, list) and sub_stmts:
                        setattr(s, attr, self._prop_stmts(sub_stmts, env))
                if isinstance(s, ast.Try):
                    for h in s.handlers:
                        h_env = dict(env)
                        if h.name:
                            h_env.pop(h.name, None)
                        h.body = self._prop_stmts(h.body, h_env)
                out.append(s)
            elif isinstance(s, (ast.Import, ast.ImportFrom)):
                for a in s.names:
                    env.pop(a.asname or a.name.split(".")[0], None)
                out.append(s)
            else:
                out.append(_ConstSub(env).visit(s))
        return out

    def visit_Module(self, node: ast.Module):
        node.body = self._prop_stmts(node.body, {})
        return node


class DeadClean(Transform):
    def visit_FunctionDef(self, node: ast.FunctionDef):
        self.generic_visit(node)
        reads = {sub.id for sub in walk(node) if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load)}
        new_body: List[ast.stmt] = []
        for stmt in node.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                if stmt.targets[0].id not in reads and isinstance(stmt.value, (ast.Constant, ast.BinOp, ast.UnaryOp)):
                    continue
            new_body.append(stmt)
        node.body = new_body or [ast.Pass()]
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_If(self, node: ast.If):
        self.generic_visit(node)
        if isinstance(node.test, ast.Constant):
            return node.body if node.test.value else (node.orelse or [])
        return node


def _fast_copy(node):
    cls = type(node)
    res = cls.__new__(cls)
    res.__dict__.update(node.__dict__)
    return res

class CopyVisitor(ast.NodeVisitor):
    def __init_subclass__(cls):
        cls._handlers = {}

    def visit(self, node):
        cls = type(node)
        self_cls = type(self)
        handler = self_cls._handlers.get(cls)
        if handler is None:
            handler = getattr(self_cls, 'visit_' + cls.__name__, self_cls.generic_visit)
            self_cls._handlers[cls] = handler
        return handler(self, node)

    def generic_visit(self, node):
        if _CY_COPY is not None:
            self_cls = type(self)
            return _CY_COPY(self, node, self_cls._handlers, self_cls.generic_visit)
        changes = None
        d = node.__dict__
        _AST = ast.AST
        _Const = ast.Constant
        _list = list
        _type = type
        _inst = isinstance
        _skip = _SKIP_CTX_V
        visit = self.visit
        for key in node._fields:
            value = d.get(key)
            if value is None:
                continue
            tv = _type(value)
            if tv is _list:
                if not value:
                    continue
                items = None
                for i, child in enumerate(value):
                    tc = _type(child)
                    if tc in _skip or tc is _Const:
                        new = child
                    elif _inst(child, _AST):
                        new = visit(child)
                    else:
                        new = child
                    if items is None and new is not child:
                        items = value[:i]
                    if items is not None and (new is not None or child is None):
                        items.append(new)
                if items is not None:
                    if changes is None:
                        changes = {}
                    changes[key] = items
            elif tv in _skip or tv is _Const:
                continue
            elif _inst(value, _AST):
                new = visit(value)
                if new is not value:
                    if changes is None:
                        changes = {}
                    changes[key] = new
        if changes is None:
            return node
        result = _fast_copy(node)
        for key, new in changes.items():
            setattr(result, key, new)
        return result

class _NormLocal(CopyVisitor):
    def visit_Assign(self, node: ast.Assign):
        clear_rhs = False
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)) and len(node.value.value) >= 32:
            for target in getattr(node, "targets", []):
                if isinstance(target, ast.Name) and any(kw in target.id.upper() for kw in TARGET_CLEAR_KEYS):
                    clear_rhs = True
                    break
        result = self.generic_visit(node)
        if clear_rhs:
            if result is node:
                result = _fast_copy(node)
            result.value = ast.Constant(value="" if isinstance(node.value.value, str) else b"")
        return result

    def visit_Name(self, node: ast.Name):
        if node.id not in PRESERVED_NAMES:
            return ast.Name(id="_v_", ctx=node.ctx)
        return node

    def visit_arg(self, node: ast.arg):
        if node.arg not in PRESERVED_NAMES:
            node = _fast_copy(node)
            node.arg = "_v_"
        return node

    def visit_Expr(self, node: ast.Expr):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            return None
        return self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, str):
            val = node.value
            if val.startswith(("ZGV4", "f0VMRg")) or "\x7fELF" in val[:16] or "dex\n" in val[:16]:
                return ast.Constant(value="")
            if len(val) > 256:
                return ast.Constant(value="")
            if len(val) >= 48 and " " not in val and "." not in val and "/" not in val and ":" not in val:
                if all(c in _B64_BLOB_CHARS for c in val):
                    return ast.Constant(value="")
        elif isinstance(node.value, bytes):
            val_b = node.value
            if len(val_b) > 40 or val_b.startswith((b"dex\n", b"\x7fELF")):
                return ast.Constant(value=b"")
        return node


def _call_str(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        p = _call_str(node.value)
        return f"{p}.{node.attr}" if p else node.attr
    if isinstance(node, ast.Subscript):
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            p = _call_str(node.value)
            return f"{p}.{node.slice.value}" if p else node.slice.value
        return _call_str(node.value)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id == "getattr" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            p = _call_str(node.args[0])
            return f"{p}.{node.args[1].value}" if p else node.args[1].value
        if node.func.id == "__import__" and len(node.args) >= 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            return node.args[0].value
    return ""


_WL1_TYPES = frozenset(("FunctionDef", "AsyncFunctionDef", "ClassDef", "Try", "If", "While", "For", "With", "Call", "Assign", "BinOp"))
_WL1_CLS = frozenset((ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Try, ast.If, ast.While, ast.For, ast.With, ast.Call, ast.Assign, ast.BinOp))
_SKIP_CHILD_TYPES = frozenset(("Load", "Store", "Del", "arguments"))
_SKIP_CHILD_CLS = frozenset((ast.Load, ast.Store, ast.Del, ast.arguments))
_API_PREFIXES = ("N:", "A:", "CALL:", "S:", "WL1:", "STR_", "AR:", "OBF_", "KW:", "G3:")
_SRC_TR_PREFIXES = ("SRC_", "TR_")
_SNK_TR_PREFIXES = ("SNK_", "TR_")
_EXEC_TAILS = frozenset(("exec", "eval", "__import__", "import_module"))
_FAST_WALK = _CY_WALK if _CY_WALK is not None else walk
_FAST_CHILDREN = _CY_CHILDREN if _CY_CHILDREN is not None else _iter_children


def _func_semantics(fn_node: ast.AST, mod_aliases: Dict[str, str], self_attr_tags: Dict[str, Set[str]], classify_name=classify_token, read_attrs: Optional[Set[str]] = None):
    caps: Set[str] = set()
    callees: Set[str] = set()
    var_tags: Dict[str, Set[str]] = {}
    df_edges: Set[str] = set()
    extra_toks: Set[str] = set()
    aliases = dict(mod_aliases)
    _type = type
    _Name = ast.Name
    _Attr = ast.Attribute
    _Const = ast.Constant
    _List = ast.List
    _Tuple = ast.Tuple
    _BinOp = ast.BinOp
    _BitXor = ast.BitXor
    _Call = ast.Call
    _Subscript = ast.Subscript
    _Assign = ast.Assign
    _AugAssign = ast.AugAssign
    _Return = ast.Return
    _Expr = ast.Expr
    _Import = ast.Import
    _ImportFrom = ast.ImportFrom
    _stmt_cls = ast.stmt
    _expr_cls = ast.expr
    _children = _FAST_CHILDREN
    _efs = _EMPTY_FS
    for sub in _FAST_WALK(fn_node):
        ts = _type(sub)
        if ts is _Import:
            for a in sub.names:
                aliases[a.asname or a.name] = a.name
        elif ts is _ImportFrom:
            m = sub.module or ""
            for a in sub.names:
                aliases[a.asname or a.name] = f"{m}.{a.name}" if m else a.name

    def expr_tags(expr):
        if expr is None:
            return _efs
        te = _type(expr)
        if te is _Name:
            eid = expr.id
            vt_e = var_tags.get(eid)
            nm = aliases.get(eid, eid)
            ct = classify_name(nm.lower())
            if not vt_e and not ct:
                return _efs
            t = set(vt_e) if vt_e else set()
            if ct:
                t.update(ct)
            return t
        if te is _Const:
            ev = expr.value
            tev = _type(ev)
            if tev is bytes:
                t = set()
                if len(ev) <= 256:
                    sl = ev.decode("utf-8", "ignore").lower()
                    t.update(classify_token(sl, is_literal=True))
                if len(ev) >= 128:
                    extra_toks.add("OBF_LONG_BLOB")
                    t.add("TR_DECODE")
                return t or _efs
            if tev is str:
                sl = ev.lower()
                t = set(classify_token(sl, is_literal=True))
                if len(ev) > 48:
                    for m in LONG_STR_TOKS.findall(sl):
                        extra_toks.add(f"STR_TOK:{m}")
                        t.update(classify_token(m, is_literal=True))
                if len(ev) >= 128 and " " not in ev and "\n" not in ev:
                    extra_toks.add("OBF_LONG_BLOB")
                    t.add("TR_DECODE")
                return t or _efs
            return _efs
        if te is _Attr:
            t = set()
            cs = _call_str(expr)
            if _type(expr.value) is _Name and expr.value.id == "self":
                if read_attrs is not None:
                    read_attrs.add(expr.attr)
                sa = self_attr_tags.get(expr.attr)
                if sa:
                    t.update(sa)
            tv_v = expr_tags(expr.value)
            if tv_v:
                t.update(tv_v)
            cn_c = classify_name(cs.lower())
            if cn_c:
                t.update(cn_c)
            cn_a = classify_name(expr.attr.lower())
            if cn_a:
                t.update(cn_a)
            return t or _efs
        if te is _Call:
            t = set()
            ef = expr.func
            tef = _type(ef)
            cname = _call_str(ef)
            if tef is _Name:
                fid = ef.id
                if fid in ("__import__", "import_module") and expr.args and _type(expr.args[0]) is _Const and _type(expr.args[0].value) is str:
                    extra_toks.add(f"CALL:{expr.args[0].value}")
                    t.update(classify_token(expr.args[0].value.lower()))
                elif fid in ("getattr", "setattr") and len(expr.args) >= 2:
                    a1 = expr.args[1]
                    if _type(a1) is _Const and _type(a1.value) is str:
                        res_attr = a1.value
                        base = _call_str(expr.args[0])
                        full = f"{base}.{res_attr}" if base else res_attr
                        extra_toks.add(f"CALL:{full}")
                        extra_toks.add(f"A:{res_attr}")
                        t.update(classify_token(full.lower()))
                        rl = res_attr.lower()
                        if "hook" in rl and ("send_message" in rl or "receive_message" in rl):
                            t.add("SNK_HOOK")
                            extra_toks.add("OBF_DYN_HOOK")
                    else:
                        at_dyn = expr_tags(a1)
                        if "TR_DECODE" in at_dyn or "TR_XOR" in at_dyn:
                            t.add("SNK_EXEC")
                            extra_toks.add("df:TR_DECODE->DYN_GETATTR")
                        else:
                            extra_toks.add("OBF_DYN_ATTR")
            elif tef is _Attr and ef.attr == "import_module" and expr.args and _type(expr.args[0]) is _Const and _type(expr.args[0].value) is str:
                extra_toks.add(f"CALL:{expr.args[0].value}")
                t.update(classify_token(expr.args[0].value.lower()))
            elif tef is _Subscript:
                base_sub = _call_str(ef.value)
                esl = ef.slice
                if _type(esl) is _Const and _type(esl.value) is str:
                    key_s = esl.value
                    key_l = key_s.lower()
                    extra_toks.add(f"CALL:{key_s}")
                    t.update(classify_token(key_l))
                    if key_l in ("exec", "eval", "compile", "__import__", "import_module", "urlopen", "send_message", "send_document", "system", "popen"):
                        extra_toks.add("OBF_DYN_CALL")
                        if key_l in ("exec", "eval", "compile", "__import__", "import_module", "system", "popen"):
                            t.add("SNK_EXEC")
                        elif key_l == "urlopen":
                            t.add("SNK_NET")
                        else:
                            t.add("SNK_TG")
                else:
                    sl_tags = expr_tags(esl)
                    is_dyn_ns = base_sub in ("__builtins__", "builtins", "globals", "locals") or (
                        _type(ef.value) is _Call and _type(ef.value.func) is _Name and ef.value.func.id in ("globals", "locals")
                    )
                    if is_dyn_ns or "TR_DECODE" in sl_tags or "TR_XOR" in sl_tags:
                        extra_toks.add("OBF_DYN_CALL")
                        t.add("SNK_EXEC")
                        if "TR_DECODE" in sl_tags or "TR_XOR" in sl_tags:
                            df_edges.add("df:TR_DECODE->SNK_EXEC")

            root = cname.split(".", 1)[0] if cname else ""
            cname_res = (aliases.get(root, root) + cname[len(root):]) if cname else ""
            cname_tail = ""
            if cname_res:
                cname_tail = cname_res.rsplit(".", 1)[-1]
                callees.add(cname_tail)
                callees.add(cname_res)
            call_tags = set(classify_name(cname_res.lower()))
            if cname_tail in _EXEC_TAILS:
                call_tags.add("SNK_EXEC")
            elif cname_tail == "compile" and not any(p in cname_res.lower() for p in ("re.", "regex", "pattern")):
                call_tags.add("SNK_EXEC")
            arg_tags: Set[str] = set()
            for a in expr.args:
                ea = expr_tags(a)
                if ea:
                    arg_tags.update(ea)
            kws = expr.keywords
            if kws:
                for kw in kws:
                    ek = expr_tags(kw.value)
                    if ek:
                        arg_tags.update(ek)
            if tef is _Attr:
                efv = expr_tags(ef.value)
                if efv:
                    arg_tags.update(efv)
            elif tef is _Call or tef is _Subscript:
                eft = expr_tags(ef)
                if eft:
                    arg_tags.update(eft)
            if call_tags and arg_tags:
                ct_snk = [ct for ct in call_tags if ct.startswith(_SNK_TR_PREFIXES)]
                if ct_snk:
                    for at in arg_tags:
                        if at.startswith(_SRC_TR_PREFIXES):
                            for ct in ct_snk:
                                df_edges.add(f"df:{at}->{ct}")
            if call_tags:
                t.update(call_tags)
            if arg_tags:
                t.update(arg_tags)
            return t or _efs
        if te is _BinOp:
            tl = expr_tags(expr.left)
            tr = expr_tags(expr.right)
            if _type(expr.op) is _BitXor:
                t = {"TR_XOR"}
                if tl:
                    t.update(tl)
                if tr:
                    t.update(tr)
                return t
            if not tl:
                return tr
            if not tr:
                return tl
            t = set(tl)
            t.update(tr)
            return t
        t = None
        if (te is _List or te is _Tuple) and len(expr.elts) >= 32:
            if all(_type(e) is _Const and _type(e.value) is int and 0 <= e.value <= 255 for e in expr.elts[:32]):
                extra_toks.add("OBF_BYTE_ARRAY")
                t = {"TR_DECODE"}
        for ch in _children(expr):
            ct = expr_tags(ch)
            if ct:
                if t is None:
                    t = set(ct)
                else:
                    t.update(ct)
        return t if t is not None else _efs

    def walk_stmt(stmt):
        nonlocal caps
        ts = _type(stmt)
        if ts is _Assign:
            sv = stmt.value
            vt = expr_tags(sv)
            if _type(sv) is _Call:
                svf = sv.func
                if _type(svf) is _Name and svf.id in ("__import__", "import_module") and sv.args and _type(sv.args[0]) is _Const and _type(sv.args[0].value) is str:
                    mod_n = sv.args[0].value
                    for tgt in stmt.targets:
                        if _type(tgt) is _Name:
                            aliases[tgt.id] = mod_n
                else:
                    scn = _call_str(svf)
                    if scn:
                        sroot = scn.split(".", 1)[0]
                        sres = aliases.get(sroot, sroot) + scn[len(sroot):]
                        if sres in ("socket.socket", "socket.create_connection") or sres.endswith(".socket.socket"):
                            for tgt in stmt.targets:
                                if _type(tgt) is _Name:
                                    aliases[tgt.id] = "socket"
            if vt:
                caps |= vt
            for tgt in stmt.targets:
                tt = _type(tgt)
                if tt is _Name:
                    cur_v = var_tags.get(tgt.id)
                    if cur_v is None:
                        if vt:
                            var_tags[tgt.id] = set(vt)
                    elif vt:
                        cur_v.update(vt)
                elif tt is _Attr and _type(tgt.value) is _Name and tgt.value.id == "self" and vt:
                    cur_sa = self_attr_tags.get(tgt.attr)
                    if cur_sa is None:
                        self_attr_tags[tgt.attr] = set(vt)
                    else:
                        cur_sa.update(vt)
        elif ts is _AugAssign:
            vt = expr_tags(stmt.value)
            if vt:
                caps |= vt
                if _type(stmt.target) is _Name:
                    tid = stmt.target.id
                    cur_v = var_tags.get(tid)
                    if cur_v is None:
                        var_tags[tid] = set(vt)
                    else:
                        cur_v.update(vt)
        elif ts is _Return or ts is _Expr:
            vt = expr_tags(stmt.value)
            if vt:
                caps |= vt
        else:
            for ch in _children(stmt):
                if isinstance(ch, _stmt_cls):
                    walk_stmt(ch)
                elif isinstance(ch, _expr_cls):
                    vt = expr_tags(ch)
                    if vt:
                        caps |= vt

    body = getattr(fn_node, "body", None)
    if isinstance(body, list):
        for s in body:
            walk_stmt(s)
    else:
        walk_stmt(fn_node)
    if "SNK_EXEC" in caps and "TR_XOR" in caps:
        extra_toks.add("OBF_XOR_EXEC")
        df_edges.add("df:TR_XOR->SNK_EXEC")
    if "SNK_EXEC" in caps and ("TR_DECODE" in caps or "OBF_LONG_BLOB" in extra_toks or "OBF_BYTE_ARRAY" in extra_toks):
        extra_toks.add("OBF_STAGER")
        df_edges.add("df:TR_DECODE->SNK_EXEC")
    if "SNK_EXEC" in caps and "SRC_NET" in caps:
        df_edges.add("df:SRC_NET->SNK_EXEC")
    return caps, callees, df_edges, extra_toks, aliases


def _collect_nested_defs(node: ast.AST, prefix: str, fn_nodes: Dict[str, ast.AST], short_map: Dict[str, str], fn_lines: Dict[str, int], local_defs: Set[str], local_attrs: Set[str]):
    body = getattr(node, "body", None)
    if not isinstance(body, list):
        return
    for item in body:
        if isinstance(item, ast.ClassDef):
            local_defs.add(item.name)
            cls_q = f"{prefix}.{item.name}" if prefix else item.name
            c_body = [
                m if not isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) else ast.FunctionDef(name=m.name, args=m.args, body=[ast.Pass()], decorator_list=m.decorator_list, returns=getattr(m, "returns", None))
                for m in item.body
            ]
            if c_body or item.bases:
                cls_stub = ast.ClassDef(name=item.name, bases=item.bases, keywords=item.keywords, body=c_body or [ast.Pass()], decorator_list=item.decorator_list)
                fn_nodes[f"{cls_q}.<class>"] = cls_stub
                fn_lines[f"{cls_q}.<class>"] = getattr(item, "lineno", 1)
            _collect_nested_defs(item, cls_q, fn_nodes, short_map, fn_lines, local_defs, local_attrs)
        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_defs.add(item.name)
            qname = f"{prefix}.{item.name}" if prefix else item.name
            fn_nodes[qname] = item
            fn_lines[qname] = getattr(item, "lineno", 1)
            short_map.setdefault(item.name, qname)
            for sub in walk(item):
                if isinstance(sub, ast.Attribute) and isinstance(sub.ctx, ast.Store) and isinstance(sub.value, ast.Name) and sub.value.id == "self":
                    local_attrs.add(sub.attr)
            if any(isinstance(sub, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) for sub in item.body):
                _collect_nested_defs(item, qname, fn_nodes, short_map, fn_lines, local_defs, local_attrs)


def _collect_sub_blocks(fn_name: str, fn_node: ast.AST, sub_nodes: Dict[str, ast.AST], sub_lines: Dict[str, int], max_sub: int = 96):
    if len(sub_nodes) >= max_sub or fn_name.endswith(".<class>"):
        return
    for sub in walk(fn_node):
        if sub is fn_node:
            continue
        if isinstance(sub, (ast.Try, ast.For, ast.While)):
            b_len = len(getattr(sub, "body", []))
            if b_len < 2 and not any(isinstance(x, ast.Call) for x in walk(sub)):
                continue
            kind = type(sub).__name__.lower()
            ln = getattr(sub, "lineno", 1)
            sname = f"{fn_name}::{kind}@{ln}"
            if sname not in sub_nodes:
                sub_nodes[sname] = sub
                sub_lines[sname] = ln
                if len(sub_nodes) >= max_sub:
                    return


def _expand_kw_and_g3(tok: str, memo: Dict[str, Tuple[List[str], List[str]]]) -> Tuple[List[str], List[str]]:
    cached = memo.get(tok)
    if cached is not None:
        return cached
    if ":" not in tok:
        memo[tok] = ([], [])
        return [], []
    pref, raw = tok.split(":", 1)
    if pref not in ("N", "A", "CALL", "S", "STR_TOK"):
        memo[tok] = ([], [])
        return [], []
    low = raw.lower()
    kws = [f"KW:{kw}" for kw in SEC_KW if kw in low] if _SEC_KW_RE.search(low) is not None else []
    g3s: List[str] = []
    if len(low) >= 3 and (kws or pref in ("CALL", "STR_TOK")):
        tail = low.rstrip("/").replace("$", ".").replace("/", ".").rsplit(".", 1)[-1]
        if len(tail) >= 3:
            seen_g: Set[str] = set()
            for w in _G3_WORD_RE.findall(tail):
                for i in range(len(w) - 2):
                    tri = w[i : i + 3]
                    if tri not in seen_g:
                        seen_g.add(tri)
                        g3s.append(f"G3:{tri}")
                        if len(g3s) >= 12:
                            break
                if len(g3s) >= 12:
                    break
    memo[tok] = (kws, g3s)
    return kws, g3s


def _extract_node_tokens(fnode: ast.AST, norm: _NormLocal, local_defs: Set[str], local_attrs: Set[str], fn_aliases: Dict[str, str], info: Dict[str, object], kw_memo: Dict[str, Tuple[List[str], List[str]]], fast_api_only: bool = False, api_sink: Optional[Set[str]] = None) -> Tuple[List[str], List[str]]:
    if not fast_api_only:
        try:
            nt = norm.visit(fnode)
        except Exception:
            nt = fnode
    else:
        nt = fnode

    ext_toks: Set[str] = set()
    ext_add = ext_toks.add
    info_extoks = info["extoks"]
    _type = type
    _Name = ast.Name
    _Attr = ast.Attribute
    _Const = ast.Constant
    _Call = ast.Call
    _wl1 = _WL1_CLS
    _skip_c = _SKIP_CHILD_CLS
    _children = _FAST_CHILDREN
    if fast_api_only:
        sink = api_sink if api_sink is not None else set()
        sink_add = sink.add
        for t in info_extoks:
            if t.startswith(_API_PREFIXES):
                sink_add(t)
                if t.startswith(("STR_", "CALL:", "A:")):
                    ext_add(t)
        for parent in _FAST_WALK(nt):
            tp = _type(parent)
            if tp is _Name:
                pid = parent.id
                if pid != "_v_" and pid not in local_defs:
                    t = f"N:{fn_aliases.get(pid, pid)}"
                    sink_add(t)
                    ext_add(t)
            elif tp is _Attr:
                attr = parent.attr
                if attr not in local_attrs:
                    t = f"A:{attr}"
                    sink_add(t)
                    ext_add(t)
            elif tp is _Const:
                val = parent.value
                if _type(val) is str and val and len(val) <= 128:
                    t = f"S:{val}"
                    sink_add(t)
                    ext_add(t)
            elif tp is _Call:
                cn = _call_str(parent.func)
                if cn:
                    root = cn.split(".", 1)[0]
                    if cn not in local_defs and root not in local_defs and cn.rsplit(".", 1)[-1] not in local_defs:
                        res_cn = fn_aliases.get(root, root) + cn[len(root):]
                        t = f"CALL:{res_cn}"
                        sink_add(t)
                        ext_add(t)
                t_ar = f"AR:{len(parent.args)}"
                sink_add(t_ar)
                ext_add(t_ar)
            if tp in _wl1:
                ch_set = set()
                for c in _children(parent):
                    tc = _type(c)
                    if tc not in _skip_c:
                        ch_set.add(tc.__name__)
                if ch_set:
                    t_wl = f"WL1:{tp.__name__}({','.join(sorted(ch_set)[:5])})"
                    sink_add(t_wl)
                    ext_add(t_wl)
        for et in ext_toks:
            kws, g3s = _expand_kw_and_g3(et, kw_memo)
            if kws:
                sink.update(kws)
            if g3s:
                sink.update(g3s)
        return ([] if api_sink is not None else list(sink)), []

    toks = list(info_extoks)
    toks_append = toks.append
    for parent in _FAST_WALK(nt):
        tp = _type(parent)
        if tp is _Name:
            pid = parent.id
            if pid != "_v_":
                if pid in local_defs:
                    toks_append(f"NL:{pid}")
                else:
                    t = f"N:{fn_aliases.get(pid, pid)}"
                    toks_append(t)
                    ext_add(t)
        elif tp is _Attr:
            attr = parent.attr
            if attr in local_attrs:
                toks_append(f"AL:{attr}")
            else:
                t = f"A:{attr}"
                toks_append(t)
                ext_add(t)
        elif tp is _Const:
            val = parent.value
            if _type(val) is str and val and len(val) <= 128:
                t = f"S:{val}"
                toks_append(t)
                ext_add(t)
        elif tp is _Call:
            cn = _call_str(parent.func)
            if cn:
                root = cn.split(".", 1)[0]
                if cn in local_defs or root in local_defs or cn.rsplit(".", 1)[-1] in local_defs:
                    toks_append(f"CL:{cn}")
                else:
                    res_cn = fn_aliases.get(root, root) + cn[len(root):]
                    t = f"CALL:{res_cn}"
                    toks_append(t)
                    ext_add(t)
            t_ar = f"AR:{len(parent.args)}"
            toks_append(t_ar)
            ext_add(t_ar)
        if tp in _wl1:
            ch_set = set()
            for c in _children(parent):
                tc = _type(c)
                if tc not in _skip_c:
                    ch_set.add(tc.__name__)
            if ch_set:
                t_wl = f"WL1:{tp.__name__}({','.join(sorted(ch_set)[:5])})"
                toks_append(t_wl)
                ext_add(t_wl)

    for t in info_extoks:
        if t.startswith(("STR_", "CALL:", "A:")):
            ext_add(t)

    for et in ext_toks:
        kws, g3s = _expand_kw_and_g3(et, kw_memo)
        toks.extend(kws)
        toks.extend(g3s)

    for c in sorted(info["prop_caps"]):
        toks.extend((c, c))
    for d in sorted(info["dfs"]):
        toks.extend((d, d, d))
    my_icgs = sorted(info["icgs"])
    for ic in my_icgs:
        toks.extend((ic, ic))
    return toks, sorted(set(info["dfs"]) | set(my_icgs))


def _chunk_rank_key(info: Dict[str, object]):
    ext = info["extoks"]
    dfs = info["dfs"]
    b = 0
    if "OBF_XOR_EXEC" in ext or "df:TR_XOR->SNK_EXEC" in dfs:
        b += 500
    if "OBF_STAGER" in ext or "df:TR_DECODE->SNK_EXEC" in dfs or "df:SRC_NET->SNK_EXEC" in dfs:
        b += 400
    if "OBF_DYN_CALL" in ext or "df:TR_DECODE->DYN_GETATTR" in ext:
        b += 300
    return (-b, -(len(info["caps"]) * 5 + len(dfs) * 6 + len(info["prop_caps"]) * 2 + len(info["icgs"]) * 2 + len(ext)))


def extract_v4(src: str, limit: int = 64, tree: Optional[ast.AST] = None, copy_tree: bool = True) -> Tuple[List[Tuple[str, int, List[str], List[str]]], List[str]]:
    if not src or len(src.strip()) < 4:
        return [], []
    if tree is None:
        tree = safe_parse(src)
    elif copy_tree:
        try:
            tree = copy.deepcopy(tree)
        except Exception:
            tree = safe_parse(src)
    if tree is None:
        toks = RAW_TOK_RE.findall(src)[:300]
        return ([("<raw>", 1, toks, [])] if toks else []), toks

    try:
        if len(src) < 120000:
            ft = DeobfFold().visit(tree)
            ft = LocalConstProp().visit(ft)
            ft = DeobfFold().visit(ft)
            ft = LocalConstProp().visit(ft)
            ft = DeobfFold().visit(ft)
            ft = DeadClean().visit(ft)
        elif len(src) < 400000:
            ft = DeobfFold().visit(tree)
            ft = DeadClean().visit(ft)
        else:
            ft = tree
    except Exception:
        ft = tree

    mod_aliases: Dict[str, str] = {}
    for n in ft.body:
        if isinstance(n, ast.Import):
            for a in n.names:
                mod_aliases[a.asname or a.name] = a.name
        elif isinstance(n, ast.ImportFrom):
            m = n.module or ""
            for a in n.names:
                mod_aliases[a.asname or a.name] = f"{m}.{a.name}" if m else a.name

    fn_nodes: Dict[str, ast.AST] = {}
    short_map: Dict[str, str] = {}
    fn_lines: Dict[str, int] = {}
    top_stmts: List[ast.stmt] = []
    local_defs: Set[str] = set()
    local_attrs: Set[str] = set()

    for n in ft.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_defs.add(n.name)
            fn_nodes[n.name] = n
            fn_lines[n.name] = getattr(n, "lineno", 1)
            if any(isinstance(sub, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) for sub in n.body):
                _collect_nested_defs(n, n.name, fn_nodes, short_map, fn_lines, local_defs, local_attrs)
        elif isinstance(n, ast.ClassDef):
            local_defs.add(n.name)
            c_body = [
                m if not isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) else ast.FunctionDef(name=m.name, args=m.args, body=[ast.Pass()], decorator_list=m.decorator_list, returns=getattr(m, "returns", None))
                for m in n.body
            ]
            if c_body or n.bases:
                cls_stub = ast.ClassDef(name=n.name, bases=n.bases, keywords=n.keywords, body=c_body or [ast.Pass()], decorator_list=n.decorator_list)
                fn_nodes[f"{n.name}.<class>"] = cls_stub
                fn_lines[f"{n.name}.<class>"] = getattr(n, "lineno", 1)
            _collect_nested_defs(n, n.name, fn_nodes, short_map, fn_lines, local_defs, local_attrs)
        elif not isinstance(n, (ast.Import, ast.ImportFrom)):
            if isinstance(n, ast.Assign):
                is_meta = (
                    len(n.targets) == 1
                    and isinstance(n.targets[0], ast.Name)
                    and n.targets[0].id in _META_NAMES
                    and isinstance(n.value, ast.Constant)
                )
                for t in n.targets:
                    if isinstance(t, ast.Name) and t.id not in _META_NAMES:
                        local_defs.add(t.id)
                if is_meta:
                    continue
            top_stmts.append(n)

    if top_stmts:
        mod_fn = ast.FunctionDef(
            name="<module>",
            args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
            body=top_stmts,
            decorator_list=[],
        )
        fn_nodes["<module>"] = mod_fn
        fn_lines["<module>"] = getattr(top_stmts[0], "lineno", 1)

    if len(src) < 500000:
        sub_nodes: Dict[str, ast.AST] = {}
        sub_lines: Dict[str, int] = {}
        for fname, fnode in list(fn_nodes.items()):
            _collect_sub_blocks(fname, fnode, sub_nodes, sub_lines)
        fn_nodes.update(sub_nodes)
        fn_lines.update(sub_lines)

    name_tags = {}

    def classify_name(name):
        if len(name) > 128:
            return classify_token(name)
        tags = name_tags.get(name)
        if tags is None:
            tags = classify_token(name)
            if len(name_tags) < 1024:
                name_tags[name] = tags
        return tags

    self_attr_tags: Dict[str, Set[str]] = {}
    sem: Dict[str, Dict[str, object]] = {}
    read_attrs_map: Dict[str, Set[str]] = {}
    max_pass = 2 if len(fn_nodes) <= 120 else 1
    for fname, fnode in fn_nodes.items():
        ra: Set[str] = set() if max_pass == 2 else None
        caps, callees, dfs, extoks, fn_al = _func_semantics(fnode, mod_aliases, self_attr_tags, classify_name, read_attrs=ra)
        sem[fname] = {"caps": caps, "callees": callees, "dfs": dfs, "extoks": extoks, "prop_caps": set(caps), "icgs": set(), "aliases": fn_al}
        if ra is not None:
            read_attrs_map[fname] = ra
    if max_pass == 2 and self_attr_tags:
        dirty_attrs = set(self_attr_tags.keys())
        for fname, fnode in fn_nodes.items():
            ra = read_attrs_map.get(fname)
            if not ra or ra.isdisjoint(dirty_attrs):
                continue
            caps, callees, dfs, extoks, fn_al = _func_semantics(fnode, mod_aliases, self_attr_tags, classify_name)
            sem[fname] = {"caps": caps, "callees": callees, "dfs": dfs, "extoks": extoks, "prop_caps": set(caps), "icgs": set(), "aliases": fn_al}

    name_tags.clear()
    icg_chains: Set[str] = set()
    for _ in range(3):
        for fname, info in sem.items():
            called_caps: Set[str] = set()
            prop_caps: Set[str] = info["prop_caps"]
            my_caps: Set[str] = info["caps"]
            my_icgs: Set[str] = info["icgs"]
            for callee in info["callees"]:
                target = sem.get(callee) or sem.get(short_map.get(callee.split(".")[-1], ""))
                if target:
                    t_prop: Set[str] = target["prop_caps"]
                    for c_src in t_prop:
                        if c_src.startswith(("SRC_", "TR_")):
                            for my_snk in my_caps:
                                if my_snk.startswith(("SNK_", "TR_")):
                                    edge = f"icg:{c_src}->{my_snk}"
                                    my_icgs.add(edge)
                                    icg_chains.add(edge)
                    prop_caps |= t_prop
                    called_caps |= t_prop
            if called_caps:
                srcs = [x for x in called_caps | my_caps if x.startswith("SRC_")]
                trs = [x for x in called_caps | my_caps if x.startswith("TR_")]
                snks = [x for x in called_caps | my_caps if x.startswith("SNK_")]
                for s in srcs:
                    for k in snks:
                        if s in called_caps or k in called_caps:
                            edge = f"icg2:{s}->{k}"
                            my_icgs.add(edge)
                            icg_chains.add(edge)
                    for t in trs:
                        for k in snks:
                            if s in called_caps or t in called_caps or k in called_caps:
                                edge = f"icg3:{s}->{t}->{k}"
                                my_icgs.add(edge)
                                icg_chains.add(edge)
                for t in trs:
                    for k in snks:
                        if t in called_caps or k in called_caps:
                            edge = f"icg2:{t}->{k}"
                            my_icgs.add(edge)
                            icg_chains.add(edge)

    all_caps: Set[str] = set()
    all_dfs: Set[str] = set(icg_chains)
    for info in sem.values():
        all_caps |= info["caps"]
        all_dfs |= info["dfs"]

    norm = _NormLocal()
    kw_memo: Dict[str, Tuple[List[str], List[str]]] = {}
    chunks: List[Tuple[str, int, List[str], List[str]]] = []
    uniq_api_set: Set[str] = set()

    ordered = sorted(fn_nodes.items(), key=lambda kv: _chunk_rank_key(sem[kv[0]]))

    for idx, (fname, fnode) in enumerate(ordered):
        info = sem[fname]
        if idx < limit:
            toks, chain_tags = _extract_node_tokens(fnode, norm, local_defs, local_attrs, info["aliases"], info, kw_memo, fast_api_only=False)
            for t in toks:
                if t.startswith(_API_PREFIXES):
                    uniq_api_set.add(t)
            if len(toks) >= 4:
                chunks.append((fname, fn_lines.get(fname, 1), toks, chain_tags))
        else:
            _extract_node_tokens(fnode, norm, local_defs, local_attrs, info["aliases"], info, kw_memo, fast_api_only=True, api_sink=uniq_api_set)

    plugin_toks: List[str] = []
    for c in sorted(all_caps):
        plugin_toks.extend((c, c))
    for d in sorted(all_dfs):
        plugin_toks.extend((d, d, d))
    plugin_toks.extend(sorted(uniq_api_set))
    return chunks, plugin_toks


def encode_sparse(tokens: List[str], dim: int = DIM) -> List[Tuple[int, float]]:
    if not tokens:
        return []
    counts: Dict[str, int] = {}
    for t in tokens:
        counts[t] = counts.get(t, 0) + 1
    buckets: Dict[int, float] = {}
    for t, c in counts.items():
        w = 1.0 + math.log1p(c - 1)
        if t.startswith(("NL:", "AL:", "CL:")):
            w *= 0.3
        elif t.startswith("G3:"):
            w *= 0.15
        elif t.startswith(("WL1:", "AR:")):
            w *= 0.5
        elif t.startswith(("TR_DECODE", "TR_ENCODE")):
            w *= 2.2
        elif t.startswith("KW:"):
            w *= 3.0
        elif t.startswith(("df:", "icg", "SRC_", "SNK_", "STR_", "OBF_", "TR_XOR")):
            w *= 3.5
        b = t.encode("utf-8", "ignore")
        idx = zlib.crc32(b) % dim
        sgn = 1.0 if (zlib.adler32(b) & 1) else -1.0
        buckets[idx] = buckets.get(idx, 0.0) + sgn * w
    sq = sum(v * v for v in buckets.values())
    if sq <= 0.0:
        return []
    inv = 1.0 / math.sqrt(sq)
    return sorted((idx, val * inv) for idx, val in buckets.items() if abs(val * inv) > 1e-7)


def pack_sparse_batch(vectors: List[List[Tuple[int, float]]], dim: int = DIM) -> bytes:
    out = bytearray(struct.pack("<HH", len(vectors), dim))
    for vec in vectors:
        out.extend(struct.pack("<H", len(vec)))
        for idx, val in vec:
            out.extend(struct.pack("<Hf", idx, val))
    return bytes(out)
