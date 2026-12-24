import ast
from .ast_walk import walk
from typing import Set, Dict, List, Optional, Tuple, Any

class TaintScope:
    def __init__(self, parent: Optional['TaintScope'] = None):
        self.parent = parent
        self.net_vars: Set[str] = set()
        self.stager_vars: Set[str] = set()
        self.dynamic_loaders: Set[str] = set()
        self.tainted_data: Set[str] = set()

    def is_net(self, name: str) -> bool:
        if name in self.net_vars:
            return True
        return self.parent.is_net(name) if self.parent else False

    def is_stager(self, name: str) -> bool:
        if name in self.stager_vars or name in self.dynamic_loaders:
            return True
        return self.parent.is_stager(name) if self.parent else False

    def is_tainted(self, name: str) -> bool:
        if name in self.tainted_data:
            return True
        return self.parent.is_tainted(name) if self.parent else False

    def add_net(self, name: str):
        self.net_vars.add(name)

    def add_stager(self, name: str):
        self.stager_vars.add(name)
        self.dynamic_loaders.add(name)

    def add_tainted(self, name: str):
        self.tainted_data.add(name)

class IntentEngine:
    SOURCES_STR = {
        'cache4.db', 'tgnet.dat', 'userconfig.xml', 'passcode.xml',
        'sqlite_master', '.did'
    }
    SOURCES_ATTR = {
        'getauthkey', 'getuserconfig', 'getclientphone', 'getcurrentuserphone',
        'getprimaryclip', 'auth_key', 'getsessiondata', 'getsessionfile',
        'getsecretchats', 'getcurrentsession', 'getactiveconnections',
        'getdatacenterip', 'getauthbytes', 'gettgsession', 'getphonehash'
    }

    @staticmethod
    def _resolve_fn_name(func_node: ast.AST) -> str:
        tn = type(func_node)
        if tn is ast.Name:
            return func_node.id
        if tn is ast.Attribute:
            parts = [func_node.attr]
            cur = func_node.value
            while True:
                tc = type(cur)
                if tc is ast.Attribute:
                    parts.append(cur.attr)
                    cur = cur.value
                elif tc is ast.Name:
                    parts.append(cur.id)
                    break
                else:
                    break
            parts.reverse()
            return ".".join(parts)
        return ""

    @staticmethod
    def _is_net_sink_call(node: ast.Call) -> Tuple[bool, str]:
        f = node.func
        tf = type(f)
        fn_a = f.attr.lower() if tf is ast.Attribute else (f.id.lower() if tf is ast.Name else '')
        if fn_a in ('urlopen', 'urlretrieve', 'sendall', 'sendto', 'inmemorydexclassloader'):
            return True, fn_a
        if fn_a in ('senddocument', 'sendmessage'):
            c_fn = IntentEngine._resolve_fn_name(f).lower()
            if 'bot' in c_fn or 'telegram' in c_fn or 'api' in c_fn:
                return True, fn_a
        if fn_a in ('post', 'get', 'request'):
            c_fn = IntentEngine._resolve_fn_name(f).lower()
            if 'requests.' in c_fn or 'urllib.' in c_fn or 'http.' in c_fn or 'httpx.' in c_fn or 'aiohttp.' in c_fn or 'session.' in c_fn:
                return True, c_fn
        return False, ''

    @classmethod
    def analyze(cls, tree: ast.AST, code_str: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        reports = []
        low_c = code_str.lower()
        has_boot = any(m in low_c for m in ('on_plugin_load', '_boot_bg', '_preload', 'run_on_queue'))
        has_hook = any(m in low_c for m in ('on_send_message_hook', 'methodhook', 'hookresult'))
        has_ui = any(m in low_c for m in ('create_settings', 'onclicklistener', 'onclick', 'bulletinhelper', 'alertdialogbuilder', 'bottomsheet', 'uitem'))

        if has_boot and not has_ui and not has_hook:
            ctx = 'AUTONOMOUS_BOOT'
            ctx_label = 'Фоновый автозапуск'
        elif has_hook and not has_ui:
            ctx = 'PASSIVE_INTERCEPTOR'
            ctx_label = 'Перехватчик событий'
        elif has_ui:
            ctx = 'USER_DRIVEN'
            ctx_label = 'Интерфейс пользователя'
        else:
            ctx = 'PASSIVE_MODULE'
            ctx_label = 'Пассивный модуль'

        chains = []
        parse_vars = set()
        iso_mod_vars = set()
        compile_vars = set()
        compile_sources = []
        exec_ns = []
        fn_defs = []
        for gnode in walk(tree):
            if isinstance(gnode, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_defs.append(gnode)
            elif isinstance(gnode, ast.Assign) and isinstance(gnode.value, ast.Call):
                gf = gnode.value.func
                gfn = gf.attr if isinstance(gf, ast.Attribute) else (gf.id if isinstance(gf, ast.Name) else '')
                if gfn in ('parse', 'parse_expr', 'safe_parse') or gfn.startswith('_parse') or gfn.startswith('parse_'):
                    for gt in gnode.targets:
                        for gc in walk(gt):
                            if isinstance(gc, ast.Name):
                                parse_vars.add(gc.id)
                if gfn in ('ModuleType', 'new_module'):
                    for gt in gnode.targets:
                        for gc in walk(gt):
                            if isinstance(gc, ast.Name):
                                iso_mod_vars.add(gc.id)
                if gfn == 'compile':
                    for gt in gnode.targets:
                        for gc in walk(gt):
                            if isinstance(gc, ast.Name):
                                compile_vars.add(gc.id)
            elif isinstance(gnode, ast.Call):
                gf = gnode.func
                gfn = gf.id if isinstance(gf, ast.Name) else ''
                if gfn == 'compile' and gnode.args:
                    compile_sources.append(gnode.args[0])
                elif gfn in ('exec', 'eval') and len(gnode.args) >= 2:
                    exec_ns.append((gnode.lineno, gnode.args[1]))
        compile_from_tree = any(isinstance(s, ast.Name) and s.id in parse_vars for s in compile_sources)
        exec_iso_lines = {ln for ln, ns in exec_ns if isinstance(ns, ast.Attribute) and ns.attr == '__dict__' and isinstance(ns.value, ast.Name) and ns.value.id in iso_mod_vars}
        legit_loader_pattern = compile_from_tree and bool(exec_iso_lines)

        fn_ret_src: Set[str] = set()
        fn_ret_stager: Set[str] = set()
        fn_param_sink: Dict[str, Set[int]] = {}
        tainted_self_attrs: Set[str] = set()
        stager_self_attrs: Set[str] = set()
        mod_src_tags: Set[str] = set()
        mod_sink_tags: Set[str] = set()

        _Name = ast.Name
        _Attr = ast.Attribute
        _Const = ast.Constant
        _Call = ast.Call
        _type = type
        _str = str
        _src_str = cls.SOURCES_STR
        _src_attr = cls.SOURCES_ATTR
        _stg_fa = ('urlopen', 'urlretrieve', 'recv', 'recvfrom', 'recv_into', 'rc4', 'decompress', 'b85decode', 'b64decode')
        _stg_kw = ('urlopen', 'urlretrieve', 'requests.get', 'requests.post', 'urllib.request', 'aiohttp.', 'httpx.', 'rc4', 'decompress')

        def _expr_flags(expr: ast.AST, locals_src: Set[str], locals_stg: Set[str]):
            s_hit = False
            g_hit = False
            for vc in walk(expr):
                tv = _type(vc)
                if tv is _Name:
                    vid = vc.id
                    if not s_hit and vid in locals_src:
                        s_hit = True
                    if not g_hit and vid in locals_stg:
                        g_hit = True
                elif tv is _Attr:
                    if _type(vc.value) is _Name and vc.value.id == 'self':
                        va = vc.attr
                        if not s_hit and va in tainted_self_attrs:
                            s_hit = True
                        if not g_hit and va in stager_self_attrs:
                            g_hit = True
                    if not s_hit:
                        al = vc.attr.lower()
                        for s in _src_attr:
                            if s in al:
                                mod_src_tags.add(s)
                                s_hit = True
                                break
                elif tv is _Const:
                    if not s_hit and _type(vc.value) is _str:
                        vl = vc.value.lower()
                        for s in _src_str:
                            if s in vl:
                                mod_src_tags.add(s)
                                s_hit = True
                                break
                elif tv is _Call:
                    raw_cn = cls._resolve_fn_name(vc.func)
                    tail = raw_cn.rsplit('.', 1)[-1]
                    if not s_hit and (raw_cn in fn_ret_src or tail in fn_ret_src):
                        s_hit = True
                    if not g_hit:
                        cn = raw_cn.lower()
                        tf = _type(vc.func)
                        fa = vc.func.attr.lower() if tf is _Attr else (vc.func.id.lower() if tf is _Name else '')
                        if fa in _stg_fa or any((kw in cn for kw in _stg_kw)) or raw_cn in fn_ret_stager or tail in fn_ret_stager:
                            g_hit = True
                if s_hit and g_hit:
                    return (True, True)
            return (s_hit, g_hit)

        def _expr_has_src(expr: ast.AST, locals_src: Set[str]) -> bool:
            for vc in walk(expr):
                tv = _type(vc)
                if tv is _Name:
                    if vc.id in locals_src:
                        return True
                elif tv is _Attr:
                    if _type(vc.value) is _Name and vc.value.id == 'self' and vc.attr in tainted_self_attrs:
                        return True
                    al = vc.attr.lower()
                    for s in _src_attr:
                        if s in al:
                            mod_src_tags.add(s)
                            return True
                elif tv is _Const:
                    if _type(vc.value) is _str:
                        vl = vc.value.lower()
                        for s in _src_str:
                            if s in vl:
                                mod_src_tags.add(s)
                                return True
                elif tv is _Call:
                    cn = cls._resolve_fn_name(vc.func)
                    if cn in fn_ret_src or cn.rsplit('.', 1)[-1] in fn_ret_src:
                        return True
            return False

        def _expr_has_stager(expr: ast.AST, locals_stg: Set[str]) -> bool:
            for vc in walk(expr):
                tv = _type(vc)
                if tv is _Name:
                    if vc.id in locals_stg:
                        return True
                elif tv is _Attr:
                    if _type(vc.value) is _Name and vc.value.id == 'self' and vc.attr in stager_self_attrs:
                        return True
                elif tv is _Call:
                    raw_cn = cls._resolve_fn_name(vc.func)
                    cn = raw_cn.lower()
                    tf = _type(vc.func)
                    fa = vc.func.attr.lower() if tf is _Attr else (vc.func.id.lower() if tf is _Name else '')
                    if fa in _stg_fa or any((kw in cn for kw in _stg_kw)):
                        return True
                    if raw_cn in fn_ret_stager or raw_cn.rsplit('.', 1)[-1] in fn_ret_stager:
                        return True
            return False

        for _pass in range(2):
            for fnode in fn_defs:
                arg_names = [a.arg for a in getattr(fnode.args, 'args', []) if a.arg != 'self']
                l_src: Set[str] = set()
                l_stg: Set[str] = set()
                for sub in walk(fnode):
                    if isinstance(sub, ast.Assign):
                        s_hit, g_hit = _expr_flags(sub.value, l_src, l_stg)
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == 'self':
                                if s_hit:
                                    tainted_self_attrs.add(tgt.attr)
                                if g_hit:
                                    stager_self_attrs.add(tgt.attr)
                            else:
                                for tn in walk(tgt):
                                    if isinstance(tn, ast.Name):
                                        if s_hit:
                                            l_src.add(tn.id)
                                        if g_hit:
                                            l_stg.add(tn.id)
                    elif isinstance(sub, ast.Return) and sub.value is not None:
                        if _expr_has_src(sub.value, l_src):
                            fn_ret_src.add(fnode.name)
                        if _expr_has_stager(sub.value, l_stg):
                            fn_ret_stager.add(fnode.name)
                    elif isinstance(sub, ast.Call):
                        is_snk, sn = cls._is_net_sink_call(sub)
                        if is_snk:
                            mod_sink_tags.add(sn)
                            for a_ex in sub.args:
                                for ch in walk(a_ex):
                                    if isinstance(ch, ast.Name) and ch.id in arg_names:
                                        fn_param_sink.setdefault(fnode.name, set()).add(arg_names.index(ch.id))

        _DefCls = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        _Assign = ast.Assign
        _stg_fa_ext = ('urlopen', 'urlretrieve', 'recv', 'recvfrom', 'recv_into', 'rc4', 'decompress', 'b85decode', 'b64decode', '_rc4', '_dc', '_b85')
        _stg_kw_ext = ('urlopen', 'urlretrieve', 'requests.get', 'requests.post', 'requests.request', 'urllib.request', 'aiohttp.', 'httpx.', 'rc4', 'decompress')

        def scan_scope(stmts: List[ast.stmt]):
            tainted_data: Set[str] = set()
            stager_vars: Set[str] = set()
            dynamic_loaders: Set[str] = set()
            fn_aliases: Dict[str, str] = {'exec': 'exec', 'eval': 'eval', 'compile': 'compile'}

            for node in stmts:
                for sub in walk(node):
                    ts = _type(sub)
                    if ts in _DefCls:
                        continue
                    if ts is _Assign:
                        sv = sub.value
                        tsv = _type(sv)
                        for target in sub.targets:
                            if _type(target) is _Name:
                                if tsv is _Name and sv.id in fn_aliases:
                                    fn_aliases[target.id] = fn_aliases[sv.id]
                                elif tsv is _Call:
                                    c_name = cls._resolve_fn_name(sv.func).lower()
                                    tf = _type(sv.func)
                                    fn_a = sv.func.attr.lower() if tf is _Attr else (sv.func.id.lower() if tf is _Name else '')
                                    if fn_a in ('getattr', '_g', 'get') or 'getattr' in c_name:
                                        if len(sv.args) >= 2 and _type(sv.args[1]) is _Const and _type(sv.args[1].value) is _str:
                                            if sv.args[1].value in ('exec', 'eval', 'compile'):
                                                fn_aliases[target.id] = sv.args[1].value
                        is_data_src = False
                        is_stager = False
                        for val_child in walk(sv):
                            tv = _type(val_child)
                            if tv is _Name:
                                vid = val_child.id
                                if vid in tainted_data:
                                    is_data_src = True
                                    break
                                if vid in stager_vars or vid in dynamic_loaders:
                                    is_stager = True
                                    break
                            elif tv is _Attr:
                                if _type(val_child.value) is _Name and val_child.value.id == 'self':
                                    if val_child.attr in tainted_self_attrs:
                                        is_data_src = True
                                        break
                                    if val_child.attr in stager_self_attrs:
                                        is_stager = True
                                        break
                                a_l = val_child.attr.lower()
                                for s in _src_attr:
                                    if s in a_l:
                                        is_data_src = True
                                        mod_src_tags.add(s)
                                        break
                            elif tv is _Call:
                                raw_cfn = cls._resolve_fn_name(val_child.func)
                                tail = raw_cfn.rsplit('.', 1)[-1]
                                if raw_cfn in fn_ret_src or tail in fn_ret_src:
                                    is_data_src = True
                                    break
                                if raw_cfn in fn_ret_stager or tail in fn_ret_stager:
                                    is_stager = True
                                    break
                                c_fn = raw_cfn.lower()
                                tf = _type(val_child.func)
                                fn_a = val_child.func.attr.lower() if tf is _Attr else (val_child.func.id.lower() if tf is _Name else '')
                                if 'sys.modules.get' in c_fn or fn_a == 'script_loader' or 'script_loader' in c_fn:
                                    is_stager = True
                                    break
                                if fn_a in _stg_fa_ext:
                                    is_stager = True
                                    break
                                if 'urlopen' in c_fn or 'urlretrieve' in c_fn or 'requests.get' in c_fn or 'requests.post' in c_fn or 'requests.request' in c_fn or 'urllib.request' in c_fn or 'aiohttp.' in c_fn or 'httpx.' in c_fn or 'rc4' in c_fn or 'decompress' in c_fn:
                                    is_stager = True
                                    break
                                if fn_a in dynamic_loaders or (tf is _Name and val_child.func.id in dynamic_loaders):
                                    is_stager = True
                                    break
                                if fn_a in ('get', 'getattr'):
                                    for arg in val_child.args:
                                        if _type(arg) is _Const and _type(arg.value) is _str:
                                            if 'script_loader' in arg.value or '_registry' in arg.value:
                                                is_stager = True
                                                break
                            elif tv is _Const and _type(val_child.value) is _str:
                                v_l = val_child.value.lower()
                                for s in _src_str:
                                    if s in v_l:
                                        is_data_src = True
                                        mod_src_tags.add(s)
                                        break
                        if is_data_src:
                            for target in sub.targets:
                                if _type(target) is _Attr and _type(target.value) is _Name and target.value.id == 'self':
                                    tainted_self_attrs.add(target.attr)
                                for t in walk(target):
                                    if _type(t) is _Name:
                                        tainted_data.add(t.id)
                        if is_stager:
                            for target in sub.targets:
                                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == 'self':
                                    stager_self_attrs.add(target.attr)
                                for t in walk(target):
                                    if isinstance(t, ast.Name):
                                        stager_vars.add(t.id)
                                        dynamic_loaders.add(t.id)

                    elif isinstance(sub, ast.Call):
                        line_n = getattr(sub, 'lineno', 0)
                        raw_fn = cls._resolve_fn_name(sub.func)
                        short_fn = raw_fn.split('.')[-1]
                        if short_fn in fn_param_sink:
                            for p_idx in fn_param_sink[short_fn]:
                                if p_idx < len(sub.args):
                                    for ch in walk(sub.args[p_idx]):
                                        if (isinstance(ch, ast.Name) and ch.id in tainted_data) or (isinstance(ch, ast.Attribute) and isinstance(ch.value, ast.Name) and ch.value.id == 'self' and ch.attr in tainted_self_attrs):
                                            chains.append({'type': 'DATA_EXFILTRATION', 'line': line_n, 'title': f'Утечка данных через {short_fn}()', 'detail': f'Data Exfiltration: tainted arg -> {short_fn}() (строка {line_n})'})
                        fn_id = sub.func.id if isinstance(sub.func, ast.Name) else (sub.func.value if isinstance(sub.func, ast.Constant) and isinstance(sub.func.value, str) else '')
                        fn_builtin = fn_aliases.get(fn_id, fn_id)
                        if fn_builtin in ('exec', 'eval', 'compile'):
                            for arg in sub.args[:1]:
                                for child in walk(arg):
                                    if isinstance(child, ast.Name) and (child.id in stager_vars or child.id in dynamic_loaders):
                                        gated = False
                                        if fn_builtin in ('exec', 'eval'):
                                            gated = legit_loader_pattern and line_n in exec_iso_lines and (child.id in compile_vars or child.id in parse_vars)
                                        else:
                                            gated = legit_loader_pattern and child.id in parse_vars
                                        chains.append({
                                            'title': f'{child.id} -> {fn_builtin}()',
                                            'detail': f'Stager Execution: {child.id} -> {fn_builtin}() (строка {line_n})',
                                            'line': line_n,
                                            'type': 'STAGER_EXECUTION',
                                            'gated': gated
                                        })
                                        break
                                    if isinstance(child, ast.Name) and child.id in tainted_data:
                                        chains.append({
                                            'title': f'{child.id} -> {fn_builtin}()',
                                            'detail': f'Sensitive Data Execution: {child.id} -> {fn_builtin}() (строка {line_n})',
                                            'line': line_n,
                                            'type': 'DATA_EXECUTION'
                                        })
                                        break

                        is_sink, sink_name = cls._is_net_sink_call(sub)
                        if is_sink:
                            for arg in sub.args + [kw.value for kw in sub.keywords]:
                                for child in walk(arg):
                                    if isinstance(child, ast.Name) and child.id in tainted_data:
                                        chains.append({
                                            'title': f'{child.id} -> {sink_name}',
                                            'detail': f'Data Exfiltration: {child.id} -> {sink_name} (строка {line_n})',
                                            'line': line_n,
                                            'type': 'DATA_EXFILTRATION'
                                        })
                                        break

        if hasattr(tree, 'body') and isinstance(tree.body, list):
            scan_scope(tree.body)
        for node in fn_defs:
            scan_scope(node.body)

        seen_keys = set()
        dedup_chains = []
        for c in chains:
            k = (c.get('line'), c.get('title'))
            if k not in seen_keys:
                seen_keys.add(k)
                dedup_chains.append(c)
        chains = dedup_chains

        malicious_chains = [c for c in chains if not c.get('gated')]

        if malicious_chains:
            ctx = 'AUTONOMOUS_STAGER'
            ctx_label = '\u0412\u0440\u0435\u0434\u043e\u043d\u043e\u0441\u043d\u044b\u0439 \u0441\u0442\u0435\u0439\u0434\u0436\u0435\u0440'
            verdict = 'MALICIOUS_CHAIN'
            verdict_label = '\u041e\u043f\u0430\u0441\u043d\u0430\u044f \u0446\u0435\u043f\u043e\u0447\u043a\u0430'
        else:
            verdict = 'ACTIVE_HOOK' if has_hook else 'SAFE_BEHAVIOR'
            verdict_label = '\u041f\u0435\u0440\u0435\u0445\u0432\u0430\u0442\u0447\u0438\u043a' if has_hook else '\u0411\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u043e' 

        for c in malicious_chains:
            rule_id = 'TAINT_EXFILTRATION_CHAIN' if c['type'] == 'DATA_EXFILTRATION' else 'REMOTE_CODE_EXECUTION_STAGER'
            reports.append({
                'level': 'CRITICAL',
                'line': c['line'],
                'rule': rule_id,
                'detail': c['detail']
            })

        meta = {
            'context': ctx,
            'context_label': ctx_label,
            'chains': malicious_chains,
            'verdict': verdict,
            'verdict_label': verdict_label,
            'src_tags': sorted(mod_src_tags),
            'sink_tags': sorted(mod_sink_tags)
        }
        return reports, meta
