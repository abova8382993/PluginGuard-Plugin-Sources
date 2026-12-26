import os
import ast
import re
from collections import Counter
import time
import base64
import zlib
import bz2
import lzma
import marshal
import math
import struct
import string
import binascii
import json
import hashlib
import types
import urllib.request
from typing import List, Dict, Any, Tuple, Optional
from .ast_fold import ASTFold
from .ast_walk import Transform, walk, _CY_TRANSFORM
from .const_prop import ConstProp
from .vec_fe import CopyVisitor
from .ast_eval import ASTEval, MockBuiltins, MockInstance
from .cache_db import _get_cache_dir, _save_debug_dump
from ..methods import get_pg_instance
from .accel import calc_entropy, xor_deobf
from .bin_probe import is_binary_asset, probe_bytes, scan_code_bins, _node_span, _xor_apply

def _is_safe_ast_node(self, node, allow_exec_capture: bool=False) -> bool:
    safe_nodes = (ast.Module, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Name, ast.Constant, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.BinOp, ast.UnaryOp, ast.Compare, ast.Call, ast.Attribute, ast.Subscript, ast.Slice, ast.Lambda, ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp, ast.comprehension, ast.FunctionDef, ast.arguments, ast.arg, ast.Return, ast.Expr, ast.If, ast.For, ast.While, ast.Break, ast.Continue, ast.Pass, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow, ast.LShift, ast.RShift, ast.BitOr, ast.BitXor, ast.BitAnd, ast.Invert, ast.Not, ast.USub, ast.UAdd, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Is, ast.IsNot, ast.In, ast.NotIn, ast.And, ast.Or, ast.BoolOp, ast.Try, ast.ExceptHandler, ast.Import, ast.ImportFrom, ast.alias, ast.Load, ast.Store, ast.Del)
    blocked_names = {'open', 'getattr', 'setattr', 'delattr', 'vars', 'dir', '__builtins__', 'breakpoint', 'input', 'exit', 'quit'}
    if not allow_exec_capture:
        blocked_names.update({'compile', '__import__', 'eval', 'exec', 'globals', 'locals'})
    for child in ast.walk(node):
        if not isinstance(child, safe_nodes):
            return False
        if isinstance(child, ast.Attribute):
            if child.attr.startswith('__') and child.attr not in ('__name__', '__doc__', '__b', '__z', '__h', '__s', '__k', '__r', '__d'):
                return False
            if child.attr in ('system', 'popen', 'spawn', 'eval', 'open', 'remove', 'unlink', 'rmdir', 'mkdir', 'read', 'write', 'delete', 'connect', 'send', 'socket'):
                return False
        if isinstance(child, ast.Name) and child.id in blocked_names:
            return False
        if isinstance(child, ast.Import):
            mod_names = [alias.name.split('.')[0] for alias in child.names]
            if any((m not in ('base64', 'zlib', 'hashlib', 'binascii', 'bz2', 'lzma', 'math', 'string', 'struct', 'json') for m in mod_names)):
                return False
        elif isinstance(child, ast.ImportFrom):
            mod_name = child.module.split('.')[0] if child.module else ''
            if mod_name not in ('base64', 'zlib', 'hashlib', 'binascii', 'bz2', 'lzma', 'math', 'string', 'struct', 'json'):
                return False
    return True

def _count_ops(self, ev):
    try:
        ops = int(getattr(ev, 'ops_count', 0))
        m_ops = int(getattr(ev, 'max_ops', 0))
        self._ast_ops = int(getattr(self, '_ast_ops', 0)) + ops
        self._ast_eval_runs = int(getattr(self, '_ast_eval_runs', 0)) + 1
        if m_ops > 0 and ops > m_ops:
            self._ast_eval_hits_limit = int(getattr(self, '_ast_eval_hits_limit', 0)) + 1
    except Exception:
        pass

def _safe_sandbox_import(self, name: str, globals=None, locals=None, fromlist=(), level=0):
    allowed_modules = {'base64': base64, '__b': base64, '_b': base64, '_b64': base64, 'b64': base64, 'zlib': zlib, '__z': zlib, '_z': zlib, 'hashlib': hashlib, '__h': hashlib, '_h': hashlib, 'binascii': binascii, 'bz2': bz2, 'lzma': lzma, 'struct': struct, 'json': json, 'math': math, 'string': string}
    if name in allowed_modules:
        return allowed_modules[name]
    top_name = name.split('.')[0]
    if top_name in allowed_modules:
        return allowed_modules[top_name]
    m_mod = types.ModuleType(name)
    m_mod.sleep = lambda *x: None
    m_mod.time = lambda: 0.0
    m_mod.Thread = lambda *x, **y: type('MockThread', (), {'start': lambda s: None, 'join': lambda s: None})()
    return m_mod

def _has_stager_call(body_nodes):
    for node in body_nodes:
        for child in walk(node):
            if isinstance(child, ast.Call):
                fn = child.func.id if isinstance(child.func, ast.Name) else child.func.attr if isinstance(child.func, ast.Attribute) else ''
                if fn in ('exec', 'eval', 'compile', 'decompress', 'b64decode', 'b85decode', 'loads', 'fromhex'):
                    return True
    return False

def _unpack_recursive_payloads(self, code_str: str, max_layers: int=64, tree=None) -> List[Tuple[str, str]]:
    current = code_str
    layers = []
    if not hasattr(self, '_deobf_bins') or self._deobf_bins is None:
        self._deobf_bins = []
    for layer in range(max_layers):
        try:
            if tree is None:
                tree = ast.parse(current)
        except Exception:
            break
        evaluator = self.ASTEval(max_ops=3000000)
        try:
            env = evaluator.execute_tree(tree)
        except Exception:
            env = {}
        self._count_ops(evaluator)
        captured = list(evaluator.captured_payloads)
        for ev_val in list(env.values()) + captured:
            if isinstance(ev_val, (bytes, bytearray)) and len(ev_val) >= 52:
                for bh in probe_bytes(bytes(ev_val), allow_assets=False, allow_kpa=True):
                    if not bh['spoof'] and bh['kind'] in ('dex', 'elf'):
                        self._deobf_bins.append((bh['kind'], bh['data'], bool(bh['xor'] or layer > 0)))
        for fn_name, fn_obj in list(env.items()):
            if isinstance(fn_obj, tuple) and fn_obj[0] == 'custom_func':
                _, fn_args, fn_body = fn_obj
                if not fn_args and self._has_stager_call(fn_body):
                    try:
                        fn_call_eval = self.ASTEval(max_ops=1000000)
                        fn_call_eval.module_env = env
                        res = fn_call_eval.exec_body(fn_body, dict(env))
                        self._count_ops(fn_call_eval)
                        if res:
                            captured.append(res)
                    except Exception:
                        pass
            elif isinstance(fn_obj, tuple) and fn_obj[0] == 'custom_class':
                _, cls_name, cls_methods, cls_env = fn_obj
                inst = None
                for m_name, m_func in cls_methods.items():
                    _, m_args, m_body = m_func
                    if len(m_args) <= 1 and self._has_stager_call(m_body):
                        if inst is None:
                            inst = MockInstance(cls_methods, cls_env, env)
                        try:
                            ev_m = self.ASTEval(max_ops=1500000)
                            ev_m.module_env = env
                            fn_env = dict(env)
                            fn_env.update(cls_env)
                            if m_args:
                                fn_env[m_args[0]] = inst
                            res = ev_m.exec_body(m_body, fn_env)
                            self._count_ops(ev_m)
                            if res:
                                captured.append(res)
                            captured.extend(ev_m.captured_payloads)
                        except Exception:
                            pass
        best_unpacked = None
        for cand in reversed(captured):
            if isinstance(cand, (str, bytes)):
                cand_s = cand.decode('utf-8', errors='ignore') if isinstance(cand, bytes) else str(cand).strip()
                if cand_s and cand_s != current and (len(cand_s) > 20):
                    if any((kw in cand_s for kw in ('__id__', 'import ', 'def ', 'class ', 'from ', 'exec('))):
                        best_unpacked = cand_s
                        break
        if not best_unpacked:
            for cand in reversed(captured):
                if hasattr(cand, 'co_consts'):
                    pseudo_lines = []
                    seen_names = set()
                    seen_consts = set()

                    def _walk_co(c):
                        for n in getattr(c, 'co_names', ()):
                            if n not in seen_names:
                                seen_names.add(n)
                                pseudo_lines.append(f'_ref = {n}')
                        for v in getattr(c, 'co_varnames', ()):
                            if v not in seen_names:
                                seen_names.add(v)
                                pseudo_lines.append(f'_var = {repr(v)}')
                        for const in getattr(c, 'co_consts', ()):
                            if isinstance(const, types.CodeType):
                                _walk_co(const)
                            elif isinstance(const, (str, bytes)):
                                if isinstance(const, bytes):
                                    try:
                                        const = const.decode('utf-8')
                                    except Exception:
                                        try:
                                            const = const.decode('latin-1')
                                        except Exception:
                                            const = repr(const)
                                if isinstance(const, str):
                                    val = const.strip()
                                    if len(val) >= 3 and val not in seen_consts:
                                        seen_consts.add(val)
                                        if any((kw in val for kw in ('__id__', 'import ', 'def ', 'class '))) and '\n' in val:
                                            pseudo_lines.append(val)
                                        else:
                                            pseudo_lines.append(f'_const = {repr(val)}')
                    _walk_co(cand)
                    cand_s = '\n'.join(pseudo_lines)
                    if cand_s and cand_s != current and (len(cand_s) > 20):
                        best_unpacked = cand_s
                        break
        if best_unpacked:
            best_resolved = self._resolve_string_decoders(best_unpacked)
            b_tree = getattr(self, '_last_dec_tree', None)
            b_unp = bool(getattr(self, '_last_dec_unparsed', False))
            b_conv = bool(getattr(self, '_last_dec_converged', False))
            if b_conv and hasattr(self, '_unpacked_resolved_map') and isinstance(self._unpacked_resolved_map, dict):
                self._unpacked_resolved_map[best_unpacked] = best_resolved
            if hasattr(self, '_unpacked_dec_meta') and isinstance(self._unpacked_dec_meta, dict):
                self._unpacked_dec_meta[best_resolved] = (int(getattr(self, '_last_dec_entropy_drops', 0)), int(getattr(self, '_last_dec_crypto_folds', 0)), b_conv, b_tree, b_unp)
            st = layer + 1 + (1 if best_resolved != best_unpacked else 0)
            layers.append((f'unpacked_layer_{layer + 1}', best_resolved, st))
            current = best_unpacked
            tree = b_tree if (not b_unp and b_tree is not None) else None
        else:
            break
    return layers

_ASCII_WS = frozenset((9, 10, 11, 12, 13, 28, 29, 30, 31, 32))

def _ascii_entropy(val) -> float:
    b = val if type(val) is bytes else (bytes(val) if isinstance(val, bytearray) else str(val).encode('ascii', 'ignore'))
    ws = _ASCII_WS
    freq = {}
    n = 0
    for c in b:
        if c < 128 and c not in ws:
            n += 1
            freq[c] = freq.get(c, 0) + 1
    if not n:
        return 0.0
    inv = 1.0 / n
    log2 = math.log2
    return sum((-(cnt * inv) * log2(cnt * inv) for cnt in freq.values()))

_CRYPTO_CALLS = frozenset(('chr', 'ord'))
_CRYPTO_ATTRS = frozenset(('b64decode', 'fromhex', 'decompress'))

def _has_crypto_body(fn_body) -> bool:
    _BitXor = ast.BitXor
    _Call = ast.Call
    _Name = ast.Name
    _Attr = ast.Attribute
    _type = type
    _cc = _CRYPTO_CALLS
    _ca = _CRYPTO_ATTRS
    for st in fn_body:
        for n in walk(st):
            tn = _type(n)
            if tn is _BitXor:
                return True
            if tn is _Call and _type(n.func) is _Name and n.func.id in _cc:
                return True
            if tn is _Attr and n.attr in _ca:
                return True
    return False

def _fn_deps(fn_body, fn_args):
    args_set = set(fn_args)
    deps = set()
    _Name = ast.Name
    _Load = ast.Load
    _type = type
    for st in fn_body:
        for n in walk(st):
            if _type(n) is _Name and _type(n.ctx) is _Load and n.id not in args_set:
                deps.add(n.id)
    return tuple(sorted(deps))

def _val_key(v):
    tv = type(v)
    if v is None or tv is str or tv is bytes or tv is int or tv is float or tv is bool:
        return (tv, v)
    if tv is list and len(v) <= 64:
        out = []
        for x in v:
            tx = type(x)
            if x is None or tx is str or tx is bytes or tx is int or tx is float or tx is bool:
                out.append((tx, x))
            else:
                return None
        return (tv, tuple(out))
    return None

def _deps_key(deps, env, dirty_fns, mod_dirty):
    if mod_dirty:
        return None
    parts = []
    for k in deps:
        if k in dirty_fns:
            return None
        if k not in env:
            parts.append((k, None))
            continue
        v = env[k]
        vk = _val_key(v)
        if vk is not None:
            parts.append((k, vk))
        elif type(v) is tuple and v and v[0] in ('custom_func', 'custom_class'):
            parts.append((k, ('fn', id(v[2]) if len(v) > 2 else id(v))))
        else:
            return None
    return tuple(parts)

def _resolve_string_decoders(self, p_code: str, tree: Optional[ast.AST]=None) -> str:
    self._last_dec_entropy_drops = 0
    self._last_dec_crypto_folds = 0
    self._last_dec_converged = False
    self._last_dec_tree = None
    self._last_dec_unparsed = False
    current = p_code
    if tree is not None:
        p_tree = tree
    else:
        try:
            p_tree = ast.parse(current)
        except Exception:
            return current
    dec_entropy_drops = 0
    dec_crypto_folds = 0
    exhausted_fns = set()
    exhausted_calls = set()
    cached_env = None
    env_exhausted = False
    crypto_cache = {}
    sub_env_cache = {}
    dirty_fns = set()
    mod_dirty = False
    changed_any = False
    converged = False
    ev_fn = self.ASTEval(max_ops=500000)
    call_eval = self.ASTEval(max_ops=200000)
    for _pass in range(3):
        if cached_env is not None and env_exhausted:
            env = cached_env
        else:
            evaluator = self.ASTEval(max_ops=1000000)
            try:
                env = evaluator.execute_tree(p_tree)
            except Exception:
                env = {}
            self._count_ops(evaluator)
            if evaluator.ops_count > evaluator.max_ops:
                env_exhausted = True
                cached_env = env
        sub_envs = {}
        new_dirty_fns = set()
        new_mod_dirty = False
        for fn_name, fn_obj in env.items():
            if fn_name in exhausted_fns:
                continue
            if isinstance(fn_obj, tuple) and fn_obj[0] == 'custom_func':
                _, fn_args, fn_body = fn_obj
                if len(fn_args) <= 2:
                    cached_entry = sub_env_cache.get(fn_name)
                    if cached_entry is not None and fn_name not in dirty_fns:
                        c_env, c_deps, c_key = cached_entry
                        cur_key = _deps_key(c_deps, env, dirty_fns, mod_dirty)
                        if cur_key is not None and cur_key == c_key:
                            sub_envs[fn_name] = c_env
                            continue
                    try:
                        inner_env = dict(env)
                        for a in fn_args:
                            inner_env[a] = None
                        ev_fn.ops_count = 0
                        ev_fn.captured_payloads.clear()
                        ev_fn.module_env = {}
                        ev_fn.current_env = {}
                        ev_fn.exec_body(fn_body, inner_env)
                        self._count_ops(ev_fn)
                        if ev_fn.ops_count > ev_fn.max_ops:
                            exhausted_fns.add(fn_name)
                        sub_envs[fn_name] = inner_env
                        deps = _fn_deps(fn_body, fn_args)
                        cur_key = _deps_key(deps, env, dirty_fns, False)
                        if cur_key is not None and fn_name not in exhausted_fns:
                            sub_env_cache[fn_name] = (inner_env, deps, cur_key)
                        else:
                            sub_env_cache.pop(fn_name, None)
                    except Exception:
                        pass
        candidate_decoders = {}
        for name, obj in env.items():
            if isinstance(obj, tuple):
                if obj[0] == 'custom_func':
                    candidate_decoders[name] = (None, obj)
                elif obj[0] == 'custom_class':
                    _, cls_name, cls_methods, cls_env = obj
                    inst = MockInstance(cls_methods, cls_env, env)
                    for m_name, m_func in cls_methods.items():
                        candidate_decoders[m_name] = (inst, m_func)
        crypto_decoders = set()
        for n, (_, fn_t) in candidate_decoders.items():
            if isinstance(fn_t, tuple) and len(fn_t) >= 3:
                fb = fn_t[2]
                bid = id(fb)
                hit = crypto_cache.get(bid)
                if hit is None:
                    hit = _has_crypto_body(fb)
                    crypto_cache[bid] = hit
                if hit:
                    crypto_decoders.add(n)
        const_aliases = {}
        for k, v in env.items():
            if isinstance(v, (str, bytes, int, float, bool)):
                const_aliases[k] = v
            elif isinstance(v, list) and all((isinstance(x, (str, int)) for x in v)):
                const_aliases[k] = v
        owner = self
        replaced = [0]
        drop_hits = [0]
        _cy_tr = _CY_TRANSFORM
        _gv_tr = Transform.generic_visit
        _Name = ast.Name
        _Attr = ast.Attribute
        _Const = ast.Constant
        _List = ast.List
        _Load = ast.Load
        _type = type
        _ce = call_eval

        class DecTrans(Transform):

            def __init__(self):
                super().__init__()
                self.curr_fn = None

            def _mark_dirty(self):
                if self.curr_fn is not None:
                    new_dirty_fns.add(self.curr_fn)
                else:
                    nonlocal new_mod_dirty
                    new_mod_dirty = True

            def visit_FunctionDef(self, node):
                prev_fn = self.curr_fn
                self.curr_fn = node.name
                if _cy_tr is not None:
                    _cy_tr(self, node, DecTrans._handlers, False, False, _gv_tr)
                else:
                    self.generic_visit(node)
                self.curr_fn = prev_fn
                return node

            def visit_Assign(self, node):
                if _cy_tr is not None:
                    _cy_tr(self, node, DecTrans._handlers, False, False, _gv_tr)
                else:
                    self.generic_visit(node)
                if len(node.targets) == 1 and _type(node.targets[0]) is _Name:
                    vname = node.targets[0].id
                    target_env = sub_envs.get(self.curr_fn) if self.curr_fn and self.curr_fn in sub_envs else env
                    if target_env and vname in target_env:
                        val = target_env[vname]
                        tv = _type(val)
                        if tv is str or tv is int or tv is float or tv is bool:
                            if not (_type(node.value) is _Const and node.value.value == val):
                                replaced[0] += 1
                                self._mark_dirty()
                                node.value = _Const(value=val)
                        elif tv is bytes:
                            try:
                                s_val = val.decode('utf-8')
                                if not (_type(node.value) is _Const and node.value.value == s_val):
                                    replaced[0] += 1
                                    self._mark_dirty()
                                    node.value = _Const(value=s_val)
                            except Exception:
                                pass
                        elif tv is list and len(val) <= 10 and all((_type(x) is str for x in val)):
                            if _type(node.value) is not _List:
                                replaced[0] += 1
                                self._mark_dirty()
                                node.value = _List(elts=[_Const(value=x) for x in val], ctx=_Load())
                return node

            def visit_Call(self, node):
                if _cy_tr is not None:
                    _cy_tr(self, node, DecTrans._handlers, False, False, _gv_tr)
                else:
                    self.generic_visit(node)
                tf = _type(node.func)
                fn_name = node.func.id if tf is _Name else node.func.attr if tf is _Attr else ''
                if fn_name in candidate_decoders and fn_name not in exhausted_calls:
                    try:
                        args_vals = []
                        valid = True
                        active_env = sub_envs.get(self.curr_fn) or env
                        for a in node.args:
                            ta = _type(a)
                            if ta is _Const:
                                args_vals.append(a.value)
                            elif ta is _Name and a.id in active_env:
                                args_vals.append(active_env[a.id])
                            elif ta is _List and all((_type(e) is _Const for e in a.elts)):
                                args_vals.append([e.value for e in a.elts])
                            else:
                                valid = False
                                break
                        if valid:
                            inst_obj, fn_tuple = candidate_decoders[fn_name]
                            _, fn_args_decl, fn_body = fn_tuple
                            call_args = args_vals
                            if inst_obj is not None and fn_args_decl and (fn_args_decl[0] in ('self', 'cls')):
                                call_args = [inst_obj] + call_args
                            if len(call_args) == len(fn_args_decl):
                                fn_env = env.copy()
                                if inst_obj is not None:
                                    fn_env.update(inst_obj._cls_env)
                                for aname, aval in zip(fn_args_decl, call_args):
                                    fn_env[aname] = aval
                                _ce.ops_count = 0
                                _ce.captured_payloads.clear()
                                _ce.module_env = {}
                                _ce.current_env = {}
                                res = _ce.exec_body(fn_body, fn_env)
                                owner._count_ops(_ce)
                                if _ce.ops_count > _ce.max_ops and res is None:
                                    exhausted_calls.add(fn_name)
                                tr = _type(res)
                                if (tr is str or tr is bytes) and fn_name in crypto_decoders and len(res) >= 6 and node.args:
                                    a0 = node.args[0]
                                    ta0 = _type(a0)
                                    if ta0 is _Const and (_type(a0.value) is str or _type(a0.value) is bytes) and len(a0.value) >= 12:
                                        h_in = _ascii_entropy(a0.value)
                                        if h_in >= 3.8 and h_in - _ascii_entropy(res) >= 0.35:
                                            drop_hits[0] += 1
                                    elif ta0 is _List and len(a0.elts) >= 8 and all((_type(e) is _Const and _type(e.value) is int for e in a0.elts)):
                                        if _ascii_entropy(res) <= 4.5:
                                            drop_hits[0] += 1
                                if tr is str:
                                    replaced[0] += 1
                                    self._mark_dirty()
                                    return _Const(value=res)
                                elif tr is bytes:
                                    try:
                                        s_res = res.decode('utf-8')
                                        replaced[0] += 1
                                        self._mark_dirty()
                                        return _Const(value=s_res)
                                    except Exception:
                                        replaced[0] += 1
                                        self._mark_dirty()
                                        return _Const(value=res)
                    except Exception:
                        pass
                return node

            def visit_Name(self, node):
                if _type(node.ctx) is _Load and node.id in const_aliases:
                    val = const_aliases[node.id]
                    tv = _type(val)
                    if tv is str or tv is int or tv is float or tv is bool or tv is bytes:
                        replaced[0] += 1
                        self._mark_dirty()
                        return _Const(value=val)
                return node
        transformer = DecTrans()
        clean_p_tree = transformer.visit(p_tree)
        if replaced[0] > 0:
            changed_any = True
            dirty_fns = new_dirty_fns
            mod_dirty = new_mod_dirty
            folder = ASTFold()
            cprop = ConstProp()
            for _ in range(3):
                folder.changed = False
                cprop.changed = False
                clean_p_tree = folder.visit(clean_p_tree)
                clean_p_tree = cprop.visit(clean_p_tree)
                if not (folder.changed or cprop.changed):
                    break
            dec_entropy_drops += drop_hits[0]
            dec_crypto_folds += folder.xor_folds + folder.crypto_lc_folds
            p_tree = clean_p_tree
        else:
            converged = not (env_exhausted or exhausted_fns or exhausted_calls)
            break
    self._last_dec_entropy_drops = dec_entropy_drops
    self._last_dec_crypto_folds = dec_crypto_folds
    self._last_dec_converged = converged
    self._last_dec_tree = p_tree
    if not changed_any:
        return current
    try:
        out_src = ast.unparse(p_tree)
        self._last_dec_unparsed = True
        return out_src
    except Exception:
        return current

def _extract_deobfuscated_payloads(self, code_str: str, tree: Optional[ast.AST]=None) -> List[Tuple[str, str]]:
    self._deobf_bins = []
    self._unpacked_dec_meta = {}
    self._unpacked_resolved_map = {}
    self._last_payload_dec_meta = {}
    self._last_payload_trees = {}
    extracted = []
    if not code_str:
        return extracted
    if tree is not None:
        original = tree
    else:
        try:
            original = ast.parse(code_str)
        except Exception:
            return extracted
    rec_layers = self._unpack_recursive_payloads(code_str, tree=original) if original is not None else ()
    if rec_layers:
        for idx, item in enumerate(rec_layers, 1):
            title = item[0]
            payload = item[1]
            st = item[2] if len(item) > 2 else idx
            extracted.append((title, payload, st))
    if tree is None:
        tree = original
    str_vars = {}
    list_vars = {}
    join_nodes = []
    for node in walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            vname = node.targets[0].id
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                str_vars[vname] = node.value.value
            elif isinstance(node.value, ast.Constant) and isinstance(node.value.value, bytes):
                try:
                    str_vars[vname] = node.value.value.decode('utf-8', errors='ignore')
                except Exception:
                    pass
            elif isinstance(node.value, ast.List):
                int_vals = []
                for elt in node.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, int):
                        int_vals.append(elt.value)
                    elif isinstance(elt, ast.BinOp) and isinstance(elt.left, ast.Constant) and isinstance(elt.left.value, int):
                        if isinstance(elt.right, ast.Constant) and isinstance(elt.right.value, int):
                            if isinstance(elt.op, ast.BitXor):
                                int_vals.append(elt.left.value ^ elt.right.value)
                if int_vals:
                    list_vars[vname] = int_vals
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and (node.func.attr == 'join'):
            if node.args and isinstance(node.args[0], ast.List):
                join_nodes.append(node.args[0].elts)
    for vname, ints in list_vars.items():
        try:
            raw = bytes([x & 255 for x in ints])
            b_hits = probe_bytes(raw, allow_assets=False, allow_kpa=True)
            if b_hits:
                for bh in b_hits:
                    if not bh['spoof'] and bh['kind'] in ('dex', 'elf'):
                        self._deobf_bins.append((bh['kind'], bh['data'], bool(bh['xor'])))
                continue
            if b'\x00' in raw:
                continue
            decoded = raw.decode('utf-8', errors='ignore')
            if '\x00' not in decoded and any((kw in decoded for kw in ['import ', 'def ', 'class ', 'return ', 'self', 'requests', 'socket', 'http', 'urllib', 'open('])):
                extracted.append((f'list_var_{vname}', decoded, 1))
            for k in range(1, 256):
                xored_b = _xor_apply(raw, bytes((k,)))
                if b'\x00' in xored_b:
                    continue
                xored = xored_b.decode('utf-8', errors='ignore')
                if '\x00' not in xored and any((kw in xored for kw in ['import ', 'def ', 'class ', 'return ', 'self', 'requests', 'socket', 'http', 'urllib', 'open('])):
                    extracted.append((f'list_var_{vname}_xor_{k}', xored, 2))
                    break
        except Exception:
            pass
    joined_candidates = []
    for elts in join_nodes:
        parts = []
        for elt in elts:
            if isinstance(elt, ast.Name) and elt.id in str_vars:
                parts.append(str_vars[elt.id])
            elif isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                parts.append(elt.value)
        if parts:
            joined_candidates.append(''.join(parts))
    joined_set = set(joined_candidates)
    matching_hex = []
    for v in str_vars.values():
        vs = v.strip()
        if self.RE_HEX_KEY.match(vs):
            matching_hex.append(vs)
    hex_keys = list(matching_hex)
    for i, h1 in enumerate(matching_hex):
        for j, h2 in enumerate(matching_hex):
            if i != j:
                hex_keys.append(h1 + h2)
    all_candidates = list(joined_candidates)
    for val in str_vars.values():
        if val not in all_candidates and len(val) > 40:
            all_candidates.append(val)
    _dex_hdr = b'dex\n'
    _elf_hdr = b'\x7fELF'
    for s in all_candidates:
        s_clean = s.strip()
        is_joined = s in joined_set
        variants = [(s_clean, False)]
        if len(s_clean) >= 4:
            variants.append((s_clean[::-1], True))
        for cand, is_rev in variants:
            try:
                raw = base64.b64decode(cand)
                if raw.startswith(bytes.fromhex('6465780a')) or raw.startswith(bytes.fromhex('7f454c46')):
                    continue
                cur_stages = (1 if is_joined else 0) + (1 if is_rev else 0) + 1
                native = xor_deobf(raw, ';'.join(hex_keys)) if hex_keys else None
                if native:
                    native_text = native[0].decode('utf-8', errors='ignore')
                    if native_text and '\x00' not in native_text:
                        extracted.append(('native_xor_payload', native_text, cur_stages + native[1]))
                        continue
                decomp = None
                if len(raw) >= 2 and raw[0] & 15 == 8 and ((raw[0] * 256 + raw[1]) % 31 == 0):
                    try:
                        decomp = zlib.decompress(raw)
                    except Exception:
                        pass
                if decomp is not None:
                    if decomp.startswith(bytes.fromhex('6465780a')) or decomp.startswith(bytes.fromhex('7f454c46')) or b'\x00' in decomp:
                        continue
                    txt = decomp.decode('utf-8', errors='ignore')
                    if '\x00' not in txt and any((kw in txt for kw in ['import ', 'def ', 'class ', 'return ', 'self', 'requests', 'socket', 'http', 'urllib', 'open('])):
                        extracted.append(('base64_payload', txt, cur_stages + 1))
                        continue
                elif b'\x00' not in raw:
                    txt = raw.decode('utf-8', errors='ignore')
                    if '\x00' not in txt and any((kw in txt for kw in ['import ', 'def ', 'class ', 'return ', 'self', 'requests', 'socket', 'http', 'urllib', 'open('])):
                        extracted.append(('base64_payload', txt, cur_stages))
                        continue
                for hk in hex_keys:
                    try:
                        key_bytes = bytes.fromhex(hk)
                        xored = _xor_apply(raw, key_bytes)
                        d_decomp = None
                        if len(xored) >= 2 and xored[0] & 15 == 8 and ((xored[0] * 256 + xored[1]) % 31 == 0):
                            try:
                                d_decomp = zlib.decompress(xored)
                            except Exception:
                                pass
                        if d_decomp is not None:
                            for bh in probe_bytes(d_decomp, allow_assets=False, allow_kpa=False):
                                if not bh['spoof'] and bh['kind'] in ('dex', 'elf'):
                                    self._deobf_bins.append((bh['kind'], bh['data'], True))
                            if d_decomp.startswith(bytes.fromhex('6465780a')) or d_decomp.startswith(bytes.fromhex('7f454c46')) or b'\x00' in d_decomp:
                                continue
                            d_txt = d_decomp.decode('utf-8', errors='ignore')
                            if '\x00' not in d_txt and any((kw in d_txt for kw in ['import ', 'def ', 'class ', 'return ', 'self', 'requests', 'socket', 'http', 'urllib', 'open('])):
                                extracted.append(('xor_hex_payload', d_txt, cur_stages + 2))
                                break
                        else:
                            for bh in probe_bytes(xored, allow_assets=False, allow_kpa=False):
                                if not bh['spoof'] and bh['kind'] in ('dex', 'elf'):
                                    self._deobf_bins.append((bh['kind'], bh['data'], True))
                            if b'\x00' in xored:
                                continue
                            d_txt = xored.decode('utf-8', errors='ignore')
                            if '\x00' not in d_txt and any((kw in d_txt for kw in ['import ', 'def ', 'class ', 'return ', 'self', 'requests', 'socket', 'http', 'urllib', 'open('])):
                                extracted.append(('xor_hex_payload', d_txt, cur_stages + 1))
                                break
                    except Exception:
                        pass
                if not any(x[0].startswith('xor_') for x in extracted) and len(raw) <= 32768:
                    found_bf = False
                    for key_len in [1, 2, 4, 8, 16, 32]:
                        if len(raw) < key_len or found_bf:
                            break
                        sample = raw[:2048]
                        for offset in range(0, min(30, len(sample) - key_len)):
                            key = sample[offset:offset + key_len]
                            if not key or not any(key):
                                continue
                            try:
                                xored = _xor_apply(raw, key)
                                decomp_b = None
                                if len(xored) >= 2 and xored[0] & 15 == 8 and ((xored[0] * 256 + xored[1]) % 31 == 0):
                                    try:
                                        decomp_b = zlib.decompress(xored)
                                    except Exception:
                                        pass
                                check_b = decomp_b if decomp_b is not None else xored
                                for bh in probe_bytes(check_b, allow_assets=False, allow_kpa=False):
                                    if not bh['spoof'] and bh['kind'] in ('dex', 'elf'):
                                        self._deobf_bins.append((bh['kind'], bh['data'], True))
                                if check_b.startswith(_dex_hdr) or check_b.startswith(_elf_hdr) or b'\x00' in check_b:
                                    continue
                                d_txt = check_b.decode('utf-8', errors='ignore')
                                if '\x00' not in d_txt and any((kw in d_txt for kw in ['import ', 'def ', 'class ', 'return ', 'self', 'requests', 'socket', 'http', 'urllib', 'open(', 'exec(', 'compile('])):
                                    extracted.append(('xor_payload', d_txt, cur_stages + (2 if decomp_b is not None else 1)))
                                    found_bf = True
                                    break
                            except Exception:
                                pass
            except Exception:
                pass
    unique = []
    seen = set()
    max_stages = 0
    for item in extracted:
        title = item[0]
        payload = item[1]
        stages = item[2] if len(item) > 2 else 1
        if '\x00' in payload:
            continue
        mapped_p = self._unpacked_resolved_map.get(payload)
        if mapped_p is not None:
            if mapped_p != payload:
                stages += 1
            payload = mapped_p
        rec_meta = self._unpacked_dec_meta.get(payload)
        d_tree = None
        d_unp = False
        if rec_meta is not None and rec_meta[2]:
            resolved = payload
            d_drops, d_cfolds, d_conv, d_tree, d_unp = rec_meta
        else:
            resolved = self._resolve_string_decoders(payload)
            d_drops = int(getattr(self, '_last_dec_entropy_drops', 0))
            d_cfolds = int(getattr(self, '_last_dec_crypto_folds', 0))
            d_conv = bool(getattr(self, '_last_dec_converged', False))
            d_tree = getattr(self, '_last_dec_tree', None)
            d_unp = bool(getattr(self, '_last_dec_unparsed', False))
            if rec_meta is not None:
                d_drops = max(d_drops, rec_meta[0])
                d_cfolds = max(d_cfolds, rec_meta[1])
        if resolved != payload:
            stages += 1
        p_strip = resolved.strip()
        if p_strip and '\x00' not in p_strip and (p_strip not in seen):
            try:
                if d_unp and d_tree is not None:
                    pretty = p_strip
                    p_tree = d_tree
                else:
                    p_tree = d_tree if d_tree is not None else ast.parse(p_strip)
                    pretty = ast.unparse(p_tree)
                if pretty not in seen:
                    seen.add(pretty)
                    unique.append((title, pretty))
                    self._last_payload_dec_meta[pretty] = (d_drops, d_cfolds, d_conv)
                    self._last_payload_trees[pretty] = p_tree
                    if stages > max_stages:
                        max_stages = stages
            except Exception:
                pass
    self._last_unpacked_layers_count = max(len(unique), max_stages)
    return unique

_REMOTE_UAS = (
    'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36',
    'Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
)

def _read_bounded_http(resp, max_bytes: int=524288, max_decomp: int=1048576) -> bytes:
    cl = resp.headers.get('Content-Length') if hasattr(resp, 'headers') and resp.headers else None
    if cl and str(cl).isdigit() and int(cl) > max_bytes * 2:
        return b''
    chunks = []
    tot = 0
    while tot < max_bytes:
        blk = resp.read(min(65536, max_bytes - tot))
        if not blk:
            break
        chunks.append(blk)
        tot += len(blk)
    raw_b = b''.join(chunks)
    if not raw_b:
        return b''
    ce = str(resp.headers.get('Content-Encoding', '') if hasattr(resp, 'headers') and resp.headers else '').lower()
    if ce in ('gzip', 'deflate') or raw_b[:2] == b'\x1f\x8b':
        try:
            import zlib
            wbits = 16 + zlib.MAX_WBITS if raw_b[:2] == b'\x1f\x8b' or ce == 'gzip' else zlib.MAX_WBITS
            dec = zlib.decompressobj(wbits)
            out = dec.decompress(raw_b, max_decomp + 1)
            if len(out) > max_decomp:
                return b''
            return out
        except Exception:
            return b''
    if raw_b[:4] == b'PK\x03\x04':
        return b''
    return raw_b

def _extract_remote_payloads(self, code_str: str) -> List[Tuple[str, str, str]]:
    dropper_domains = ('gist.githubusercontent.com', 'raw.githubusercontent.com', 'github.com', 'pastebin.com', 'rentry.co', 'transfer.sh')
    skip_data_exts = ('.json', '.png', '.jpg', '.jpeg', '.webp', '.gif', '.svg', '.mp3', '.mp4', '.ogg', '.wav', '.tgs', '.ttf')
    url_re = re.compile('https?://[a-zA-Z0-9_.-]+(?:/[^\\s"\\\'\\)<>]+)?')
    raw_urls = url_re.findall(code_str)
    candidates = []
    for u in set(raw_urls):
        u_low = u.lower()
        if any((u_low.endswith(ext) for ext in ('.plugin', '.py', '.pyw'))):
            candidates.append(u)
        elif any((d in u_low for d in dropper_domains)):
            if not any((u_low.endswith(ext) for ext in skip_data_exts)) and '{' not in u and ('}' not in u):
                candidates.append(u)
    results = []
    deadline = time.monotonic() + 5.0
    for u in candidates[:2]:
        rem = deadline - time.monotonic()
        if rem <= 0.4:
            break
        try:
            import random
            import urllib.request
            ua = random.choice(_REMOTE_UAS)
            req = urllib.request.Request(u, headers={'User-Agent': ua, 'Accept': 'text/plain,*/*;q=0.8'})
            with urllib.request.urlopen(req, timeout=min(2.5, rem)) as resp:
                raw_b = _read_bounded_http(resp, max_bytes=524288, max_decomp=1048576)
                if not raw_b:
                    continue
                text = raw_b.decode('utf-8', errors='ignore')
                if len(text) > 30 and any((kw in text for kw in ('import ', 'def ', 'class ', '__id__', 'from '))) and (not text.strip().startswith(('{', '[', '<!DOCTYPE', '<html'))):
                    fn = os.path.basename(u.split('?')[0]) or 'remote_payload.plugin'
                    results.append((f'remote: {fn}', text, u))
        except Exception:
            pass
    return results

def _is_safe_imp(cls, node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and len(node.args) == 1 and (not getattr(node, 'keywords', [])):
        arg0 = node.args[0]
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            raw_m = arg0.value.strip()
            if raw_m not in ('urllib.request', 'urllib.parse') and raw_m.split('.')[0] in cls.SAFE_IMPORTS:
                return True
    return False

def _is_known_binary_asset(val: Any) -> bool:
    return is_binary_asset(val)

def _blank_code_spans(code_str: str, tree: ast.AST, asset_node_keys) -> Optional[str]:
    spans = []
    lines = code_str.splitlines(True)
    if not lines:
        return ''
    line_offs = [0]
    acc = 0
    for ln in lines:
        acc += len(ln)
        line_offs.append(acc)
    n_lines = len(lines)
    _Const = ast.Constant
    _List = ast.List
    _Tuple = ast.Tuple
    _type = type
    _str = str
    _bytes = bytes
    _inst = isinstance
    def _add_span(node, keep_chars):
        ln = getattr(node, 'lineno', None)
        col = getattr(node, 'col_offset', None)
        eln = getattr(node, 'end_lineno', None)
        ecol = getattr(node, 'end_col_offset', None)
        if ln is None or col is None or eln is None or ecol is None or ln < 1 or eln > n_lines:
            return False
        s_line = lines[ln - 1].encode('utf-8')
        e_line = lines[eln - 1].encode('utf-8')
        s_char = len(s_line[:col].decode('utf-8', 'ignore'))
        e_char = len(e_line[:ecol].decode('utf-8', 'ignore'))
        a = line_offs[ln - 1] + s_char
        b = line_offs[eln - 1] + e_char
        if b > a:
            spans.append((a, b, keep_chars))
        return True
    stack = [tree]
    pop = stack.pop
    app = stack.append
    _AST = ast.AST
    _list = list
    _skip = (ast.Load, ast.Store, ast.Del)
    while stack:
        node = pop()
        tn = _type(node)
        if tn is _Const:
            val = node.value
            tv = _type(val)
            if tv is _str or tv is _bytes:
                val_s = val.decode('utf-8', 'ignore') if tv is _bytes else val
                if len(val_s) > 40 or not val_s.isascii() or _node_span(node) in asset_node_keys or _is_known_binary_asset(val):
                    if not _add_span(node, "''"):
                        return None
            continue
        if tn is _List:
            if _node_span(node) in asset_node_keys:
                if not _add_span(node, '[]'):
                    return None
                continue
        elif tn is _Tuple:
            if _node_span(node) in asset_node_keys:
                if not _add_span(node, '()'):
                    return None
                continue
        d = node.__dict__
        for key in node._fields:
            value = d.get(key)
            if value is None:
                continue
            tv = _type(value)
            if tv is _list:
                for ch in value:
                    tc = _type(ch)
                    if tc not in _skip and _inst(ch, _AST):
                        app(ch)
            elif tv not in _skip and _inst(value, _AST):
                app(value)
    if not spans:
        return code_str
    spans.sort()
    parts = []
    pos = 0
    for a, b, rep in spans:
        if a < pos:
            continue
        parts.append(code_str[pos:a])
        parts.append(rep)
        pos = b
    parts.append(code_str[pos:])
    return ''.join(parts)

def _analyze_obfuscation(self, code_str: str, tree: Optional[ast.AST]=None, asset_node_keys=None, tree_aligned: bool=True) -> Tuple[float, str, float, int]:
    if not code_str:
        return (0.0, 'NORMAL', 0.0, 0)
    if tree is None:
        try:
            tree = ast.parse(code_str)
        except Exception:
            chars = [c for c in code_str if ord(c) < 128 and (not c.isspace())]
            length = len(chars)
            freq = {}
            for char in chars:
                freq[char] = freq.get(char, 0) + 1
            raw_entropy = calc_entropy(''.join(chars))
            if raw_entropy is None:
                raw_entropy = sum((-(c / length) * math.log2(c / length) for c in freq.values())) if length > 0 else 0.0
            return (round(raw_entropy, 4), 'HIGH', 90.0, 0)
    if asset_node_keys is None:
        try:
            asset_node_keys = scan_code_bins(code_str, tree, include_assets=True, allow_kpa=False)['asset_node_keys']
        except Exception:
            asset_node_keys = set()

    clean_text = None
    if tree_aligned:
        try:
            clean_text = _blank_code_spans(code_str, tree, asset_node_keys)
        except Exception:
            clean_text = None
    if clean_text is None:
        class LiteralClean(CopyVisitor):

            def visit_Constant(self, node):
                if isinstance(node.value, (str, bytes)):
                    val = node.value
                    val_s = val.decode('utf-8', 'ignore') if isinstance(val, bytes) else val
                    if len(val_s) > 40 or not val_s.isascii() or _node_span(node) in asset_node_keys or _is_known_binary_asset(node.value):
                        return ast.Constant(value='')
                return node

            def visit_List(self, node):
                if _node_span(node) in asset_node_keys:
                    return ast.List(elts=[], ctx=ast.Load())
                return self.generic_visit(node)

            def visit_Tuple(self, node):
                if _node_span(node) in asset_node_keys:
                    return ast.Tuple(elts=[], ctx=ast.Load())
                return self.generic_visit(node)
        try:
            norm_tree = LiteralClean().visit(tree)
            clean_text = ast.unparse(norm_tree)
        except Exception:
            clean_text = code_str
    ascii_only = clean_text.encode('ascii', 'ignore').translate(None, b' \t\r\n\v\f\x1c\x1d\x1e\x1f').decode('ascii')
    length = len(ascii_only)
    native_entropy = calc_entropy(ascii_only)
    entropy = native_entropy if native_entropy is not None else sum((-(c / length) * math.log2(c / length) for c in Counter(ascii_only).values())) if length > 0 else 0.0
    total_vars = 0
    mangled_vars = 0
    chr_ord_count = 0
    dynamic_exec = 0
    dynamic_imports = 0
    reverse_slices = 0
    hex_blobs = 0
    high_entropy_literals = 0
    nested_lambdas = 0
    nodes_count = 0
    asset_child_nodes = 0
    identifiers = []
    _List = ast.List
    _Tuple = ast.Tuple
    _Name = ast.Name
    _Attr = ast.Attribute
    _Func = ast.FunctionDef
    _AFunc = ast.AsyncFunctionDef
    _Cls = ast.ClassDef
    _Arg = ast.arg
    _Call = ast.Call
    _Slice = getattr(ast, 'Slice', None)
    _Unary = ast.UnaryOp
    _USub = ast.USub
    _Lambda = ast.Lambda
    _Const = ast.Constant
    _type = type
    _str = str
    _bytes = bytes
    _mangled_re = self.MANGLED_VAR_REGEX.match
    _dyn_names = frozenset(('eval', 'exec', 'compile'))
    _dec_attrs = frozenset(('b64decode', 'decompress', 'unhexlify', 'b85decode', 'a85decode', 'b32decode'))
    _chr_fns = frozenset(('chr', 'ord', 'unichr', 'fromhex', 'unhexlify'))
    _dyn_attrs = frozenset(('exec', 'eval', 'compile', '__import__'))
    for node in walk(tree):
        nodes_count += 1
        tn = _type(node)
        if tn is _Name:
            nid = node.id
            total_vars += 1
            identifiers.append(nid)
            if _mangled_re(nid):
                mangled_vars += 1
            if nid in _dyn_names:
                dynamic_exec += 1
        elif tn is _Attr:
            attr = node.attr
            identifiers.append(attr)
            if attr in _dec_attrs:
                dynamic_imports += 1
        elif tn is _Call:
            nf = node.func
            tf = _type(nf)
            fn = nf.id if tf is _Name else (nf.attr if tf is _Attr else '')
            if fn in _chr_fns:
                chr_ord_count += 1
            elif fn == '__import__' or fn == 'import_module':
                if not self._is_safe_imp(node):
                    dynamic_imports += 1
                    dynamic_exec += 1
            elif fn == 'getattr' and len(node.args) >= 2:
                attr_arg = node.args[1]
                if _type(attr_arg) is _Const and _type(attr_arg.value) is _str and attr_arg.value in _dyn_attrs:
                    dynamic_exec += 2
        elif tn is _Const:
            val = node.value
            tv = _type(val)
            if tv is _str:
                if _node_span(node) in asset_node_keys or self._is_known_binary_asset(val):
                    continue
                v_s = val.strip()
                if len(v_s) >= 32:
                    n_lit = len(v_s)
                    f_lit = {}
                    for ch in v_s:
                        f_lit[ch] = f_lit.get(ch, 0) + 1
                    lit_ent = sum((-(c / n_lit) * math.log2(c / n_lit) for c in f_lit.values()))
                    if lit_ent >= 5.85:
                        high_entropy_literals += 1
                if len(v_s) > 100 and self.RE_BASE64_LONG.match(v_s):
                    hex_blobs += 1
                elif len(v_s) >= 40 and self.RE_HEX_LONG.match(v_s):
                    hex_blobs += 1
            elif tv is _bytes:
                if _node_span(node) in asset_node_keys or self._is_known_binary_asset(val):
                    continue
                n_bytes = len(val)
                if n_bytes >= 32:
                    f_bytes = {}
                    for b_val in val:
                        f_bytes[b_val] = f_bytes.get(b_val, 0) + 1
                    byte_ent = sum((-(c / n_bytes) * math.log2(c / n_bytes) for c in f_bytes.values()))
                    if byte_ent >= 5.9:
                        high_entropy_literals += 1
                if n_bytes > 60:
                    hex_blobs += 1
        elif tn is _List or tn is _Tuple:
            if _node_span(node) in asset_node_keys:
                asset_child_nodes += len(node.elts)
        elif tn is _Func or tn is _AFunc or tn is _Cls:
            identifiers.append(node.name)
        elif tn is _Arg:
            identifiers.append(node.arg)
        elif _Slice is not None and tn is _Slice:
            st = getattr(node, 'step', None)
            if _type(st) is _Unary and _type(st.op) is _USub:
                reverse_slices += 1
            elif _type(st) is _Const and st.value == -1:
                reverse_slices += 1
        elif tn is _Lambda:
            for child in walk(node.body):
                if _type(child) is _Lambda:
                    nested_lambdas += 1
    id_text = ''.join(identifiers)
    id_entropy = 0.0
    if id_text:
        n_id = len(id_text)
        f_id = {}
        for ch in id_text:
            f_id[ch] = f_id.get(ch, 0) + 1
        id_entropy = sum((-(c / n_id) * math.log2(c / n_id) for c in f_id.values()))
    lines = max(1, len([l for l in clean_text.splitlines() if l.strip()]))
    density = max(0, nodes_count - asset_child_nodes) / lines
    mangled_ratio = mangled_vars / max(1, total_vars) if total_vars > 0 else 0.0
    score = 0.0
    if mangled_ratio > 0.3:
        score += 40.0
    elif mangled_ratio > 0.15:
        score += 20.0
    if chr_ord_count >= 10:
        score += 30.0
    elif chr_ord_count >= 5:
        score += 15.0
    if high_entropy_literals >= 2:
        score += 35.0
    elif high_entropy_literals == 1:
        score += 20.0
    if dynamic_imports >= 3:
        score += 25.0
    if dynamic_exec >= 1:
        score += 25.0
    if reverse_slices >= 2:
        score += 20.0
    if hex_blobs >= 3:
        score += 30.0
    elif hex_blobs >= 1:
        score += 15.0
    if nested_lambdas >= 3:
        score += 25.0
    if density > 40.0 and lines <= 5:
        score += 35.0
    if id_entropy >= 5.0 and len(identifiers) >= 15:
        score += 25.0
    elif id_entropy >= 4.85 and len(identifiers) >= 15:
        score += 10.0
    if entropy >= 5.55:
        score += 30.0
    elif entropy >= 5.38:
        score += 15.0
    if score >= 60.0 or (entropy >= 5.5 and score >= 35.0):
        verdict = 'HIGH'
    elif score >= 35.0 or (entropy >= 5.38 and (score >= 15.0 or id_entropy >= 4.85)):
        verdict = 'ELEVATED'
    else:
        verdict = 'NORMAL'
    return (round(entropy, 4), verdict, score, high_entropy_literals)
