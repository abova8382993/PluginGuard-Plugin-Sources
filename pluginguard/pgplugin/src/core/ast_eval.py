import ast
import base64
import zlib
import marshal
import types
import operator
import copy
import math
import string
import struct
import json
import binascii
import bz2
import lzma
import hashlib
import io
from typing import List, Dict, Any, Tuple, Optional

_DANGEROUS_ATTRS = frozenset(('__subclasses__', '__builtins__', '__globals__', '__code__', 'co_consts', 'co_names', 'co_code', 'co_flags', 'gi_frame', 'f_globals', 'f_locals', 'f_code'))
_ALLOWED_DUNDERS = frozenset(('__name__', '__doc__', '__b', '__z', '__h', '__s', '__k', '__r', '__d'))
_DANGEROUS_CALLS = frozenset(('system', 'popen', 'spawn', 'exec', 'eval', 'fork', 'kill'))
_STAGERS = frozenset(('exec', 'eval', 'compile'))
_STAGER_FNS = (exec, eval, compile)
_CTRL_BREAK_CONT = ('__break__', '__continue__')

_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Not: operator.not_,
    ast.Invert: operator.invert,
}

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
}

_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}

_AUG_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
}

class MockInstance:

    def __init__(self, methods, cls_env, parent_env=None):
        self._methods = methods
        self._cls_env = cls_env
        self._parent_env = parent_env or {}
        self._attrs = {}

    def __getattr__(self, name):
        if name in self._attrs:
            return self._attrs[name]
        if name in self._methods:
            return ('bound_method', self, self._methods[name])
        if name in self._cls_env:
            return self._cls_env[name]
        return None

    def __setattr__(self, name, val):
        if name in ('_methods', '_cls_env', '_parent_env', '_attrs'):
            super().__setattr__(name, val)
        else:
            self._attrs[name] = val

class MockBuiltins(dict):

    def __getattr__(self, name):
        if name in _STAGERS:
            return name
        return self.get(name, None)

    def __getitem__(self, name):
        if name in _STAGERS:
            return name
        return super().get(name, None)

    def get(self, name, default=None):
        if name in _STAGERS:
            return name
        return super().get(name, default)

class ASTEval:

    def __init__(self, max_ops=3000000, max_depth=100):
        self.max_ops = max_ops
        self.max_depth = max_depth
        self.ops_count = 0
        self.captured_payloads = []
        self.module_env = {}
        self.current_env = {}
        self.safe_modules = {'base64': base64, '__b': base64, '_b': base64, '_b64': base64, 'b64': base64, 'zlib': zlib, '__z': zlib, '_z': zlib, 'hashlib': hashlib, '__h': hashlib, '_h': hashlib, 'binascii': binascii, 'bz2': bz2, 'lzma': lzma, 'struct': struct, 'json': json, 'math': math, 'string': string}

        def _safe_imp(name, *a, **k):
            if name in self.safe_modules:
                return self.safe_modules[name]
            top_name = name.split('.')[0]
            if top_name in self.safe_modules:
                return self.safe_modules[top_name]
            m = types.ModuleType(name)
            m.sleep = lambda *x: None
            m.time = lambda: 0.0
            m.Thread = lambda *x, **y: type('MockThread', (), {'start': lambda s: None, 'join': lambda s: None})()
            return m
        self.safe_import = _safe_imp
        self.safe_builtins = {'len': len, 'range': range, 'chr': chr, 'ord': ord, 'int': int, 'str': str, 'float': float, 'bytes': bytes, 'bytearray': bytearray, 'list': list, 'dict': dict, 'set': set, 'tuple': tuple, 'enumerate': enumerate, 'zip': zip, 'reversed': reversed, 'slice': slice, 'isinstance': isinstance, 'bool': bool, 'min': min, 'max': max, 'sum': sum, 'abs': abs, 'all': all, 'any': any, 'round': round, 'map': map, 'filter': filter, 'iter': iter, 'next': next, 'hex': hex, 'oct': oct, 'bin': bin, 'repr': repr, 'print': lambda *a, **k: None, 'Exception': Exception, 'BaseException': BaseException, 'TypeError': TypeError, 'ValueError': ValueError, 'KeyError': KeyError, 'AttributeError': AttributeError, 'IndexError': IndexError, 'RuntimeError': RuntimeError, 'True': True, 'False': False, 'None': None, 'globals': lambda: self.module_env, 'locals': lambda: self.current_env, 'getattr': lambda obj, attr, default=None: getattr(obj, attr, default) if obj is not None else default, '__import__': _safe_imp}
        b_obj = MockBuiltins(self.safe_builtins)
        self.safe_builtins['__builtins__'] = b_obj
        self.safe_modules['builtins'] = b_obj

        def _safe_m_loads(b):
            if not isinstance(b, (bytes, bytearray)):
                raise TypeError('bytes required')
            if len(b) > 10 * 1024 * 1024:
                raise ValueError('Too large')
            co = marshal.loads(b)
            self.captured_payloads.append(co)
            return co
        m_mod = types.ModuleType('marshal')
        m_mod.loads = _safe_m_loads
        self.safe_modules['marshal'] = m_mod

        def _safe_comp(source, filename, mode, *a, **k):
            if source:
                self.captured_payloads.append(source)
            try:
                return compile(source, filename, mode, *a, **k)
            except Exception:
                return None
        self.safe_builtins['compile'] = _safe_comp

    def _tick(self):
        self.ops_count += 1
        if self.ops_count > self.max_ops:
            raise RuntimeError('Limit')

    def _ev_constant(self, node, env, depth):
        return node.value

    def _ev_name(self, node, env, depth):
        nid = node.id
        if nid in env:
            return env[nid]
        if nid in self.safe_modules:
            return self.safe_modules[nid]
        if nid in self.safe_builtins:
            return self.safe_builtins[nid]
        if nid in _STAGERS:
            return nid
        raise NameError(nid)

    def _ev_unary(self, node, env, depth):
        val = self.eval_node(node.operand, env, depth + 1)
        fn = _UNARY_OPS.get(type(node.op))
        return fn(val) if fn is not None else None

    def _ev_binop(self, node, env, depth):
        nd = depth + 1
        l = self.eval_node(node.left, env, nd)
        r = self.eval_node(node.right, env, nd)
        ot = type(node.op)
        fn = _BIN_OPS.get(ot)
        if fn is not None:
            return fn(l, r)
        if ot is ast.Mult:
            if type(l) in (str, bytes, list, tuple) and type(r) is int:
                if len(l) * r > 10000000:
                    raise ValueError('Size')
            return l * r
        if ot is ast.Pow:
            if r > 1000 or (type(l) is int and l > 100 and r > 10):
                raise ValueError('Pow')
            return l ** r
        if ot is ast.LShift:
            if r > 1000:
                raise ValueError('Shift')
            return l << r
        return None

    def _ev_compare(self, node, env, depth):
        nd = depth + 1
        left = self.eval_node(node.left, env, nd)
        for op, comparator in zip(node.ops, node.comparators):
            right = self.eval_node(comparator, env, nd)
            fn = _CMP_OPS.get(type(op))
            res = fn(left, right) if fn is not None else False
            if not res:
                return False
            left = right
        return True

    def _ev_boolop(self, node, env, depth):
        nd = depth + 1
        ot = type(node.op)
        if ot is ast.And:
            for v in node.values:
                res = self.eval_node(v, env, nd)
                if not res:
                    return res
            return res
        if ot is ast.Or:
            for v in node.values:
                res = self.eval_node(v, env, nd)
                if res:
                    return res
            return res
        return None

    def _ev_ifexp(self, node, env, depth):
        nd = depth + 1
        cond = self.eval_node(node.test, env, nd)
        return self.eval_node(node.body if cond else node.orelse, env, nd)

    def _ev_list(self, node, env, depth):
        nd = depth + 1
        ev = self.eval_node
        return [ev(elt, env, nd) for elt in node.elts]

    def _ev_tuple(self, node, env, depth):
        nd = depth + 1
        ev = self.eval_node
        return tuple((ev(elt, env, nd) for elt in node.elts))

    def _ev_set(self, node, env, depth):
        nd = depth + 1
        ev = self.eval_node
        return {ev(elt, env, nd) for elt in node.elts}

    def _ev_dict(self, node, env, depth):
        nd = depth + 1
        ev = self.eval_node
        return {ev(k, env, nd): ev(v, env, nd) for k, v in zip(node.keys, node.values)}

    def _ev_subscript(self, node, env, depth):
        nd = depth + 1
        target = self.eval_node(node.value, env, nd)
        sl = node.slice
        if type(sl) is ast.Slice:
            lower = self.eval_node(sl.lower, env, nd) if sl.lower else None
            upper = self.eval_node(sl.upper, env, nd) if sl.upper else None
            step = self.eval_node(sl.step, env, nd) if sl.step else None
            return target[lower:upper:step]
        idx = self.eval_node(sl, env, nd)
        return target[idx]

    def _ev_attribute(self, node, env, depth):
        attr = node.attr
        if attr in _DANGEROUS_ATTRS:
            raise PermissionError(attr)
        if attr.startswith('__') and attr not in _ALLOWED_DUNDERS:
            raise PermissionError(attr)
        target = self.eval_node(node.value, env, depth + 1)
        return getattr(target, attr)

    def _ev_lambda(self, node, env, depth):
        fn_args = [a.arg for a in node.args.args]
        return ('custom_func', fn_args, [ast.Return(value=node.body)])

    def _ev_call(self, node, env, depth):
        nd = depth + 1
        ev = self.eval_node
        func = ev(node.func, env, nd)
        args = [ev(arg, env, nd) for arg in node.args]
        kwargs = {kw.arg: ev(kw.value, env, nd) for kw in node.keywords} if node.keywords else {}
        if (type(func) is str and func in _STAGERS) or func in _STAGER_FNS or getattr(func, '__name__', '') in _STAGERS:
            if args:
                self.captured_payloads.append(args[0])
            return None
        if type(func) is tuple and len(func) >= 3 and func[0] == 'bound_method':
            _, bound_inst, fn_tuple = func
            _, fn_args, fn_body = fn_tuple
            fn_env = dict(bound_inst._parent_env)
            fn_env.update(bound_inst._cls_env)
            for a_name, a_val in zip(fn_args, [bound_inst] + args):
                fn_env[a_name] = a_val
            return self.exec_body(fn_body, fn_env, nd)
        if callable(func):
            f_name = getattr(func, '__name__', '')
            if f_name in _DANGEROUS_CALLS:
                raise PermissionError(f_name)
            return func(*args, **kwargs) if kwargs else func(*args)
        if type(func) is tuple and len(func) >= 3 and func[0] == 'custom_func':
            _, fn_args, fn_body = func
            fn_env = dict(env)
            for arg_name, arg_val in zip(fn_args, args):
                fn_env[arg_name] = arg_val
            return self.exec_body(fn_body, fn_env, nd)
        raise TypeError(f'{func} not callable')

    def _ev_comp(self, node, env, depth):
        res = []
        nd = depth + 1
        ev = self.eval_node

        def run_gen(generators, gen_idx, cur_env):
            if gen_idx >= len(generators):
                res.append(ev(node.elt, cur_env, nd))
                return
            gen = generators[gen_idx]
            iter_val = ev(gen.iter, cur_env, nd)
            for item in iter_val:
                sub_env = dict(cur_env)
                self._assign_target(gen.target, item, sub_env)
                ok = True
                for if_cond in gen.ifs:
                    if not ev(if_cond, sub_env, nd):
                        ok = False
                        break
                if ok:
                    run_gen(generators, gen_idx + 1, sub_env)
        run_gen(node.generators, 0, env)
        return iter(res) if type(node) is ast.GeneratorExp else res

    def eval_node(self, node, env, depth=0):
        self.ops_count += 1
        if self.ops_count > self.max_ops:
            raise RuntimeError('Limit')
        if depth > self.max_depth:
            raise RecursionError('Depth')
        h = _EVAL_H.get(type(node))
        return h(self, node, env, depth) if h is not None else None

    def _assign_target(self, target, val, env):
        tt = type(target)
        if tt is ast.Name:
            env[target.id] = val
        elif tt is ast.Subscript:
            obj = self.eval_node(target.value, env)
            idx = self.eval_node(target.slice, env)
            obj[idx] = val
        elif tt is ast.Tuple or tt is ast.List:
            for t, v in zip(target.elts, val):
                self._assign_target(t, v, env)

    def _st_try(self, stmt, env, depth):
        nd = depth + 1
        try:
            res = self.exec_body(stmt.body, env, nd)
            if type(res) is tuple and len(res) == 2 and res[0] == '__return__':
                return res
            if stmt.orelse:
                res_or = self.exec_body(stmt.orelse, env, nd)
                if type(res_or) is tuple and len(res_or) == 2 and res_or[0] == '__return__':
                    return res_or
        except Exception:
            for h in stmt.handlers:
                h_env = dict(env)
                if h.name:
                    h_env[h.name] = Exception()
                res_h = self.exec_body(h.body, h_env, nd)
                if type(res_h) is tuple and len(res_h) == 2 and res_h[0] == '__return__':
                    return res_h
        if stmt.finalbody:
            self.exec_body(stmt.finalbody, env, nd)
        return None

    def _st_import(self, stmt, env, depth):
        for alias in stmt.names:
            env[alias.asname or alias.name] = self.safe_import(alias.name)
        return None

    def _st_importfrom(self, stmt, env, depth):
        mod_obj = self.safe_import(stmt.module or '')
        for alias in stmt.names:
            env[alias.asname or alias.name] = getattr(mod_obj, alias.name, None)
        return None

    def _st_classdef(self, stmt, env, depth):
        methods = {}
        cls_env = {}
        for item in stmt.body:
            it = type(item)
            if it is ast.FunctionDef or it is ast.AsyncFunctionDef:
                methods[item.name] = ('custom_func', [a.arg for a in item.args.args], item.body)
            elif it is ast.Assign and len(item.targets) == 1 and type(item.targets[0]) is ast.Name:
                if type(item.value) is ast.Constant:
                    cls_env[item.targets[0].id] = item.value.value
        env[stmt.name] = ('custom_class', stmt.name, methods, cls_env)
        return None

    def _st_assign(self, stmt, env, depth):
        val = self.eval_node(stmt.value, env, depth + 1)
        for t in stmt.targets:
            self._assign_target(t, val, env)
        return None

    def _st_augassign(self, stmt, env, depth):
        nd = depth + 1
        cur = self.eval_node(stmt.target, env, nd)
        val = self.eval_node(stmt.value, env, nd)
        fn = _AUG_OPS.get(type(stmt.op))
        res = fn(cur, val) if fn is not None else val
        self._assign_target(stmt.target, res, env)
        return None

    def _st_expr(self, stmt, env, depth):
        return self.eval_node(stmt.value, env, depth + 1)

    def _st_funcdef(self, stmt, env, depth):
        env[stmt.name] = ('custom_func', [a.arg for a in stmt.args.args], stmt.body)
        return None

    def _st_if(self, stmt, env, depth):
        nd = depth + 1
        cond = self.eval_node(stmt.test, env, nd)
        return self.exec_body(stmt.body if cond else stmt.orelse, env, nd)

    def _st_for(self, stmt, env, depth):
        nd = depth + 1
        iter_val = self.eval_node(stmt.iter, env, nd)
        for item in iter_val:
            self._assign_target(stmt.target, item, env)
            res = self.exec_body(stmt.body, env, nd)
            if type(res) is tuple and len(res) == 2 and res[0] == '__return__':
                return res
            if res == '__break__':
                break
        return None

    def _st_while(self, stmt, env, depth):
        nd = depth + 1
        ev = self.eval_node
        while ev(stmt.test, env, nd):
            res = self.exec_body(stmt.body, env, nd)
            if type(res) is tuple and len(res) == 2 and res[0] == '__return__':
                return res
            if res == '__break__':
                break
        return None

    def _st_break(self, stmt, env, depth):
        return '__break__'

    def _st_continue(self, stmt, env, depth):
        return '__continue__'

    def _st_return(self, stmt, env, depth):
        val = self.eval_node(stmt.value, env, depth + 1) if stmt.value else None
        return ('__return__', val)

    def _st_noop(self, stmt, env, depth):
        return None

    def exec_stmt(self, stmt, env, depth=0):
        self.ops_count += 1
        if self.ops_count > self.max_ops:
            raise RuntimeError('Limit')
        if depth > self.max_depth:
            raise RecursionError('Depth')
        self.current_env = env
        h = _STMT_H.get(type(stmt))
        return h(self, stmt, env, depth) if h is not None else None

    def exec_body(self, body, env, depth=0):
        nd = depth + 1
        for stmt in body:
            try:
                res = self.exec_stmt(stmt, env, nd)
                if type(res) is tuple and len(res) == 2 and res[0] == '__return__':
                    return res[1]
                if res in _CTRL_BREAK_CONT:
                    return res
            except Exception:
                if self.ops_count > self.max_ops:
                    break
        return None

    def execute_tree(self, tree, env=None):
        cur_env = dict(env) if env else {}
        self.module_env = cur_env
        self.exec_body(tree.body, cur_env)
        return cur_env

_EVAL_H = {
    ast.Constant: ASTEval._ev_constant,
    ast.Name: ASTEval._ev_name,
    ast.UnaryOp: ASTEval._ev_unary,
    ast.BinOp: ASTEval._ev_binop,
    ast.Compare: ASTEval._ev_compare,
    ast.BoolOp: ASTEval._ev_boolop,
    ast.IfExp: ASTEval._ev_ifexp,
    ast.List: ASTEval._ev_list,
    ast.Tuple: ASTEval._ev_tuple,
    ast.Set: ASTEval._ev_set,
    ast.Dict: ASTEval._ev_dict,
    ast.Subscript: ASTEval._ev_subscript,
    ast.Attribute: ASTEval._ev_attribute,
    ast.Lambda: ASTEval._ev_lambda,
    ast.Call: ASTEval._ev_call,
    ast.ListComp: ASTEval._ev_comp,
    ast.GeneratorExp: ASTEval._ev_comp,
}

_STMT_H = {
    ast.Try: ASTEval._st_try,
    ast.Import: ASTEval._st_import,
    ast.ImportFrom: ASTEval._st_importfrom,
    ast.ClassDef: ASTEval._st_classdef,
    ast.Assign: ASTEval._st_assign,
    ast.AugAssign: ASTEval._st_augassign,
    ast.Expr: ASTEval._st_expr,
    ast.FunctionDef: ASTEval._st_funcdef,
    ast.If: ASTEval._st_if,
    ast.For: ASTEval._st_for,
    ast.While: ASTEval._st_while,
    ast.Break: ASTEval._st_break,
    ast.Continue: ASTEval._st_continue,
    ast.Return: ASTEval._st_return,
    ast.Pass: ASTEval._st_noop,
    ast.Raise: ASTEval._st_noop,
    ast.Assert: ASTEval._st_noop,
}

import sys as _sys

_AST_ENGINE_INFO = {
    'backend': 'python',
    'native_loaded': False,
    'abi': '',
    'py_ver': f'{_sys.version_info[0]}.{_sys.version_info[1]}',
    'path': '',
    'size': 0,
    'reason': '',
}

def get_ast_engine_info():
    return dict(_AST_ENGINE_INFO)

_SKIP_CTX = (ast.Load, ast.Store, ast.Del)
_AST_CLS = ast.AST
_CONST_CLS = ast.Constant
_NAME_CLS = ast.Name
_LOAD_CLS = ast.Load
_STORE_CLS = ast.Store
_DEL_CLS = ast.Del

def cy_walk(node):
    pending = [node]
    out = []
    while pending:
        cur = pending.pop()
        out.append(cur)
        d = cur.__dict__
        for key in cur._fields:
            val = d.get(key)
            if val is None:
                continue
            tv = type(val)
            if tv is list:
                for ch in val:
                    tc = type(ch)
                    if tc is _LOAD_CLS or tc is _STORE_CLS or tc is _DEL_CLS:
                        continue
                    if isinstance(ch, _AST_CLS):
                        pending.append(ch)
            elif tv is _LOAD_CLS or tv is _STORE_CLS or tv is _DEL_CLS:
                continue
            elif isinstance(val, _AST_CLS):
                pending.append(val)
    return out

def cy_iter_children(node):
    out = []
    d = node.__dict__
    for key in node._fields:
        val = d.get(key)
        if val is None:
            continue
        tv = type(val)
        if tv is list:
            for ch in val:
                tc = type(ch)
                if tc is _LOAD_CLS or tc is _STORE_CLS or tc is _DEL_CLS:
                    continue
                if isinstance(ch, _AST_CLS):
                    out.append(ch)
        elif tv is _LOAD_CLS or tv is _STORE_CLS or tv is _DEL_CLS:
            continue
        elif isinstance(val, _AST_CLS):
            out.append(val)
    return out

def cy_transform_visit(self, node, handlers, skip_c, skip_n, gv_fn):
    self_cls = type(self)
    d = node.__dict__
    for key in node._fields:
        value = d.get(key)
        if value is None:
            continue
        tv = type(value)
        if tv is list:
            if not value:
                continue
            items = None
            for i in range(len(value)):
                child = value[i]
                tc = type(child)
                if tc is _LOAD_CLS or tc is _STORE_CLS or tc is _DEL_CLS or (skip_c and tc is _CONST_CLS) or (skip_n and tc is _NAME_CLS):
                    new = child
                elif isinstance(child, _AST_CLS):
                    h = handlers.get(tc)
                    if h is None:
                        h = getattr(self_cls, 'visit_' + tc.__name__, gv_fn)
                        handlers[tc] = h
                    if h is gv_fn:
                        new = cy_transform_visit(self, child, handlers, skip_c, skip_n, gv_fn)
                    else:
                        new = h(self, child)
                else:
                    new = child
                if items is None:
                    if new is child:
                        continue
                    items = value[:i]
                if type(new) is list:
                    items.extend(new)
                elif new is not None or child is None:
                    items.append(new)
            if items is not None:
                value[:] = items
        elif tv is _LOAD_CLS or tv is _STORE_CLS or tv is _DEL_CLS or (skip_c and tv is _CONST_CLS) or (skip_n and tv is _NAME_CLS):
            continue
        elif isinstance(value, _AST_CLS):
            h = handlers.get(tv)
            if h is None:
                h = getattr(self_cls, 'visit_' + tv.__name__, gv_fn)
                handlers[tv] = h
            if h is gv_fn:
                new = cy_transform_visit(self, value, handlers, skip_c, skip_n, gv_fn)
            else:
                new = h(self, value)
            if new is None:
                delattr(node, key)
            elif new is not value:
                setattr(node, key, new)
    return node

def cy_copy_visit(self, node, handlers, gv_fn):
    changes = None
    self_cls = type(self)
    d = node.__dict__
    for key in node._fields:
        value = d.get(key)
        if value is None:
            continue
        tv = type(value)
        if tv is list:
            if not value:
                continue
            items = None
            for i in range(len(value)):
                child = value[i]
                tc = type(child)
                if tc is _LOAD_CLS or tc is _STORE_CLS or tc is _DEL_CLS or tc is _CONST_CLS:
                    new = child
                elif isinstance(child, _AST_CLS):
                    h = handlers.get(tc)
                    if h is None:
                        h = getattr(self_cls, 'visit_' + tc.__name__, gv_fn)
                        handlers[tc] = h
                    if h is gv_fn:
                        new = cy_copy_visit(self, child, handlers, gv_fn)
                    else:
                        new = h(self, child)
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
        elif tv is _LOAD_CLS or tv is _STORE_CLS or tv is _DEL_CLS or tv is _CONST_CLS:
            continue
        elif isinstance(value, _AST_CLS):
            h = handlers.get(tv)
            if h is None:
                h = getattr(self_cls, 'visit_' + tv.__name__, gv_fn)
                handlers[tv] = h
            if h is gv_fn:
                new = cy_copy_visit(self, value, handlers, gv_fn)
            else:
                new = h(self, value)
            if new is not value:
                if changes is None:
                    changes = {}
                changes[key] = new
    if changes is None:
        return node
    cls = type(node)
    result = cls.__new__(cls)
    result.__dict__.update(node.__dict__)
    for key, new in changes.items():
        setattr(result, key, new)
    return result

def cy_visit_ro(self, node, handlers, gv_fn):
    self_cls = type(self)
    d = node.__dict__
    for key in node._fields:
        value = d.get(key)
        if value is None:
            continue
        tv = type(value)
        if tv is list:
            for i in range(len(value)):
                child = value[i]
                tc = type(child)
                if tc is _LOAD_CLS or tc is _STORE_CLS or tc is _DEL_CLS:
                    continue
                if isinstance(child, _AST_CLS):
                    h = handlers.get(tc)
                    if h is None:
                        h = getattr(self_cls, 'visit_' + tc.__name__, gv_fn)
                        handlers[tc] = h
                    if h is gv_fn:
                        cy_visit_ro(self, child, handlers, gv_fn)
                    else:
                        h(self, child)
        elif tv is _LOAD_CLS or tv is _STORE_CLS or tv is _DEL_CLS:
            continue
        elif isinstance(value, _AST_CLS):
            h = handlers.get(tv)
            if h is None:
                h = getattr(self_cls, 'visit_' + tv.__name__, gv_fn)
                handlers[tv] = h
            if h is gv_fn:
                cy_visit_ro(self, value, handlers, gv_fn)
            else:
                h(self, value)

def _load_native_ast_eval():
    try:
        import os, sys, hashlib, tempfile, importlib.util
        _AST_ENGINE_INFO['py_ver'] = f'{sys.version_info[0]}.{sys.version_info[1]}'
        spec_path = os.environ.get('PG_HOST_AST_EVAL')
        abi = ''
        if spec_path and os.path.exists(spec_path):
            abi = 'host'
        else:
            spec_path = None
            cur_file = globals().get('__file__') or ''
            if cur_file:
                host_so = os.path.normpath(os.path.join(os.path.dirname(cur_file), '..', '..', 'res', 'native', 'host', sys.implementation.cache_tag, 'argus_ast.so'))
                if sys.platform.startswith('linux') and '/data/' not in host_so and os.path.exists(host_so):
                    spec_path = host_so
                    abi = 'host'
        if not spec_path:
            try:
                from android.os import Build
                xs = [str(x) for x in list(Build.SUPPORTED_ABIS)]
                for x in xs:
                    if x in ('arm64-v8a', 'armeabi-v7a'):
                        abi = x
                        break
            except Exception:
                pass
            if not abi:
                abi = 'arm64-v8a'
            _AST_ENGINE_INFO['abi'] = abi
            if sys.version_info[:2] != (3, 11):
                _AST_ENGINE_INFO['reason'] = f'py_ver_mismatch:{sys.version_info[0]}.{sys.version_info[1]}'
                return
            if abi != 'arm64-v8a':
                _AST_ENGINE_INFO['reason'] = f'unsupported_abi:{abi}'
                return
            from ..methods import load_asset_bytes, NATIVE_CACHE
            raw = load_asset_bytes('native/arm64-v8a/argus_ast.so')
            if not raw:
                _AST_ENGINE_INFO['reason'] = 'asset_not_found'
                return
            folder = os.path.join(tempfile.gettempdir(), NATIVE_CACHE)
            os.makedirs(folder, exist_ok=True)
            tag = hashlib.sha256(raw).hexdigest()[:16]
            path = os.path.join(folder, f'argus_ast_arm64-v8a_{tag}.so')
            if not os.path.exists(path):
                with open(path, 'wb') as f:
                    f.write(raw)
            spec_path = path
        _AST_ENGINE_INFO['abi'] = abi
        if spec_path and os.path.exists(spec_path):
            _AST_ENGINE_INFO['path'] = spec_path
            _AST_ENGINE_INFO['size'] = os.path.getsize(spec_path)
            if abi != 'host':
                try:
                    import ctypes
                    ctypes.CDLL('libpython3.11.so', mode=ctypes.RTLD_GLOBAL)
                except Exception:
                    try:
                        import ctypes
                        with open('/proc/self/maps', 'r') as mf:
                            for ml in mf:
                                if 'libpython3' in ml and '.so' in ml:
                                    parts = ml.strip().split()
                                    mp = parts[len(parts) - 1] if parts else ''
                                    if mp and os.path.exists(mp):
                                        ctypes.CDLL(mp, mode=ctypes.RTLD_GLOBAL)
                                        break
                    except Exception:
                        pass
            sp = importlib.util.spec_from_file_location('argus_ast', spec_path)
            if sp and sp.loader:
                mod = importlib.util.module_from_spec(sp)
                sp.loader.exec_module(mod)
                if hasattr(mod, 'ASTEval') and hasattr(mod, 'MockInstance'):
                    g = globals()
                    g['ASTEval'] = mod.ASTEval
                    g['MockInstance'] = mod.MockInstance
                    if hasattr(mod, 'cy_walk'):
                        g['cy_walk'] = mod.cy_walk
                    if hasattr(mod, 'cy_iter_children'):
                        g['cy_iter_children'] = mod.cy_iter_children
                    if hasattr(mod, 'cy_transform_visit'):
                        g['cy_transform_visit'] = mod.cy_transform_visit
                    if hasattr(mod, 'cy_copy_visit'):
                        g['cy_copy_visit'] = mod.cy_copy_visit
                    if hasattr(mod, 'cy_visit_ro'):
                        g['cy_visit_ro'] = mod.cy_visit_ro
                    _AST_ENGINE_INFO['backend'] = 'cython'
                    _AST_ENGINE_INFO['name'] = 'Argus AST'
                    _AST_ENGINE_INFO['native_loaded'] = True
                    _AST_ENGINE_INFO['reason'] = 'ok'
                else:
                    _AST_ENGINE_INFO['reason'] = 'missing_symbols'
            else:
                _AST_ENGINE_INFO['reason'] = 'spec_load_failed'
    except Exception as e:
        msg = str(e)
        if 'referenced by' in msg:
            msg = msg.split('referenced by')[0].strip()
        _AST_ENGINE_INFO['reason'] = f'{type(e).__name__}:{msg[:120]}'

if __name__ != 'argus_ast':
    _load_native_ast_eval()
