import struct
from typing import Any, Dict, List, Tuple

_NULL = object()
_MAGIC_VER = {3394: '3.7', 3413: '3.8', 3425: '3.9', 3439: '3.10', 3495: '3.11', 3531: '3.12', 3571: '3.13'}
_DECODE_OK = frozenset((3495,))
_MAG_MIN = 3379
_MAG_MAX = 3610
_OPN = {0: 'CACHE', 1: 'POP_TOP', 2: 'PUSH_NULL', 9: 'NOP', 10: 'UNARY_POSITIVE', 11: 'UNARY_NEGATIVE', 12: 'UNARY_NOT', 15: 'UNARY_INVERT', 25: 'BINARY_SUBSCR', 30: 'GET_LEN', 31: 'MATCH_MAPPING', 32: 'MATCH_SEQUENCE', 33: 'MATCH_KEYS', 35: 'PUSH_EXC_INFO', 36: 'CHECK_EXC_MATCH', 37: 'CHECK_EG_MATCH', 49: 'WITH_EXCEPT_START', 50: 'GET_AITER', 51: 'GET_ANEXT', 52: 'BEFORE_ASYNC_WITH', 53: 'BEFORE_WITH', 54: 'END_ASYNC_FOR', 60: 'STORE_SUBSCR', 61: 'DELETE_SUBSCR', 68: 'GET_ITER', 69: 'GET_YIELD_FROM_ITER', 70: 'PRINT_EXPR', 71: 'LOAD_BUILD_CLASS', 74: 'LOAD_ASSERTION_ERROR', 75: 'RETURN_GENERATOR', 82: 'LIST_TO_TUPLE', 83: 'RETURN_VALUE', 84: 'IMPORT_STAR', 85: 'SETUP_ANNOTATIONS', 86: 'YIELD_VALUE', 87: 'ASYNC_GEN_WRAP', 88: 'PREP_RERAISE_STAR', 89: 'POP_EXCEPT', 90: 'STORE_NAME', 91: 'DELETE_NAME', 92: 'UNPACK_SEQUENCE', 93: 'FOR_ITER', 94: 'UNPACK_EX', 95: 'STORE_ATTR', 96: 'DELETE_ATTR', 97: 'STORE_GLOBAL', 98: 'DELETE_GLOBAL', 99: 'SWAP', 100: 'LOAD_CONST', 101: 'LOAD_NAME', 102: 'BUILD_TUPLE', 103: 'BUILD_LIST', 104: 'BUILD_SET', 105: 'BUILD_MAP', 106: 'LOAD_ATTR', 107: 'COMPARE_OP', 108: 'IMPORT_NAME', 109: 'IMPORT_FROM', 110: 'JUMP_FORWARD', 111: 'JUMP_IF_FALSE_OR_POP', 112: 'JUMP_IF_TRUE_OR_POP', 114: 'POP_JUMP_FORWARD_IF_FALSE', 115: 'POP_JUMP_FORWARD_IF_TRUE', 116: 'LOAD_GLOBAL', 117: 'IS_OP', 118: 'CONTAINS_OP', 119: 'RERAISE', 120: 'COPY', 122: 'BINARY_OP', 123: 'SEND', 124: 'LOAD_FAST', 125: 'STORE_FAST', 126: 'DELETE_FAST', 128: 'POP_JUMP_FORWARD_IF_NOT_NONE', 129: 'POP_JUMP_FORWARD_IF_NONE', 130: 'RAISE_VARARGS', 131: 'GET_AWAITABLE', 132: 'MAKE_FUNCTION', 133: 'BUILD_SLICE', 134: 'JUMP_BACKWARD_NO_INTERRUPT', 135: 'MAKE_CELL', 136: 'LOAD_CLOSURE', 137: 'LOAD_DEREF', 138: 'STORE_DEREF', 139: 'DELETE_DEREF', 140: 'JUMP_BACKWARD', 142: 'CALL_FUNCTION_EX', 144: 'EXTENDED_ARG', 145: 'LIST_APPEND', 146: 'SET_ADD', 147: 'MAP_ADD', 148: 'LOAD_CLASSDEREF', 149: 'COPY_FREE_VARS', 151: 'RESUME', 152: 'MATCH_CLASS', 155: 'FORMAT_VALUE', 156: 'BUILD_CONST_KEY_MAP', 157: 'BUILD_STRING', 160: 'LOAD_METHOD', 162: 'LIST_EXTEND', 163: 'SET_UPDATE', 164: 'DICT_MERGE', 165: 'DICT_UPDATE', 166: 'PRECALL', 171: 'CALL', 172: 'KW_NAMES', 173: 'POP_JUMP_BACKWARD_IF_NOT_NONE', 174: 'POP_JUMP_BACKWARD_IF_NONE', 175: 'POP_JUMP_BACKWARD_IF_FALSE', 176: 'POP_JUMP_BACKWARD_IF_TRUE'}
_HASNAME = frozenset((90, 91, 95, 96, 97, 98, 101, 106, 108, 109, 116, 160))
_HASCONST = frozenset((100, 172))
_HASLOCAL = frozenset((124, 125, 126))
_HASFREE = frozenset((135, 136, 137, 138, 139, 148))
_CMP = ('<', '<=', '==', '!=', '>', '>=')
_CALLS = frozenset((171, 142))
_SHIFTHALF = frozenset((116,))
_CACHE_311 = {25: 4, 60: 1, 92: 1, 95: 4, 106: 4, 107: 2, 116: 5, 122: 1, 160: 10, 166: 1, 171: 4}
_NUMERIC = frozenset((92, 94, 99, 102, 103, 104, 105, 117, 118, 120, 122, 123, 130, 133, 142, 145, 146, 147, 155, 156, 157, 162, 163, 164, 165, 166, 171))

class _MR:
    __slots__ = ('d', 'p', 'refs', 'new')

    def __init__(self, d: bytes, new: bool):
        self.d = d
        self.p = 0
        self.refs = []
        self.new = new

    def _u8(self) -> int:
        v = self.d[self.p]
        self.p += 1
        return v

    def _u16(self) -> int:
        v = struct.unpack_from('<H', self.d, self.p)[0]
        self.p += 2
        return v

    def _i32(self) -> int:
        v = struct.unpack_from('<i', self.d, self.p)[0]
        self.p += 4
        return v

    def _i64(self) -> int:
        v = struct.unpack_from('<q', self.d, self.p)[0]
        self.p += 8
        return v

    def _f64(self) -> float:
        v = struct.unpack_from('<d', self.d, self.p)[0]
        self.p += 8
        return v

    def _raw(self, n: int) -> bytes:
        b = bytes(self.d[self.p:self.p + n])
        self.p += n
        return b

    def _astr(self) -> str:
        n = self._i32()
        return self._raw(max(0, n)).decode('utf-8', errors='replace')

    def obj(self):
        c = self._u8()
        t = c & 0x7f
        if c & 0x80 and t != 0x72:
            self.refs.append(_NULL)
            i = len(self.refs) - 1
            v = self._t(t)
            self.refs[i] = v
            return v
        return self._t(t)

    def _t(self, t: int):
        if t == 0x4e:
            return None
        if t == 0x54:
            return True
        if t == 0x46:
            return False
        if t == 0x53:
            return StopIteration
        if t == 0x2e:
            return Ellipsis
        if t == 0x30:
            return _NULL
        if t == 0x69:
            return self._i32()
        if t == 0x49:
            return self._i64()
        if t == 0x67:
            return self._f64()
        if t == 0x66:
            return float(self._astr())
        if t == 0x59:
            r = self._f64()
            i = self._f64()
            return complex(r, i)
        if t == 0x79:
            r = float(self._astr())
            i = float(self._astr())
            return complex(r, i)
        if t == 0x6c:
            n = self._i32()
            neg = n < 0
            n = abs(n)
            val = 0
            for k in range(n):
                val |= self._u16() << (15 * k)
            return -val if neg else val
        if t == 0x73:
            return self._raw(max(0, self._i32()))
        if t in (0x61, 0x41):
            return self._raw(max(0, self._i32())).decode('utf-8', errors='replace')
        if t in (0x7a, 0x5a):
            return self._raw(self._u8()).decode('utf-8', errors='replace')
        if t in (0x75, 0x74):
            return self._raw(max(0, self._i32())).decode('utf-8', errors='replace')
        if t == 0x28:
            return tuple((self.obj() for _ in range(max(0, self._i32()))))
        if t == 0x29:
            return tuple((self.obj() for _ in range(self._u8())))
        if t == 0x5b:
            items = [self.obj() for _ in range(max(0, self._i32()))]
            if self.p < len(self.d) and self.d[self.p] == 0x5d:
                self.p += 1
            return items
        if t == 0x7b:
            d = {}
            while True:
                k = self.obj()
                if k is _NULL:
                    break
                d[k] = self.obj()
            return d
        if t in (0x3c, 0x3e):
            return frozenset((self.obj() for _ in range(max(0, self._i32()))))
        if t == 0x72:
            i = self._i32()
            if 0 <= i < len(self.refs):
                return self.refs[i]
            return None
        if t == 0x63:
            return self._code()
        raise ValueError(f'pyc_dis bad marshal type 0x{t:02x}')

    def _code(self) -> Dict[str, Any]:
        if self.new:
            self._i32(); self._i32(); self._i32(); self._i32()
            self._i32()
            code = self.obj()
            consts = self.obj()
            names = self.obj()
            lp = self.obj()
            kinds = self.obj()
            fn = self.obj()
            nm = self.obj()
            qual = self.obj()
            fl = self._i32()
            lt = self.obj()
            et = self.obj()
            return {'code': code, 'consts': list(consts or ()), 'names': list(names or ()), 'lp': list(lp or ()), 'kinds': kinds, 'filename': fn, 'name': nm, 'qual': qual, 'firstlineno': fl}
        self._i32(); self._i32(); self._i32(); self._i32(); self._i32(); self._i32()
        code = self.obj()
        consts = self.obj()
        names = self.obj()
        varnames = self.obj()
        freevars = self.obj()
        cellvars = self.obj()
        fn = self.obj()
        nm = self.obj()
        fl = self._i32()
        lt = self.obj()
        return {'code': code, 'consts': list(consts or ()), 'names': list(names or ()), 'lp': list(varnames or ()) + list(cellvars or ()) + list(freevars or ()), 'kinds': None, 'filename': fn, 'name': nm, 'qual': nm, 'firstlineno': fl}

def co_to_dict(co) -> Dict[str, Any]:
    consts = [co_to_dict(c) if hasattr(c, 'co_consts') else c for c in co.co_consts]
    return {'code': co.co_code, 'consts': consts, 'names': list(co.co_names), 'lp': list(co.co_varnames) + list(getattr(co, 'co_cellvars', ())) + list(getattr(co, 'co_freevars', ())), 'kinds': None, 'filename': getattr(co, 'co_filename', ''), 'name': co.co_name, 'qual': getattr(co, 'co_qualname', co.co_name), 'firstlineno': getattr(co, 'co_firstlineno', 0), 'magic': 3495}

def parse_pyc(data: bytes):
    try:
        if not isinstance(data, (bytes, bytearray)) or len(data) < 20 or data[2:4] != b'\r\n':
            return None
        magic = data[0] | (data[1] << 8)
        if not (_MAG_MIN <= magic <= _MAG_MAX):
            return None
        r = _MR(bytes(data[16:]), magic >= 3495)
        obj = r.obj()
        if isinstance(obj, dict):
            obj['magic'] = magic
            return obj
        return None
    except Exception:
        return None

def _ix(co, op, larg):
    idx = larg >> 1 if op in _SHIFTHALF else larg
    try:
        return co['names'][idx]
    except Exception:
        return ''

def _at(lst, i):
    try:
        return lst[i]
    except Exception:
        return None

def _decode(co) -> List[Tuple[int, int, int]]:
    out = []
    b = co.get('code')
    if not isinstance(b, (bytes, bytearray)) or not b:
        return out
    n = len(b)
    i = 0
    ext = 0
    has_cache = int(co.get('magic', 3495) or 3495) >= 3495
    while i + 1 < n:
        op = b[i]
        arg = b[i + 1]
        i += 2
        if op == 144:
            ext = (ext << 8) | arg
            continue
        out.append((i - 2, op, (ext << 8) | arg))
        ext = 0
        if has_cache:
            skip = _CACHE_311.get(op, 0)
            if skip:
                i += skip * 2
    return out

def _emit_co(co, out: List[str], seen_call: set, seen_name: set, decode_ok: bool):
    if decode_ok:
        st = []
        lmap = {}
        lp = co.get('lp') or ()
        imp = None
        frm = []
        for (_, op, larg) in _decode(co):
            if op == 100:
                st.append(('c', _at(co['consts'], larg)))
            elif op in (101, 116):
                st.append(('n', _ix(co, op, larg)))
            elif op == 124:
                vn = _at(lp, larg)
                if vn in lmap:
                    st.append(lmap[vn])
                else:
                    st.append(('n', vn or f'v{larg}'))
            elif op == 125:
                vn = _at(lp, larg)
                if st and vn:
                    lmap[vn] = st.pop()
                elif st:
                    st.pop()
            elif op in (106, 160):
                a = _ix(co, op, larg)
                if a and st and st[-1][0] in ('n', 'a'):
                    st.append(('a', f'{st.pop()[1]}.{a}'))
                else:
                    st.append(('a', a))
            elif op == 122 and len(st) >= 2:
                b_v = st.pop()
                a_v = st.pop()
                if a_v[0] == 'c' and b_v[0] == 'c':
                    try:
                        if larg == 0 and isinstance(a_v[1], (str, int, float)) and isinstance(b_v[1], type(a_v[1])):
                            st.append(('c', a_v[1] + b_v[1]))
                        elif larg == 5 and isinstance(a_v[1], str) and isinstance(b_v[1], int) and 0 <= b_v[1] <= 4096:
                            st.append(('c', a_v[1] * b_v[1]))
                        elif larg == 12 and isinstance(a_v[1], int) and isinstance(b_v[1], int):
                            st.append(('c', a_v[1] ^ b_v[1]))
                        else:
                            st.append(('v', None))
                    except Exception:
                        st.append(('v', None))
                else:
                    st.append(('v', None))
            elif op == 157 and larg > 0 and len(st) >= larg:
                parts = [st.pop() for _ in range(larg)][::-1]
                if all((p[0] == 'c' and isinstance(p[1], str) for p in parts)):
                    st.append(('c', ''.join((p[1] for p in parts))))
                else:
                    st.append(('v', None))
            elif op == 108:
                if imp and frm:
                    out.append(f'from {imp} import {", ".join(dict.fromkeys(frm))}')
                imp = _ix(co, op, larg) or None
                frm = []
                del st[:]
                st.append(('n', imp))
            elif op == 109:
                f = _ix(co, op, larg)
                if f:
                    frm.append(f)
            elif op == 84:
                if imp:
                    out.append(f'from {imp} import *')
                    imp = None
                    frm = []
                del st[:]
            elif op in (90, 97):
                tgt = _ix(co, op, larg)
                if imp:
                    if frm:
                        out.append(f'from {imp} import {", ".join(dict.fromkeys(frm))}')
                    elif tgt and tgt != imp:
                        out.append(f'import {imp} as {tgt}')
                    else:
                        out.append(f'import {imp}')
                    imp = None
                    frm = []
                del st[:]
            elif op in _CALLS:
                argc = larg if op == 171 else 2
                args_p = [st.pop() for _ in range(min(argc, len(st)))][::-1] if op == 171 else []
                fn = None
                fn_idx = -1
                for idx_s in range(len(st) - 1, -1, -1):
                    if st[idx_s][0] in ('n', 'a'):
                        fn = st[idx_s][1]
                        fn_idx = idx_s
                        break
                if fn == 'getattr' and len(args_p) >= 2 and args_p[1][0] == 'c' and isinstance(args_p[1][1], str):
                    attr_s = args_p[1][1]
                    del st[max(0, fn_idx):]
                    st.append(('a', attr_s))
                    if attr_s not in seen_call:
                        seen_call.add(attr_s)
                        out.append(f'{attr_s}()')
                    continue
                if fn and fn not in seen_call:
                    seen_call.add(fn)
                    c_args = [repr(a[1]) for a in args_p[:2] if a[0] == 'c' and isinstance(a[1], (str, int, bytes)) and len(repr(a[1])) <= 120]
                    out.append(f"{fn}({', '.join(c_args)})" if c_args else f'{fn}()')
                del st[:]
            elif op in (1, 83, 95, 126, 138):
                del st[:]
    for n in co.get('names') or ():
        if n and n not in seen_call and n not in seen_name:
            seen_name.add(n)
            out.append(f'_ref = {n}')

def pseudo_source(mod: Dict[str, Any], max_len: int = 2 * 1024 * 1024) -> str:
    out = []
    seen_call = set()
    seen_name = set()
    seen_const = set()
    decode_ok = mod.get('magic') in _DECODE_OK
    queue = [mod]
    while queue:
        co = queue.pop(0)
        _emit_co(co, out, seen_call, seen_name, decode_ok)
        for v in co.get('consts') or ():
            if isinstance(v, dict):
                queue.append(v)
            elif isinstance(v, str):
                if len(v) >= 3 and v not in seen_const:
                    seen_const.add(v)
                    out.append(f'_const = {v!r}')
            elif isinstance(v, (bytes, bytearray)):
                v = bytes(v)
                if len(v) >= 8 and v not in seen_const:
                    seen_const.add(v)
                    out.append(f'_const = {v!r}')
            if len(out) > 100000:
                return '\n'.join(out)
        if sum((len(x) + 1 for x in out)) > max_len:
            return '\n'.join(out)
    return '\n'.join(out)

def disasm_code(mod: Dict[str, Any], max_lines: int = 16000) -> str:
    out = []
    queue = [mod]
    while queue:
        co = queue.pop(0)
        out.append(f"=== {co.get('qual') or co.get('name') or '<module>'} (line {co.get('firstlineno', 0)}) ===")
        for (off, op, larg) in _decode(co):
            nm = _OPN.get(op, f'OP{op}')
            a = ''
            if op in _HASCONST:
                a = repr(_at(co['consts'], larg))[:96]
            elif op in _HASNAME:
                a = _ix(co, op, larg)
            elif op in _HASLOCAL or op in _HASFREE:
                a = str(_at(co['lp'], larg) or '')
            elif op == 107:
                a = _CMP[larg] if 0 <= larg < 6 else ''
            elif op in _NUMERIC:
                a = str(larg)
            out.append(f'{off:06d} {nm:<33} {a}')
        for v in co.get('consts') or ():
            if isinstance(v, dict):
                queue.append(v)
        if len(out) > max_lines:
            break
    return '\n'.join(out[:max_lines])

def scan_pyc_data(data: bytes, fname: str = '') -> Tuple[List[Dict[str, Any]], str, str]:
    mod = parse_pyc(data)
    if mod is None:
        return ([{'level': 'WARNING', 'line': 0, 'rule': 'PYC_BYTECODE_UNPARSED', 'detail': f'Не удалось разобрать байткод-модуль {fname}'}], '', '')
    magic = mod.get('magic', 0)
    ver = _MAGIC_VER.get(magic, f'?{magic}')
    reps = []
    if magic not in _DECODE_OK:
        reps.append({'level': 'INFO', 'line': 0, 'rule': 'PYC_PARTIAL_DECODE', 'detail': f'Версия байткода {ver} (модуль {fname}) отличается от эталонной 3.11: дизассемблирование инструкций пропущено, извлечены константы и имена'})
    return (reps, pseudo_source(mod), disasm_code(mod))
