import ast
import operator
from .ast_walk import Transform

class ASTFold(Transform):
    MAX_INT = 2 ** 63
    OP_MAP = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.BitXor: operator.xor, ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}

    def __init__(self):
        super().__init__()
        self.changed = False
        self.xor_folds = 0
        self.crypto_lc_folds = 0

    def visit_BinOp(self, node):
        self.generic_visit(node)
        if isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant):
            lv = node.left.value
            rv = node.right.value
            if isinstance(lv, str) and isinstance(rv, str) and isinstance(node.op, ast.Add):
                self.changed = True
                return ast.Constant(value=lv + rv)
            if isinstance(lv, (bytes, bytearray)) and isinstance(rv, (bytes, bytearray)) and isinstance(node.op, ast.Add):
                self.changed = True
                return ast.Constant(value=bytes(lv) + bytes(rv))
            if isinstance(lv, int) and isinstance(rv, int):
                op_fn = self.OP_MAP.get(type(node.op))
                if op_fn is not None:
                    try:
                        if isinstance(node.op, ast.LShift) and rv > 32:
                            return node
                        res = op_fn(lv, rv)
                        if isinstance(res, int) and abs(res) < self.MAX_INT:
                            self.changed = True
                            if isinstance(node.op, ast.BitXor):
                                self.xor_folds += 1
                            return ast.Constant(value=res)
                    except Exception:
                        pass
        return node

    def visit_UnaryOp(self, node):
        self.generic_visit(node)
        if isinstance(node.operand, ast.Constant):
            if isinstance(node.operand.value, int):
                if isinstance(node.op, ast.USub):
                    return ast.Constant(value=-node.operand.value)
                elif isinstance(node.op, ast.Invert):
                    self.changed = True
                    return ast.Constant(value=~node.operand.value)
            if isinstance(node.op, ast.Not):
                self.changed = True
                return ast.Constant(value=not node.operand.value)
        return node

    def visit_Compare(self, node):
        self.generic_visit(node)
        if isinstance(node.left, ast.Constant) and len(node.comparators) == 1 and isinstance(node.comparators[0], ast.Constant):
            lv = node.left.value
            rv = node.comparators[0].value
            op = node.ops[0]
            res = None
            try:
                if isinstance(op, ast.Eq):
                    res = lv == rv
                elif isinstance(op, ast.NotEq):
                    res = lv != rv
                elif isinstance(op, ast.Lt):
                    res = lv < rv
                elif isinstance(op, ast.LtE):
                    res = lv <= rv
                elif isinstance(op, ast.Gt):
                    res = lv > rv
                elif isinstance(op, ast.GtE):
                    res = lv >= rv
                elif isinstance(op, ast.Is):
                    res = lv is rv
                elif isinstance(op, ast.IsNot):
                    res = lv is not rv
            except Exception:
                res = None
            if res is not None:
                self.changed = True
                return ast.Constant(value=res)
        return node

    def visit_If(self, node):
        self.generic_visit(node)
        if isinstance(node.test, ast.Constant):
            self.changed = True
            if bool(node.test.value):
                return node.body
            else:
                return node.orelse if node.orelse else None
        return node

    def visit_IfExp(self, node):
        self.generic_visit(node)
        if isinstance(node.test, ast.Constant):
            self.changed = True
            return node.body if bool(node.test.value) else node.orelse
        return node

    def visit_ListComp(self, node):
        self.generic_visit(node)
        if len(node.generators) == 1:
            gen = node.generators[0]
            if isinstance(gen.target, ast.Name) and (not gen.ifs):
                iter_items = None
                if isinstance(gen.iter, (ast.List, ast.Tuple)):
                    iter_items = []
                    for elt in gen.iter.elts:
                        if isinstance(elt, ast.Constant):
                            iter_items.append(elt.value)
                        else:
                            iter_items = None
                            break
                if iter_items is not None:
                    evaluated_elts = []
                    var_name = gen.target.id
                    for item in iter_items:
                        folded_elt = self._eval_expr_with_var(node.elt, var_name, item)
                        if folded_elt is not None:
                            evaluated_elts.append(folded_elt)
                        else:
                            evaluated_elts = None
                            break
                    if evaluated_elts is not None:
                        self.changed = True
                        if any((isinstance(x, ast.BitXor) or (isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and (x.func.id in ('chr', 'ord'))) for x in ast.walk(node.elt))):
                            self.crypto_lc_folds += 1
                        return ast.List(elts=evaluated_elts, ctx=ast.Load())
        return node

    def _eval_expr_with_var(self, expr, var_name, var_val):

        class VarReplacer(ast.NodeTransformer):

            def visit_Name(self, n):
                if n.id == var_name:
                    return ast.Constant(value=var_val)
                return n
        try:
            cloned = ast.parse(ast.unparse(expr)).body[0].value
            cloned = VarReplacer().visit(cloned)
            folder = ASTFold()
            for _ in range(5):
                folder.changed = False
                cloned = folder.visit(cloned)
                if not folder.changed:
                    break
            if isinstance(cloned, ast.Constant):
                return cloned
        except Exception:
            pass
        return None

    def visit_Call(self, node):
        self.generic_visit(node)
        fn_name = ''
        if isinstance(node.func, ast.Name):
            fn_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            fn_name = node.func.attr
        if fn_name == 'getattr' and isinstance(node.func, ast.Name) and len(node.args) == 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str) and node.args[1].value.isidentifier():
            self.changed = True
            return ast.copy_location(ast.Attribute(value=node.args[0], attr=node.args[1].value, ctx=ast.Load()), node)
        if fn_name == 'chr' and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
            code = node.args[0].value
            if 0 <= code <= 1114111:
                self.changed = True
                return ast.Constant(value=chr(code))
        if fn_name == 'ord' and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            if len(node.args[0].value) == 1:
                self.changed = True
                return ast.Constant(value=ord(node.args[0].value))
        if fn_name == 'join' and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str):
            sep = node.func.value.value
            if len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
                all_str = True
                parts = []
                for elt in node.args[0].elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        parts.append(elt.value)
                    else:
                        all_str = False
                        break
                if all_str:
                    self.changed = True
                    return ast.Constant(value=sep.join(parts))
        if fn_name == 'fromhex' and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and (node.func.value.id == 'bytes'):
            if len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                try:
                    res_bytes = bytes.fromhex(node.args[0].value)
                    self.changed = True
                    return ast.Constant(value=res_bytes)
                except Exception:
                    pass
        return node
