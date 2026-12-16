import ast
from .ast_walk import Transform, walk

def _modified(node):
    names = set()
    pending = [node]
    while pending:
        stmt = pending.pop()
        if isinstance(stmt, (ast.Assign, ast.AugAssign)):
            for target in stmt.targets if isinstance(stmt, ast.Assign) else (stmt.target,):
                if isinstance(target, ast.Name):
                    names.add(target.id)
                else:
                    names.update(n.id for n in walk(target) if isinstance(n, ast.Name))
        else:
            for key in ('body', 'orelse', 'finalbody', 'handlers', 'cases'):
                block = getattr(stmt, key, None)
                if isinstance(block, list):
                    pending.extend(block)
    return names

class ConstProp(Transform):

    def __init__(self):
        super().__init__()
        self.scopes = [{}]
        self.changed = False

    def visit_Module(self, node):
        self.scopes = [{}]
        self.generic_visit(node)
        return node

    def visit_FunctionDef(self, node):
        self.scopes.append({})
        for arg in node.args.args + node.args.kwonlyargs + getattr(node.args, 'posonlyargs', []):
            self.scopes[-1][arg.arg] = None
        if node.args.vararg:
            self.scopes[-1][node.args.vararg.arg] = None
        if node.args.kwarg:
            self.scopes[-1][node.args.kwarg.arg] = None
        self.generic_visit(node)
        self.scopes.pop()
        return node

    def visit_AsyncFunctionDef(self, node):
        return self.visit_FunctionDef(node)

    def visit_ClassDef(self, node):
        self.scopes.append({})
        self.generic_visit(node)
        self.scopes.pop()
        return node

    def visit_Assign(self, node):
        node.value = self.visit(node.value)
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            var_name = node.targets[0].id
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes, int, bool)):
                if not (var_name.startswith('__') and var_name.endswith('__')):
                    val = node.value.value
                    if isinstance(val, (str, bytes)) and len(val) <= 2048:
                        self.scopes[-1][var_name] = node.value
                    elif isinstance(val, (int, bool)):
                        self.scopes[-1][var_name] = node.value
                    else:
                        self.scopes[-1].pop(var_name, None)
                else:
                    self.scopes[-1].pop(var_name, None)
            else:
                self.scopes[-1].pop(var_name, None)
        else:
            for t in node.targets:
                for child in ast.walk(t):
                    if isinstance(child, ast.Name):
                        self.scopes[-1].pop(child.id, None)
        return node

    def visit_AugAssign(self, node):
        node.value = self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self.scopes[-1].pop(node.target.id, None)
        return node

    def visit_Delete(self, node):
        for target in node.targets:
            for n in ast.walk(target):
                if isinstance(n, ast.Name):
                    self.scopes[-1].pop(n.id, None)
        return node

    def visit_For(self, node):
        for child in ast.walk(node.target):
            if isinstance(child, ast.Name):
                self.scopes[-1].pop(child.id, None)
        return self.visit_While(node)

    def visit_While(self, node):
        for name in _modified(node):
            self.scopes[-1].pop(name, None)
        self.generic_visit(node)
        return node

    def visit_If(self, node):
        node.test = self.visit(node.test)
        modified = _modified(node)
        for var in modified:
            self.scopes[-1].pop(var, None)
        node.body = [self.visit(s) for s in node.body]
        node.orelse = [self.visit(s) for s in node.orelse]
        for var in modified:
            self.scopes[-1].pop(var, None)
        return node

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            for scope in reversed(self.scopes):
                if node.id in scope:
                    val = scope[node.id]
                    if val is not None:
                        self.changed = True
                        return ast.Constant(value=val.value)
                    break
        return node
