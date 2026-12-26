from ast import AST, Constant, Del, Load, Name, NodeTransformer, Store
from . import ast_eval as _ae

_SKIP_CTX = (Load, Store, Del)
_CY_WALK = _ae.cy_walk if _ae._AST_ENGINE_INFO.get('native_loaded') and hasattr(_ae, 'cy_walk') else None
_CY_CHILDREN = _ae.cy_iter_children if _ae._AST_ENGINE_INFO.get('native_loaded') and hasattr(_ae, 'cy_iter_children') else None
_CY_TRANSFORM = _ae.cy_transform_visit if _ae._AST_ENGINE_INFO.get('native_loaded') and hasattr(_ae, 'cy_transform_visit') else None
_CY_COPY = _ae.cy_copy_visit if _ae._AST_ENGINE_INFO.get('native_loaded') and hasattr(_ae, 'cy_copy_visit') else None
_CY_VISIT_RO = _ae.cy_visit_ro if _ae._AST_ENGINE_INFO.get('native_loaded') and hasattr(_ae, 'cy_visit_ro') else None


def walk(node):
    if _CY_WALK is not None:
        return _CY_WALK(node)
    pending = [node]
    push = pending.append
    pop = pending.pop
    _AST = AST
    _list = list
    _type = type
    _inst = isinstance
    _skip = _SKIP_CTX
    out = []
    out_app = out.append
    while pending:
        node = pop()
        out_app(node)
        d = node.__dict__
        for key in node._fields:
            value = d.get(key)
            if value is None:
                continue
            tv = _type(value)
            if tv is _list:
                for child in value:
                    if _type(child) not in _skip and _inst(child, _AST):
                        push(child)
            elif tv not in _skip and _inst(value, _AST):
                push(value)
    return out


class Transform(NodeTransformer):
    def __init_subclass__(cls):
        cls._handlers = {}
        cls._skip_const = cls.visit_Constant is Transform.visit_Constant
        cls._skip_name = cls.visit_Name is Transform.visit_Name

    def visit(self, node):
        cls = type(node)
        self_cls = type(self)
        handler = self_cls._handlers.get(cls)
        if handler is None:
            handler = getattr(self_cls, 'visit_' + cls.__name__, self_cls.generic_visit)
            self_cls._handlers[cls] = handler
        return handler(self, node)

    def visit_Constant(self, node):
        return node

    def visit_Name(self, node):
        return node

    def generic_visit(self, node):
        self_cls = type(self)
        if _CY_TRANSFORM is not None:
            return _CY_TRANSFORM(self, node, self_cls._handlers, self_cls._skip_const, self_cls._skip_name, self_cls.generic_visit)
        handlers = self_cls._handlers
        gv = self_cls.generic_visit
        skip_c = self_cls._skip_const
        skip_n = self_cls._skip_name
        _AST = AST
        _Const = Constant
        _Name = Name
        _list = list
        _type = type
        _inst = isinstance
        _skip = _SKIP_CTX
        d = node.__dict__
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
                    if tc in _skip or (skip_c and tc is _Const) or (skip_n and tc is _Name):
                        new = child
                    elif _inst(child, _AST):
                        h = handlers.get(tc)
                        if h is None:
                            h = getattr(self_cls, 'visit_' + tc.__name__, gv)
                            handlers[tc] = h
                        new = h(self, child)
                    else:
                        new = child
                    if items is None:
                        if new is child:
                            continue
                        items = value[:i]
                    if _type(new) is _list:
                        items.extend(new)
                    elif new is not None or child is None:
                        items.append(new)
                if items is not None:
                    value[:] = items
            elif tv in _skip or (skip_c and tv is _Const) or (skip_n and tv is _Name):
                continue
            elif _inst(value, _AST):
                h = handlers.get(tv)
                if h is None:
                    h = getattr(self_cls, 'visit_' + tv.__name__, gv)
                    handlers[tv] = h
                new = h(self, value)
                if new is None:
                    delattr(node, key)
                elif new is not value:
                    setattr(node, key, new)
        return node


class FastVisitor(NodeTransformer):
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
        self_cls = type(self)
        if _CY_VISIT_RO is not None:
            _CY_VISIT_RO(self, node, self_cls._handlers, self_cls.generic_visit)
            return
        handlers = self_cls._handlers
        gv = self_cls.generic_visit
        _AST = AST
        _list = list
        _type = type
        _inst = isinstance
        _skip = _SKIP_CTX
        d = node.__dict__
        for key in node._fields:
            value = d.get(key)
            if value is None:
                continue
            tv = _type(value)
            if tv is _list:
                for child in value:
                    tc = _type(child)
                    if tc in _skip:
                        continue
                    if _inst(child, _AST):
                        h = handlers.get(tc)
                        if h is None:
                            h = getattr(self_cls, 'visit_' + tc.__name__, gv)
                            handlers[tc] = h
                        h(self, child)
            elif tv not in _skip and _inst(value, _AST):
                h = handlers.get(tv)
                if h is None:
                    h = getattr(self_cls, 'visit_' + tv.__name__, gv)
                    handlers[tv] = h
                h(self, value)
