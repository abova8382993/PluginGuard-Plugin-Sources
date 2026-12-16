from ast import AST, NodeTransformer
from collections import deque


def walk(node):
    pending = deque([node])
    push = pending.append
    pop = pending.popleft
    while pending:
        node = pop()
        for key in node._fields:
            value = getattr(node, key, None)
            if isinstance(value, AST):
                push(value)
            elif isinstance(value, list):
                for child in value:
                    if isinstance(child, AST):
                        push(child)
        yield node


class Transform(NodeTransformer):
    def __init_subclass__(cls):
        cls._handlers = {}

    def visit(self, node):
        cls = type(self)
        kind = type(node)
        handler = cls._handlers.get(kind)
        if handler is None:
            handler = getattr(cls, 'visit_' + kind.__name__, cls.generic_visit)
            cls._handlers[kind] = handler
        return handler(self, node)

    def visit_Constant(self, node):
        return node

    def visit_Name(self, node):
        return node

    def generic_visit(self, node):
        for key in node._fields:
            value = getattr(node, key, None)
            if isinstance(value, AST):
                new = self.visit(value)
                if new is None:
                    delattr(node, key)
                elif new is not value:
                    setattr(node, key, new)
            elif isinstance(value, list) and value:
                items = None
                for i, child in enumerate(value):
                    new = self.visit(child) if isinstance(child, AST) else child
                    if items is None:
                        if new is child:
                            continue
                        items = value[:i]
                    if isinstance(new, list):
                        items.extend(new)
                    elif new is not None or child is None:
                        items.append(new)
                if items is not None:
                    value[:] = items
        return node
