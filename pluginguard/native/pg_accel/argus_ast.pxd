cdef class ASTEval:
    cdef public int max_ops
    cdef public int max_depth
    cdef public int ops_count
    cdef public list captured_payloads
    cdef public dict module_env
    cdef public dict current_env
    cdef public dict safe_modules
    cdef public dict safe_builtins
    cdef public object safe_import

    cpdef object eval_node(self, object node, dict env, int depth=*)
    cpdef object exec_stmt(self, object stmt, dict env, int depth=*)
    cpdef object exec_body(self, list body, dict env, int depth=*)
    cpdef dict execute_tree(self, object tree, dict env=*)

cpdef list cy_walk(object node)
cpdef list cy_iter_children(object node)
cpdef object cy_transform_visit(object self, object node, dict handlers, bint skip_c, bint skip_n, object gv_fn)
cpdef object cy_copy_visit(object self, object node, dict handlers, object gv_fn)
cpdef void cy_visit_ro(object self, object node, dict handlers, object gv_fn)
