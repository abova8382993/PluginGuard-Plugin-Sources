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
