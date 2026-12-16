_pending_file_path = [None]
_install_sheet_ids = {}
_sheet_orig_listeners = {}
_modified_guard_sheets = set()
_verified_guard_sheets = set()

def get_sheet_id(sheet):
    if not sheet:
        return None
    try:
        from hook_utils import find_class
        sys_cls = find_class('java.lang.System')
        if sys_cls is not None and hasattr(sys_cls, 'identityHashCode'):
            return int(sys_cls.identityHashCode(sheet))
    except Exception:
        pass
    try:
        return id(sheet)
    except Exception:
        return None
