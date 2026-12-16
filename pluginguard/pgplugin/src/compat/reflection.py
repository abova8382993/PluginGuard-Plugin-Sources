import os
import time
import sys
from typing import List, Dict, Any, Tuple, Optional
from ..methods import get_pg_instance, find_class, load_asset_bytes
from ..hooks.sheet_state import _install_sheet_ids, get_sheet_id

_FIELD_CACHE = {}

def _get_field_deep(self, obj, field_name):
    if obj is None:
        return None
    try:
        from hook_utils import get_private_field
        v = get_private_field(obj, field_name)
        if v is not None:
            return v
    except Exception:
        pass
    if hasattr(obj, field_name):
        try:
            v = getattr(obj, field_name)
            if v is not None:
                return v
        except Exception:
            pass
    curr_cls = obj.getClass() if hasattr(obj, 'getClass') else None
    if not curr_cls:
        return None
    cls_name = curr_cls.getName() if hasattr(curr_cls, 'getName') else str(curr_cls)
    cache_key = (cls_name, field_name)
    cached_f = self._FIELD_CACHE.get(cache_key)
    if cached_f:
        try:
            return cached_f.get(obj)
        except Exception:
            pass
    target_cls = curr_cls
    try:
        obj_cls = find_class('java.lang.Object')
    except Exception:
        obj_cls = None
    while target_cls is not None and target_cls != obj_cls:
        try:
            f = target_cls.getDeclaredField(field_name)
            f.setAccessible(True)
            self._FIELD_CACHE[cache_key] = f
            return f.get(obj)
        except Exception:
            target_cls = target_cls.getSuperclass()
    return None

def _set_field_deep(self, obj, field_name, value):
    if obj is None:
        return False
    curr_cls = obj.getClass() if hasattr(obj, 'getClass') else None
    if not curr_cls:
        return False
    cls_name = curr_cls.getName() if hasattr(curr_cls, 'getName') else str(curr_cls)
    cache_key = (cls_name, field_name)
    cached_f = self._FIELD_CACHE.get(cache_key)
    if cached_f and cached_f is not False:
        try:
            cached_f.set(obj, value)
            return True
        except Exception:
            pass
    target_cls = curr_cls
    while target_cls is not None:
        try:
            f = target_cls.getDeclaredField(field_name)
            f.setAccessible(True)
            self._FIELD_CACHE[cache_key] = f
            f.set(obj, value)
            return True
        except Exception:
            target_cls = target_cls.getSuperclass()
    return False

def _invoke_method_deep(self, obj, method_name, *args):
    if obj is None:
        return None
    curr_cls = obj.getClass() if hasattr(obj, 'getClass') else None
    while curr_cls is not None:
        try:
            for m in curr_cls.getDeclaredMethods():
                if m.getName() == method_name and len(m.getParameterTypes()) == len(args):
                    try:
                        m.setAccessible(True)
                        return m.invoke(obj, *args)
                    except Exception:
                        pass
        except Exception:
            pass
        curr_cls = curr_cls.getSuperclass()
    return None

def _extract_file_path_from_any(self, sheet, args):
    candidates = []
    if args:
        for arg in args:
            if arg is not None:
                candidates.append(arg)
                for fld in ['plugin', 'validationResult', 'params', 'installParams']:
                    val = self._get_field_deep(arg, fld)
                    if val is not None:
                        candidates.append(val)
    if sheet is not None:
        candidates.append(sheet)
        for fld in ['plugin', 'validationResult', 'params', 'installParams', 'validation']:
            val = self._get_field_deep(sheet, fld)
            if val is not None:
                candidates.append(val)
    for c in candidates:
        if hasattr(c, 'getAbsolutePath'):
            try:
                s = str(c.getAbsolutePath())
                if s:
                    return s
            except Exception:
                pass
        if hasattr(c, 'getPath'):
            try:
                s = str(c.getPath())
                if s:
                    return s
            except Exception:
                pass
        for attr in ['filePath', 'path', 'file', 'sourcePath', 'localPath']:
            val = self._get_field_deep(c, attr)
            if val:
                if hasattr(val, 'getAbsolutePath'):
                    try:
                        return str(val.getAbsolutePath())
                    except Exception:
                        pass
                if hasattr(val, 'getPath'):
                    try:
                        return str(val.getPath())
                    except Exception:
                        pass
                s = str(val)
                if s.endswith('.plugin') or s.endswith('.py') or s.endswith('.elyx') or s.endswith('.eaf') or (os.path.exists(s) and os.path.isfile(s)):
                    return s
        s = str(c)
        if s.endswith('.plugin') or s.endswith('.py') or s.endswith('.elyx') or s.endswith('.eaf'):
            return s
    return None

def _extract_path_from_object(self, obj):
    if not obj:
        return None
    if isinstance(obj, str):
        s = obj.lower()
        if (s.endswith('.plugin') or s.endswith('.zip') or s.endswith('.eaf') or s.endswith('.elyx')) and (os.path.exists(obj) or '/' in obj or '\\' in obj):
            return obj
        if os.path.exists(obj) and os.path.isfile(obj):
            return obj
        return None
    try:
        if hasattr(obj, 'getAbsolutePath'):
            p = str(obj.getAbsolutePath() or '')
            if p:
                return p
    except Exception:
        pass
    try:
        if hasattr(obj, 'getPath'):
            p = str(obj.getPath() or '')
            if p:
                return p
    except Exception:
        pass
    try:
        if hasattr(obj, 'getFilePath'):
            p = str(obj.getFilePath() or '')
            if p:
                return p
    except Exception:
        pass
    try:
        if hasattr(obj, 'filePath'):
            p = str(obj.filePath or '')
            if p:
                return p
    except Exception:
        pass
    try:
        if hasattr(obj, 'path'):
            p = str(obj.path or '')
            if p:
                return p
    except Exception:
        pass
    try:
        if hasattr(obj, 'getFile'):
            f = obj.getFile()
            if f and f is not obj:
                p = self._extract_path_from_object(f)
                if p:
                    return p
    except Exception:
        pass
    try:
        if hasattr(obj, 'file'):
            f = obj.file
            if f and f is not obj:
                p = self._extract_path_from_object(f)
                if p:
                    return p
    except Exception:
        pass
    for fn in ('sourceFile', 'tempFile', 'pluginFile', 'localFile', 'targetFile', 'params', 'installParams'):
        try:
            if hasattr(obj, fn):
                f = getattr(obj, fn)
                if f and f is not obj:
                    p = self._extract_path_from_object(f)
                    if p:
                        return p
        except Exception:
            pass
    try:
        owner = getattr(obj, 'messageOwner', None)
        if owner is not None:
            acc = getattr(obj, 'currentAccount', 0)
            FL = find_class('org.telegram.messenger.FileLoader')
            if FL:
                inst = FL.getInstance(acc)
                p = inst.getPathToMessage(owner)
                if p:
                    ps = str(p.getAbsolutePath() if hasattr(p, 'getAbsolutePath') else p)
                    if ps and (ps.lower().endswith(('.plugin', '.eaf', '.elyx', '.zip')) or os.path.exists(ps)):
                        return ps
                doc = getattr(owner, 'media', None)
                if doc and hasattr(doc, 'document'):
                    p = inst.getPathToAttach(doc.document, True)
                    if p:
                        ps = str(p.getAbsolutePath() if hasattr(p, 'getAbsolutePath') else p)
                        if ps and (ps.lower().endswith(('.plugin', '.eaf', '.elyx', '.zip')) or os.path.exists(ps)):
                            return ps
                    p_any = inst.getPathToAttach(doc.document)
                    if p_any:
                        ps_any = str(p_any.getAbsolutePath() if hasattr(p_any, 'getAbsolutePath') else p_any)
                        if ps_any and os.path.exists(ps_any):
                            return ps_any
    except Exception:
        pass
    return None

def _resolve_full_msg_path(self, sheet, msg_obj=None):
    if msg_obj is not None:
        p = self._extract_path_from_object(msg_obj)
        if p and (os.path.exists(p) or str(p).lower().endswith(('.plugin', '.eaf', '.elyx', '.zip'))):
            return p
    if sheet:
        sid = get_sheet_id(sheet)
        if sid and sid in _install_sheet_ids:
            p = _install_sheet_ids[sid]
            if p and (os.path.exists(p) or str(p).lower().endswith(('.plugin', '.eaf', '.elyx', '.zip'))):
                return p
        p = self._extract_file_path_from_any(sheet, None)
        if p and (os.path.exists(p) or str(p).lower().endswith(('.plugin', '.eaf', '.elyx', '.zip'))):
            if sid:
                _install_sheet_ids[sid] = p
            return p
        for fn in ('params', 'messageObject', 'pluginInstallParams', 'installParams', 'file', 'pluginFile', 'mFile', 'plugin'):
            try:
                v = self._get_field_deep(sheet, fn) or getattr(sheet, fn, None)
                if v:
                    p = self._extract_path_from_object(v)
                    if p and (os.path.exists(p) or str(p).lower().endswith(('.plugin', '.eaf', '.elyx', '.zip'))):
                        if sid:
                            _install_sheet_ids[sid] = p
                        return p
            except Exception:
                pass
        try:
            cur = sheet.getClass()
            while cur and cur != find_class('java.lang.Object'):
                for f in cur.getDeclaredFields():
                    try:
                        f.setAccessible(True)
                        v = f.get(sheet)
                        if v:
                            p = self._extract_path_from_object(v)
                            if p and (os.path.exists(p) or str(p).lower().endswith(('.plugin', '.eaf', '.elyx', '.zip'))):
                                if sid:
                                    _install_sheet_ids[sid] = p
                                return p
                    except Exception:
                        pass
                cur = cur.getSuperclass()
        except Exception:
            pass
    return None
