import os
import re
import threading
import time
import ast
import json
from typing import List, Dict, Any, Tuple, Optional
from android_utils import run_on_ui_thread as _raw_run_on_ui
from hook_utils import find_class as _hook_find_class

_ACTIVE_GUARD_INSTANCE = None
_HOOK_LOCK = threading.local()
_CLASS_CACHE = {}
NATIVE_CACHE = 'pluginguard_native'

def find_class(class_name: str):
    if not class_name:
        return None
    cls = _CLASS_CACHE.get(class_name)
    if cls is not None:
        return cls
    cls = _hook_find_class(class_name)
    if cls is not None:
        _CLASS_CACHE[class_name] = cls
    return cls

def get_pg_instance():
    global _ACTIVE_GUARD_INSTANCE
    return _ACTIVE_GUARD_INSTANCE

def set_pg_instance(inst):
    global _ACTIVE_GUARD_INSTANCE
    _ACTIVE_GUARD_INSTANCE = inst

def post_ui(fn):
    if threading.current_thread() is threading.main_thread():
        fn()
    else:
        _raw_run_on_ui(fn)
run_on_ui_thread = post_ui

def _is_russian() -> bool:
    try:
        from org.telegram.messenger import LocaleController
        iso = LocaleController.getLocaleStringIso639()
        if iso:
            lower = str(iso).lower()
            if lower.startswith('ru') or lower.startswith('uk') or lower.startswith('be'):
                return True
            return False
    except Exception:
        pass
    try:
        from java.util import Locale
        loc = Locale.getDefault()
        if loc and loc.getLanguage():
            lower = str(loc.getLanguage()).lower()
            if lower.startswith('ru') or lower.startswith('uk') or lower.startswith('be'):
                return True
    except Exception:
        pass
    return False

_LOCALES_CACHE = {}
_VERDICTS_CACHE = {}

def _read_locale_json(filename: str) -> Dict[str, Any]:
    try:
        loc_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'locales')
        loc_path = os.path.join(loc_dir, filename)
        if os.path.exists(loc_path):
            with open(loc_path, 'r', encoding='utf-8') as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    return loaded
    except Exception:
        pass
    try:
        cur_file = os.path.abspath(__file__)
        if any((ext in cur_file for ext in ('.eaf', '.elyx', '.zip'))):
            parts = cur_file.replace(os.sep, '/').split('/')
            for i, part in enumerate(parts):
                if any((part.endswith(ext) for ext in ('.eaf', '.elyx', '.zip'))):
                    zip_path = '/'.join(parts[:i + 1])
                    import zipfile
                    with zipfile.ZipFile(zip_path, 'r') as z:
                        for entry in z.namelist():
                            if entry.endswith('/' + filename) or entry == filename:
                                loaded = json.loads(z.read(entry).decode('utf-8'))
                                if isinstance(loaded, dict):
                                    return loaded
                    break
    except Exception:
        pass
    return {}

def _load_locale_dict(lang: str) -> Dict[str, str]:
    if lang in _LOCALES_CACHE:
        return _LOCALES_CACHE[lang]
    data = _read_locale_json(f'strings_{lang}.json')
    _LOCALES_CACHE[lang] = data
    return data

def _load_verdicts_dict(lang: str) -> Dict[str, Any]:
    if lang in _VERDICTS_CACHE:
        return _VERDICTS_CACHE[lang]
    data = {}
    try:
        raw = load_asset_bytes(f'verdicts_{lang}.json')
        if raw:
            loaded = json.loads(raw.decode('utf-8'))
            if isinstance(loaded, dict):
                data = loaded
    except Exception:
        pass
    if not data:
        data = _read_locale_json(f'verdicts_{lang}.json')
    _VERDICTS_CACHE[lang] = data
    return data

def _get_local_string(key: str) -> Optional[str]:
    lang = 'ru' if _is_russian() else 'en'
    d = _load_locale_dict(lang)
    if key in d:
        return d[key]
    vd = _load_verdicts_dict(lang).get('ui', {})
    if key in vd:
        return vd[key]
    if lang != 'en':
        en_d = _load_locale_dict('en')
        if key in en_d:
            return en_d[key]
        en_vd = _load_verdicts_dict('en').get('ui', {})
        if key in en_vd:
            return en_vd[key]
    return None

def get_verdict_rule(rule: str) -> Optional[Tuple[str, str]]:
    if not rule:
        return None
    lang = 'ru' if _is_russian() else 'en'
    for l in ((lang, 'en') if lang != 'en' else ('en',)):
        r_entry = _load_verdicts_dict(l).get('rules', {}).get(rule)
        if isinstance(r_entry, dict) and 'title' in r_entry:
            return (str(r_entry.get('title', '')), str(r_entry.get('desc', '')))
    return None

def _tr(key: str, _en_legacy: Optional[str]=None, **kwargs) -> str:
    if _en_legacy is not None and not kwargs:
        return key if _is_russian() else _en_legacy
    val = None
    try:
        from elyx import strings as _elyx_strings
        cand = _elyx_strings.get(key)
        if isinstance(cand, str):
            val = cand
    except Exception:
        pass
    if val is None:
        val = _get_local_string(key)
    if val is not None:
        res = str(val)
        if kwargs:
            try:
                res = res.format(**kwargs)
            except Exception:
                pass
        return res
    if kwargs:
        try:
            return str(key).format(**kwargs)
        except Exception:
            pass
    return str(key)

def _ru_plural_form(n: int) -> str:
    if not _is_russian():
        return 'one' if abs(n) == 1 else 'many'
    n_abs = abs(n) % 100
    n1 = n_abs % 10
    if 11 <= n_abs <= 19:
        return 'many'
    if n1 == 1:
        return 'one'
    if 2 <= n1 <= 4:
        return 'few'
    return 'many'

def _plural_layers(n: int) -> str:
    return _tr(f'plural_layers_{_ru_plural_form(n)}', n=n)

def _plural_code_layers(n: int) -> str:
    return _tr(f'plural_code_layers_{_ru_plural_form(n)}', n=n)

def _plural_threats(n: int) -> str:
    return _tr(f'plural_threats_{_ru_plural_form(n)}', n=n)

def _format_rule_title(rule: str) -> str:
    lang = 'ru' if _is_russian() else 'en'
    for l in ((lang, 'en') if lang != 'en' else ('en',)):
        st = _load_verdicts_dict(l).get('short_titles', {}).get(rule)
        if st:
            return str(st)
    vr = get_verdict_rule(rule)
    if vr and vr[0]:
        return vr[0]
    if 'ReportUI' in globals() and rule in getattr(globals().get('ReportUI'), 'RULES', {}):
        return getattr(globals().get('ReportUI'), 'RULES', {})[rule][0 if _is_russian() else 1]
    return rule.replace('_', ' ').title()

def _beautify_code(raw: str) -> str:
    if not raw or not isinstance(raw, str):
        return raw if raw else ''
    stripped = raw.strip()
    if stripped.startswith('{') and stripped.endswith('}') or (stripped.startswith('[') and stripped.endswith(']')):
        try:
            import json
            return json.dumps(json.loads(stripped), indent=2, ensure_ascii=False)
        except Exception:
            pass
        try:
            import ast, json
            return json.dumps(ast.literal_eval(stripped), indent=2, ensure_ascii=False)
        except Exception:
            pass
    return raw
_premium_haptics_cached = None
_haptic_loop_stop = threading.Event()

def _vibrate(view=None, context=None, haptic_type='tap'):
    global _premium_haptics_cached
    try:
        if _premium_haptics_cached is None:
            ctx = context or (view.getContext() if view and hasattr(view, 'getContext') else None)
            if not ctx:
                return
            Build = find_class('android.os.Build')
            sdk_int = getattr(Build.VERSION, 'SDK_INT', 0) if Build and hasattr(Build, 'VERSION') else 0
            vib = None
            if sdk_int >= 31:
                try:
                    vm = ctx.getSystemService('vibrator_manager')
                    if vm and hasattr(vm, 'getDefaultVibrator'):
                        vib = vm.getDefaultVibrator()
                except Exception:
                    pass
            if not vib:
                vib = ctx.getSystemService('vibrator')
            if vib and hasattr(vib, 'hasVibrator') and vib.hasVibrator() and hasattr(vib, 'hasAmplitudeControl') and vib.hasAmplitudeControl():
                _premium_haptics_cached = True
            else:
                _premium_haptics_cached = False
        if not _premium_haptics_cached or not view or (not hasattr(view, 'performHapticFeedback')):
            return
        HapticFeedbackConstants = find_class('android.view.HapticFeedbackConstants')
        if not HapticFeedbackConstants:
            return
        if haptic_type == 'long':
            code = getattr(HapticFeedbackConstants, 'LONG_PRESS', 0)
        elif haptic_type == 'confirm':
            code = getattr(HapticFeedbackConstants, 'CONFIRM', 16) or getattr(HapticFeedbackConstants, 'KEYBOARD_TAP', 3)
        elif haptic_type == 'tick':
            code = getattr(HapticFeedbackConstants, 'CLOCK_TICK', 4)
        else:
            code = getattr(HapticFeedbackConstants, 'KEYBOARD_TAP', 3)
        flag = getattr(HapticFeedbackConstants, 'FLAG_IGNORE_GLOBAL_SETTING', 2)
        try:
            view.performHapticFeedback(code, flag)
        except Exception:
            view.performHapticFeedback(code)
    except Exception:
        pass
_vibrate_tap = _vibrate

def _get_vibrator(context=None):
    try:
        ctx = context
        if not ctx:
            try:
                AppLoader = find_class('org.telegram.messenger.ApplicationLoader')
                ctx = getattr(AppLoader, 'applicationContext', None)
            except Exception:
                pass
        Build = find_class('android.os.Build')
        sdk = getattr(Build.VERSION, 'SDK_INT', 0) if Build and hasattr(Build, 'VERSION') else 0
        vib = None
        if ctx:
            if sdk >= 31:
                try:
                    vm = ctx.getSystemService('vibrator_manager')
                    if vm and hasattr(vm, 'getDefaultVibrator'):
                        vib = vm.getDefaultVibrator()
                except Exception:
                    pass
            if not vib:
                try:
                    vib = ctx.getSystemService('vibrator')
                except Exception:
                    pass
        return (vib, sdk)
    except Exception:
        return (None, 0)

_SPRING_GAP = 0.04
_last_spring_play = -1.0
_SPRING_CLS = None

try:
    from java import jarray as _jarray
except Exception:
    _jarray = None

def _spring_cls():
    global _SPRING_CLS
    if _SPRING_CLS is not None:
        return _SPRING_CLS
    refs = {
        've': find_class('android.os.VibrationEffect'),
        'comp': find_class('android.os.VibrationEffect$Composition'),
        'va': find_class('android.os.VibrationAttributes'),
        'aa': find_class('android.media.AudioAttributes'),
        'aab': find_class('android.media.AudioAttributes$Builder'),
    }
    if refs['ve'] is not None:
        _SPRING_CLS = refs
    return refs

def _spring_attrs(sdk: int, refs: Dict[str, Any]):
    va = refs.get('va')
    if sdk >= 33 and va is not None:
        return va.createForUsage(va.USAGE_TOUCH)
    aa, aab = refs.get('aa'), refs.get('aab')
    if sdk >= 26 and aa is not None and aab is not None:
        return aab().setUsage(aa.USAGE_ASSISTANCE_SONIFICATION).build()
    return None

def _prims_ok(vib, *pids) -> bool:
    if not hasattr(vib, 'areAllPrimitivesSupported'):
        return False
    if _jarray is not None:
        try:
            return bool(vib.areAllPrimitivesSupported(_jarray('i')([int(p) for p in pids])))
        except Exception:
            pass
    return bool(vib.areAllPrimitivesSupported(*pids))

def _spring_throttled() -> bool:
    global _last_spring_play
    now = time.monotonic()
    if now - _last_spring_play < _SPRING_GAP:
        return True
    _last_spring_play = now
    return False

def _vibrate_spring(context=None, mode: int=1, strength: float=1.0, bounce: float=0.6, gap: int=0) -> bool:
    if mode == 0 or _spring_throttled():
        return False
    vib = None
    try:
        vib, sdk = _get_vibrator(context)
        if vib is None or not bool(vib.hasVibrator()):
            return False
        if mode == 2:
            strength = min(1.0, strength * 1.6 + 0.2)
            bounce = min(1.0, bounce * 1.6 + 0.2)
        sc_a = float(max(0.0, min(1.0, strength)))
        sc_b = float(max(0.0, min(1.0, bounce)))
        g_ms = int(max(0, gap))
        refs = _spring_cls()
        ve, comp = refs.get('ve'), refs.get('comp')
        attrs = _spring_attrs(sdk, refs)
        try:
            vib.cancel()
        except Exception:
            pass

        def _emit(eff):
            if attrs is not None:
                vib.vibrate(eff, attrs)
            else:
                vib.vibrate(eff)

        if sdk >= 31 and ve is not None and comp is not None and _prims_ok(vib, comp.PRIMITIVE_CLICK, comp.PRIMITIVE_THUD):
            ef = ve.startComposition()
            ef.addPrimitive(comp.PRIMITIVE_CLICK, sc_a)
            if sc_b > 0.0:
                ef.addPrimitive(comp.PRIMITIVE_THUD, sc_b, g_ms)
            _emit(ef.compose())
            return True
        if sdk >= 30 and ve is not None and comp is not None and _prims_ok(vib, comp.PRIMITIVE_CLICK, comp.PRIMITIVE_LOW_TICK):
            ef = ve.startComposition()
            ef.addPrimitive(comp.PRIMITIVE_CLICK, sc_a)
            if sc_b > 0.0:
                ef.addPrimitive(comp.PRIMITIVE_LOW_TICK, sc_b, g_ms)
            _emit(ef.compose())
            return True
        if sdk >= 30 and ve is not None and comp is not None and _prims_ok(vib, comp.PRIMITIVE_CLICK):
            _emit(ve.startComposition().addPrimitive(comp.PRIMITIVE_CLICK, sc_a).compose())
            return True
        if sdk >= 29 and ve is not None:
            _emit(ve.createPredefined(ve.EFFECT_HEAVY_CLICK))
            return True
        if sdk >= 26 and ve is not None:
            _emit(ve.createOneShot(20, getattr(ve, 'DEFAULT_AMPLITUDE', -1)))
            return True
        vib.vibrate(20)
        return True
    except Exception:
        return False
    finally:
        del vib

def _start_spring_waiting_haptic(context=None):
    pass

def _stop_spring_waiting_haptic(context=None):
    if context is None:
        return
    vib = None
    try:
        vib, _ = _get_vibrator(context)
        if vib is not None:
            vib.cancel()
    except Exception:
        pass
    finally:
        del vib

def load_asset_bytes(name: str) -> bytes:
    try:
        from elyx import assets
        a = assets.get(name) or assets[name]
        if hasattr(a, 'content_bytes'):
            return a.content_bytes()
        if hasattr(a, 'read_bytes'):
            return a.read_bytes()
        return bytes(a)
    except Exception:
        pass
    candidates = [os.path.join(os.path.dirname(__file__), '..', 'res', name), os.path.join(os.path.dirname(__file__), 'res', name), os.path.join(os.path.dirname(os.path.dirname(__file__)), 'res', name), os.path.join(os.path.abspath('pluginguard'), 'pgplugin', 'res', name)]
    for p in candidates:
        if os.path.exists(p):
            try:
                with open(p, 'rb') as f:
                    return f.read()
            except Exception:
                pass
    try:
        cur_file = os.path.abspath(__file__)
        if any((ext in cur_file for ext in ('.eaf', '.elyx', '.zip'))):
            parts = cur_file.replace(os.sep, '/').split('/')
            for i, part in enumerate(parts):
                if any((part.endswith(ext) for ext in ('.eaf', '.elyx', '.zip'))):
                    zip_path = '/'.join(parts[:i + 1])
                    import zipfile
                    with zipfile.ZipFile(zip_path, 'r') as z:
                        for entry in z.namelist():
                            if entry.endswith('/' + name) or entry == name:
                                return z.read(entry)
                    break
    except Exception:
        pass
    return b''
