import os
import math
import time
from typing import List, Dict, Any, Tuple, Optional
from android.view import View
from java import dynamic_proxy
from ui.bulletin import BulletinHelper
from client_utils import get_last_fragment
from ..compat.reflection import find_class, _get_field_deep
from ..core.model_store import DEFAULT_VECTOR_THRESHOLD
from ..methods import get_pg_instance, _tr, run_on_ui_thread, _vibrate, load_asset_bytes
from ..hooks.sheet_state import get_sheet_id as _get_sheet_id, _verified_guard_sheets

M3_SHAPE = {
    'none': 0,
    'xs': 4,
    'sm': 8,
    'md': 12,
    'lg': 16,
    'lg_inc': 20,
    'xl': 28,
    'xl_inc': 32,
    'full': 9999,
}

M3_TYPE = {
    'display_large': (57.0, True, -0.02),
    'display_medium': (45.0, True, -0.015),
    'display_small': (34.0, True, -0.015),
    'headline_large': (32.0, True, -0.01),
    'headline_medium': (26.0, True, -0.01),
    'headline_small': (22.0, True, -0.005),
    'title_large': (20.0, False, 0.0),
    'title_medium': (16.0, True, 0.01),
    'title_small': (14.0, True, 0.01),
    'body_large': (16.0, False, 0.02),
    'body_medium': (14.0, False, 0.015),
    'body_small': (12.0, False, 0.02),
    'label_large': (14.0, True, 0.01),
    'label_medium': (12.0, True, 0.03),
    'label_small': (11.0, True, 0.035),
}

def as_java_color(color: int) -> int:
    value = int(color) & 0xFFFFFFFF
    if value > 0x7FFFFFFF:
        value -= 0x100000000
    return value

def _paint_set_argb(paint: Any, color: int):
    c = int(color) & 0xFFFFFFFF
    paint.setARGB((c >> 24) & 255, (c >> 16) & 255, (c >> 8) & 255, c & 255)

def with_alpha(color: int, alpha: int) -> int:
    return ((int(alpha) & 255) << 24) | (int(color) & 0xFFFFFF)

def is_dark_color(color: int) -> bool:
    r = (color >> 16) & 255
    g = (color >> 8) & 255
    b = color & 255
    lum = 0.299 * r + 0.587 * g + 0.114 * b
    return lum < 128

def _srgb_to_lin(c: int) -> float:
    u = c / 255.0
    return u / 12.92 if u <= 0.04045 else ((u + 0.055) / 1.055) ** 2.4

def _lin_to_srgb(u: float) -> int:
    u = max(0.0, min(1.0, u))
    v = 12.92 * u if u <= 0.0031308 else 1.055 * (u ** (1.0 / 2.4)) - 0.055
    return max(0, min(255, int(round(v * 255.0))))

def _rgb_to_lab(color: int) -> Tuple[float, float, float]:
    r = _srgb_to_lin((color >> 16) & 255)
    g = _srgb_to_lin((color >> 8) & 255)
    b = _srgb_to_lin(color & 255)
    x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047
    y = (0.2126729 * r + 0.7151522 * g + 0.0721750 * b)
    z = (0.0193339 * r + 0.1191920 * g + 0.9503041 * b) / 1.08883
    f = lambda t: t ** (1.0 / 3.0) if t > 0.008856 else 7.787 * t + 16.0 / 116.0
    fx, fy, fz = f(x), f(y), f(z)
    return (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))

def _lab_to_rgb_raw(L: float, a: float, b: float) -> Tuple[float, float, float]:
    fy = (L + 16.0) / 116.0
    fx = a / 500.0 + fy
    fz = fy - b / 200.0
    finv = lambda t: t ** 3 if t ** 3 > 0.008856 else (t - 16.0 / 116.0) / 7.787
    x = 0.95047 * finv(fx)
    y = finv(fy)
    z = 1.08883 * finv(fz)
    r = 3.2404542 * x - 1.5371385 * y - 0.4985314 * z
    g = -0.9692660 * x + 1.8760108 * y + 0.0415560 * z
    bl = 0.0556434 * x - 0.2040259 * y + 1.0572252 * z
    return (r, g, bl)

def _lab_to_argb(L: float, a: float, b: float, alpha: int=255) -> int:
    lo, hi = 0.0, 1.0
    r0, g0, b0 = _lab_to_rgb_raw(L, a, b)
    if min(r0, g0, b0) < 0.0 or max(r0, g0, b0) > 1.0:
        for _ in range(10):
            mid = 0.5 * (lo + hi)
            rm, gm, bm = _lab_to_rgb_raw(L, a * mid, b * mid)
            if min(rm, gm, bm) >= 0.0 and max(rm, gm, bm) <= 1.0:
                lo = mid
            else:
                hi = mid
        r0, g0, b0 = _lab_to_rgb_raw(L, a * lo, b * lo)
    return ((alpha & 255) << 24) | (_lin_to_srgb(r0) << 16) | (_lin_to_srgb(g0) << 8) | _lin_to_srgb(b0)

def m3_tone_color(seed: int, tone: float, chroma_scale: float=1.0, hue_shift_deg: float=0.0, alpha: int=255) -> int:
    _, a, b = _rgb_to_lab(seed)
    a *= chroma_scale
    b *= chroma_scale
    if hue_shift_deg:
        rad = math.radians(hue_shift_deg)
        ca, sa = math.cos(rad), math.sin(rad)
        a, b = (a * ca - b * sa, a * sa + b * ca)
    return _lab_to_argb(max(0.0, min(100.0, float(tone))), a, b, alpha)

def m3_mix(c1: int, c2: int, t: float) -> int:
    t = max(0.0, min(1.0, float(t)))
    a = int(((c1 >> 24) & 255) * (1.0 - t) + ((c2 >> 24) & 255) * t)
    r = int(((c1 >> 16) & 255) * (1.0 - t) + ((c2 >> 16) & 255) * t)
    g = int(((c1 >> 8) & 255) * (1.0 - t) + ((c2 >> 8) & 255) * t)
    b = int((c1 & 255) * (1.0 - t) + (c2 & 255) * t)
    return ((a & 255) << 24) | ((r & 255) << 16) | ((g & 255) << 8) | (b & 255)

def m3_harmonize(color: int, seed: int, strength: float=0.25) -> int:
    if not color or not seed or strength <= 0.0:
        return color
    L1, a1, b1 = _rgb_to_lab(color)
    _, a2, b2 = _rgb_to_lab(seed)
    c1 = math.hypot(a1, b1)
    c2 = math.hypot(a2, b2)
    if c1 < 2.0 or c2 < 2.0:
        return color
    h1 = math.atan2(b1, a1)
    h2 = math.atan2(b2, a2)
    dh = math.atan2(math.sin(h2 - h1), math.cos(h2 - h1))
    nh = h1 + dh * min(0.45, max(0.0, float(strength)))
    return _lab_to_argb(L1, c1 * math.cos(nh), c1 * math.sin(nh), (color >> 24) & 255)

def _resolve_monet_info(context: Any, theme_cls: Any, resources_provider: Any=None) -> Dict[str, Any]:
    is_dark = _resolve_is_dark(theme_cls, resources_provider)
    is_monet = False
    try:
        if resources_provider is not None and hasattr(resources_provider, 'isMonet'):
            is_monet = bool(resources_provider.isMonet())
        elif theme_cls is not None and hasattr(theme_cls, 'isCurrentThemeMonet'):
            try:
                is_monet = bool(theme_cls.isCurrentThemeMonet(resources_provider)) if resources_provider is not None else bool(theme_cls.isCurrentThemeMonet())
            except Exception:
                is_monet = bool(theme_cls.isCurrentThemeMonet())
        if (not is_monet) and theme_cls is not None and hasattr(theme_cls, 'isCurrentAccentMonet'):
            is_monet = bool(theme_cls.isCurrentAccentMonet())
    except Exception:
        pass
    a1, a2, a3, n1 = 0, 0, 0, 0
    MonetUtils = find_class('com.exteragram.messenger.utils.ui.MonetUtils')
    if MonetUtils is not None:
        try:
            if hasattr(MonetUtils, 'isSupported') and bool(MonetUtils.isSupported()):
                t_a = '200' if is_dark else '600'
                a1 = int(MonetUtils.getColor(f'a1_{t_a}') or 0) & 0xFFFFFFFF
                a2 = int(MonetUtils.getColor(f'a2_{t_a}') or 0) & 0xFFFFFFFF
                a3 = int(MonetUtils.getColor(f'a3_{t_a}') or 0) & 0xFFFFFFFF
                n1 = int(MonetUtils.getColor('n2_800' if is_dark else 'n1_50') or 0) & 0xFFFFFFFF
                if a1 and (is_monet or theme_cls is None):
                    is_monet = True
        except Exception:
            pass
    if context is not None and (not a1 or not n1):
        try:
            BV = find_class('android.os.Build$VERSION')
            if BV and int(getattr(BV, 'SDK_INT', 0)) >= 31:
                res = context.getResources() if hasattr(context, 'getResources') else None
                if res:
                    def _sys_c(keys):
                        for k in keys:
                            rid = res.getIdentifier(k, 'color', 'android')
                            if rid:
                                c = int(context.getColor(rid)) & 0xFFFFFFFF
                                if c:
                                    return c
                        return 0
                    if not a1:
                        a1 = _sys_c(['system_accent1_200', 'system_accent1_300', 'system_accent1_600'] if is_dark else ['system_accent1_600', 'system_accent1_500'])
                    if not a2:
                        a2 = _sys_c(['system_accent2_200', 'system_accent2_600'] if is_dark else ['system_accent2_600'])
                    if not a3:
                        a3 = _sys_c(['system_accent3_200', 'system_accent3_600'] if is_dark else ['system_accent3_600'])
                    if not n1:
                        n1 = _sys_c(['system_neutral2_800', 'system_neutral1_800'] if is_dark else ['system_neutral1_50', 'system_neutral2_100'])
                    if a1 and (theme_cls is None or is_monet):
                        is_monet = True
        except Exception:
            pass
    if (not is_monet) and theme_cls is not None:
        th_name = ''
        try:
            at = theme_cls.getActiveTheme() if hasattr(theme_cls, 'getActiveTheme') else None
            th_name = str(getattr(at, 'name', '') or '').lower()
        except Exception:
            pass
        if 'monet' in th_name:
            is_monet = True
    th_accent = _resolve_theme_color(theme_cls, getattr(theme_cls, 'key_featuredStickers_addButton', None), 0, resources_provider)
    if not th_accent:
        th_accent = _resolve_theme_color(theme_cls, getattr(theme_cls, 'key_chats_actionBackground', None), 0, resources_provider)
    if is_monet and a1:
        pri = a1
    elif th_accent:
        pri = th_accent
    elif a1:
        pri = a1
    else:
        pri = 0xFF7AD7C6 if is_dark else 0xFF6750A4
    return {
        'is_monet': bool(is_monet),
        'primary': pri,
        'secondary': a2 if is_monet and a2 else 0,
        'tertiary': a3 if is_monet and a3 else 0,
        'neutral': n1 if is_monet and n1 else (pri if is_monet else 0),
    }

def _m3_quartet(seed: int, is_dark: bool, dark_exact: Optional[Tuple[int, int, int, int]]=None, light_exact: Optional[Tuple[int, int, int, int]]=None) -> Tuple[int, int, int, int]:
    if is_dark and dark_exact:
        return dark_exact
    if (not is_dark) and light_exact:
        return light_exact
    if is_dark:
        return (
            m3_tone_color(seed, 80.0, 0.88),
            m3_tone_color(seed, 20.0, 0.90),
            m3_tone_color(seed, 30.0, 0.85),
            m3_tone_color(seed, 90.0, 0.90),
        )
    return (
        m3_tone_color(seed, 40.0, 1.0),
        m3_tone_color(seed, 100.0, 0.0),
        m3_tone_color(seed, 90.0, 0.82),
        m3_tone_color(seed, 10.0, 0.95),
    )

def build_m3_palette(theme_cls: Any, context: Any=None, resources_provider: Any=None) -> Dict[str, Any]:
    is_dark = _resolve_is_dark(theme_cls, resources_provider)
    base_bg = _resolve_theme_color(theme_cls, getattr(theme_cls, 'key_dialogBackground', None), 0xFF141218 if is_dark else 0xFFF7F2FA, resources_provider)
    monet = _resolve_monet_info(context, theme_cls, resources_provider)
    is_monet = monet['is_monet']
    pri_seed = monet['primary']
    surf_seed = monet['neutral'] if (is_monet and monet['neutral']) else base_bg
    chroma_mul = 0.65 if is_monet else 0.35
    base_L, _, _ = _rgb_to_lab(base_bg)
    if is_dark:
        amoled = base_L <= 4.0
        surface = base_bg
        s_lowest = m3_tone_color(surf_seed, 4.0, 0.45 if is_monet else 0.3) if amoled else m3_tone_color(surf_seed, max(2.0, base_L - 4.0), 0.7)
        s_low = m3_tone_color(surf_seed, 8.5, 0.55 if is_monet else chroma_mul) if amoled else m3_tone_color(surf_seed, max(8.0, min(12.0, base_L + 3.0)), 0.85)
        s_def = m3_tone_color(surf_seed, 12.8 if amoled else 13.8, 0.65 if is_monet else 0.55)
        s_high = m3_tone_color(surf_seed, 17.5 if amoled else 18.5, 0.72 if is_monet else 0.65)
        s_highest = m3_tone_color(surf_seed, 22.5 if amoled else 23.5, 0.80 if is_monet else 0.75)
        on_surf = m3_tone_color(surf_seed, 90.0, 0.25) if is_monet else 0xFFE6E0E9
        on_surf_var = m3_tone_color(surf_seed, 74.0, 0.30) if is_monet else 0xFFCAC4D0
        outline = m3_tone_color(surf_seed, 58.0, 0.30) if is_monet else 0xFF938F99
        outline_var = m3_tone_color(surf_seed, 30.0, 0.35) if is_monet else 0xFF49454F
    else:
        surface = base_bg
        s_lowest = m3_tone_color(surf_seed, 100.0, 0.0)
        s_low = m3_tone_color(surf_seed, 96.0, 0.8)
        s_def = m3_tone_color(surf_seed, 93.5, 0.9)
        s_high = m3_tone_color(surf_seed, 91.0, 0.95)
        s_highest = m3_tone_color(surf_seed, 88.0, 1.0)
        on_surf = m3_tone_color(surf_seed, 12.0, 0.30) if is_monet else 0xFF1D1B20
        on_surf_var = m3_tone_color(surf_seed, 32.0, 0.30) if is_monet else 0xFF49454F
        outline = m3_tone_color(surf_seed, 48.0, 0.25) if is_monet else 0xFF79747E
        outline_var = m3_tone_color(surf_seed, 80.0, 0.30) if is_monet else 0xFFCAC4D0
    on_surf = _resolve_theme_color(theme_cls, getattr(theme_cls, 'key_dialogTextBlack', None), on_surf, resources_provider)
    on_surf_var = _resolve_theme_color(theme_cls, getattr(theme_cls, 'key_dialogTextGray2', None), on_surf_var, resources_provider)
    p, on_p, p_c, on_p_c = _m3_quartet(pri_seed, is_dark)
    sec_seed = monet['secondary'] if monet['secondary'] else m3_tone_color(pri_seed, 50.0, 0.32)
    s, on_s, s_c, on_s_c = _m3_quartet(sec_seed, is_dark)
    ter_seed = monet['tertiary'] if monet['tertiary'] else m3_tone_color(pri_seed, 55.0, 0.72, hue_shift_deg=60.0)
    t, on_t, t_c, on_t_c = _m3_quartet(ter_seed, is_dark)
    err_seed = m3_harmonize(0xFFB3261E, pri_seed, 0.20) if is_monet else 0xFFB3261E
    suc_seed = m3_harmonize(0xFF006B5E, pri_seed, 0.22) if is_monet else 0xFF006B5E
    wrn_seed = m3_harmonize(0xFF994700, pri_seed, 0.20) if is_monet else 0xFF994700
    inf_seed = m3_harmonize(0xFF375BA9, pri_seed, 0.22) if is_monet else 0xFF375BA9
    err, on_err, err_c, on_err_c = _m3_quartet(
        err_seed, is_dark,
        dark_exact=None if is_monet else (0xFFF2B8B5, 0xFF601410, 0xFF8C1D18, 0xFFF9DEDC),
        light_exact=None if is_monet else (0xFFB3261E, 0xFFFFFFFF, 0xFFF9DEDC, 0xFF410E0B),
    )
    suc, on_suc, suc_c, on_suc_c = _m3_quartet(
        suc_seed, is_dark,
        dark_exact=None if is_monet else (0xFF7AD7C6, 0xFF003730, 0xFF005046, 0xFF98F4E2),
        light_exact=None if is_monet else (0xFF006B5E, 0xFFFFFFFF, 0xFFB2F1E1, 0xFF00201B),
    )
    wrn, on_wrn, wrn_c, on_wrn_c = _m3_quartet(
        wrn_seed, is_dark,
        dark_exact=None if is_monet else (0xFFFFB870, 0xFF4A2100, 0xFF693300, 0xFFFFDCBE),
        light_exact=None if is_monet else (0xFF994700, 0xFFFFFFFF, 0xFFFFDCBE, 0xFF321300),
    )
    inf, on_inf, inf_c, on_inf_c = _m3_quartet(
        inf_seed, is_dark,
        dark_exact=None if is_monet else (0xFFB1C5FF, 0xFF002C70, 0xFF1B438F, 0xFFD9E2FF),
        light_exact=None if is_monet else (0xFF375BA9, 0xFFFFFFFF, 0xFFD9E2FF, 0xFF001945),
    )
    return {
        'is_dark': is_dark,
        'is_monet': is_monet,
        'surface': surface,
        'surface_lowest': s_lowest,
        'surface_low': s_low,
        'surface_container': s_def,
        'surface_high': s_high,
        'surface_highest': s_highest,
        'on_surface': on_surf,
        'on_surface_variant': on_surf_var,
        'outline': outline,
        'outline_variant': outline_var,
        'primary': p, 'on_primary': on_p, 'primary_container': p_c, 'on_primary_container': on_p_c,
        'secondary': s, 'on_secondary': on_s, 'secondary_container': s_c, 'on_secondary_container': on_s_c,
        'tertiary': t, 'on_tertiary': on_t, 'tertiary_container': t_c, 'on_tertiary_container': on_t_c,
        'error': err, 'on_error': on_err, 'error_container': err_c, 'on_error_container': on_err_c,
        'success': suc, 'on_success': on_suc, 'success_container': suc_c, 'on_success_container': on_suc_c,
        'warning': wrn, 'on_warning': on_wrn, 'warning_container': wrn_c, 'on_warning_container': on_wrn_c,
        'info': inf, 'on_info': on_inf, 'info_container': inf_c, 'on_info_container': on_inf_c,
    }

_M3_CLS = {}
_CSL_CACHE = {}
_TF_CACHE = {}
_CF_CACHE = {}

def _m3_cls(name: str):
    c = _M3_CLS.get(name)
    if c is None:
        c = find_class(name)
        if c is not None:
            _M3_CLS[name] = c
    return c

def apply_m3_type(tv: Any, role: str, color: int, util_cls: Any=None, tabular: bool=False):
    if tv is None:
        return
    TypedValue = _m3_cls('android.util.TypedValue')
    Typeface = _m3_cls('android.graphics.Typeface')
    sp_sz, is_med, track = M3_TYPE.get(role, (14.0, False, 0.015))
    try:
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP if TypedValue else 2, float(sp_sz))
    except Exception:
        pass
    _set_text_color(None, tv, color)
    try:
        if is_med:
            tf = _TF_CACHE.get('rmed')
            if tf is None and util_cls:
                tf = util_cls.getTypeface('fonts/rmedium.ttf') if hasattr(util_cls, 'getTypeface') else (util_cls.bold() if hasattr(util_cls, 'bold') else None)
                if tf is not None:
                    _TF_CACHE['rmed'] = tf
            if tf is not None:
                tv.setTypeface(tf)
        elif Typeface:
            tv.setTypeface(Typeface.DEFAULT)
    except Exception:
        pass
    try:
        tv.setLetterSpacing(float(track))
    except Exception:
        pass
    if tabular:
        try:
            tv.setFontFeatureSettings('tnum')
        except Exception:
            pass

def segmented_radii_px(idx: int, total: int, util_cls: Any, outer_dp: int=16, inner_dp: int=4) -> List[float]:
    dp_o = float(util_cls.dp(outer_dp)) if util_cls else float(outer_dp * 3)
    dp_i = float(util_cls.dp(inner_dp)) if util_cls else float(inner_dp * 3)
    tl = tr = br = bl = dp_i
    if total <= 1:
        tl = tr = br = bl = dp_o
    elif idx == 0:
        tl = tr = dp_o
    elif idx == total - 1:
        br = bl = dp_o
    return [tl, tl, tr, tr, br, br, bl, bl]

_COLOROS_CACHE = [None]

def is_china_bullshit() -> bool:
    cached = _COLOROS_CACHE[0]
    if cached is not None:
        return cached
    res = False
    try:
        Build = find_class('android.os.Build')
        if Build is not None:
            mfg = str(getattr(Build, 'MANUFACTURER', '') or '').lower()
            brd = str(getattr(Build, 'BRAND', '') or '').lower()
            res = mfg in ('realme', 'oppo', 'oneplus') or brd in ('realme', 'oppo', 'oneplus')
    except Exception:
        res = False
    _COLOROS_CACHE[0] = res
    return res

def _wrap_m3_ripple(content, bg_color: int, radii_px: List[float], ripple_color: int, stroke_px: int=0, stroke_color: int=0):
    if ripple_color == 0:
        return content
    GradientDrawable = _m3_cls('android.graphics.drawable.GradientDrawable')
    if not is_china_bullshit():
        RippleDrawable = _m3_cls('android.graphics.drawable.RippleDrawable')
        ColorStateList = _m3_cls('android.content.res.ColorStateList')
        if RippleDrawable and ColorStateList and GradientDrawable:
            rc = as_java_color(ripple_color)
            csl = _CSL_CACHE.get(rc)
            if csl is None:
                csl = ColorStateList.valueOf(rc)
                if len(_CSL_CACHE) < 64:
                    _CSL_CACHE[rc] = csl
            mask = GradientDrawable()
            mask.setCornerRadii(radii_px)
            mask.setColor(-1)
            return RippleDrawable(csl, content, mask)
    StateListDrawable = _m3_cls('android.graphics.drawable.StateListDrawable')
    if StateListDrawable and GradientDrawable:
        pressed = GradientDrawable()
        pressed.setCornerRadii(radii_px)
        pressed.setColor(as_java_color(m3_mix(bg_color, ripple_color, 0.25)))
        if stroke_px > 0 and stroke_color != 0:
            pressed.setStroke(int(stroke_px), as_java_color(stroke_color))
        sld = StateListDrawable()
        sld.addState([16842919], pressed)
        sld.addState([], content)
        return sld
    return content

def make_m3_surface_drawable(bg_color: int, radii_px: List[float], ripple_color: int=0, stroke_px: int=0, stroke_color: int=0):
    GradientDrawable = _m3_cls('android.graphics.drawable.GradientDrawable')
    if not GradientDrawable:
        return None
    try:
        content = GradientDrawable()
        content.setCornerRadii(radii_px)
        content.setColor(as_java_color(bg_color))
        if stroke_px > 0 and stroke_color != 0:
            content.setStroke(int(stroke_px), as_java_color(stroke_color))
        return _wrap_m3_ripple(content, bg_color, radii_px, ripple_color, stroke_px, stroke_color)
    except Exception:
        return None

def make_m3_scrim_drawable(colors: List[int]):
    GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
    Orientation = find_class('android.graphics.drawable.GradientDrawable$Orientation')
    if not GradientDrawable or not colors:
        return None
    j_cols = [as_java_color(c) for c in colors]
    try:
        top_bottom = getattr(Orientation, 'TOP_BOTTOM', None) if Orientation else None
        if top_bottom is not None:
            return GradientDrawable(top_bottom, j_cols)
    except Exception:
        pass
    try:
        gd = GradientDrawable()
        gd.setColor(j_cols[-1])
        return gd
    except Exception:
        return None

def attach_m3_spring(view: Any, gd: Any=None, rest_dp: Any=24, press_dp: Any=10, util_cls: Any=None):
    if view is None:
        return
    try:
        OvershootInterpolator = find_class('android.view.animation.OvershootInterpolator')
        PathInterpolator = find_class('android.view.animation.PathInterpolator')
        ValueAnimator = find_class('android.animation.ValueAnimator')
        AUList = find_class('android.animation.ValueAnimator$AnimatorUpdateListener')
        rel_interp = OvershootInterpolator(1.6) if OvershootInterpolator else None
        prs_interp = PathInterpolator(0.2, 0.0, 0.0, 1.0) if PathInterpolator else None
        scale_dp = (lambda x: float(util_cls.dp(x))) if util_cls else (lambda x: float(x * 3))
        if isinstance(rest_dp, (list, tuple)) and len(rest_dp) == 8:
            r_rest = [float(x) for x in rest_dp]
        else:
            rv = scale_dp(rest_dp)
            r_rest = [rv] * 8
        if isinstance(press_dp, (list, tuple)) and len(press_dp) == 8:
            r_press = [float(x) for x in press_dp]
        else:
            pv = scale_dp(press_dp)
            r_press = [pv] * 8
        cur_rad = [list(r_rest)]
        rad_anim = [None]

        def _anim_rad(target_l: List[float], dur: int, interp):
            if gd is None or not ValueAnimator or not AUList:
                return
            if all((abs(a - b) < 0.5 for a, b in zip(cur_rad[0], target_l))):
                return
            try:
                if rad_anim[0]:
                    rad_anim[0].cancel()
            except Exception:
                pass
            start_l = list(cur_rad[0])
            a = ValueAnimator.ofFloat([0.0, 1.0])
            a.setDuration(int(dur))
            if interp:
                a.setInterpolator(interp)

            class RadU(dynamic_proxy(AUList)):

                def onAnimationUpdate(self_r, anim_v):
                    try:
                        f = float(anim_v.getAnimatedValue())
                        nl = [s + (t - s) * f for s, t in zip(start_l, target_l)]
                        cur_rad[0] = nl
                        gd.setCornerRadii(nl)
                        view.invalidateOutline()
                    except Exception:
                        pass
                    finally:
                        del anim_v

            a.addUpdateListener(RadU())
            rad_anim[0] = a
            a.start()

        OnTouchListener = find_class('android.view.View$OnTouchListener')
        if not OnTouchListener:
            return

        class SpringTouch(dynamic_proxy(OnTouchListener)):

            def onTouch(self_s, v, ev):
                try:
                    act = ev.getActionMasked() if hasattr(ev, 'getActionMasked') else ev.getAction()
                    if act == 0:
                        if hasattr(v, 'animate'):
                            va = v.animate().scaleX(0.96).scaleY(0.96).setDuration(140)
                            if prs_interp:
                                va.setInterpolator(prs_interp)
                            va.start()
                        _anim_rad(r_press, 160, prs_interp)
                    elif act in (1, 3):
                        if hasattr(v, 'animate'):
                            va = v.animate().scaleX(1.0).scaleY(1.0).setDuration(280)
                            if rel_interp:
                                va.setInterpolator(rel_interp)
                            va.start()
                        _anim_rad(r_rest, 320, rel_interp)
                except Exception:
                    pass
                finally:
                    del v, ev
                return False

        view.setOnTouchListener(SpringTouch())
    except Exception:
        pass

def create_m3_wavy_progress(context: Any, util_cls: Any, ratio: float, active_col: int, track_col: int, score_tv: Any=None, target_score: int=0, score_formatter: Any=None):
    FrameLayout = find_class('android.widget.FrameLayout')
    ImageView = find_class('android.widget.ImageView')
    GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
    Gravity = find_class('android.view.Gravity')
    ViewCls = find_class('android.view.View')
    if not FrameLayout or not ViewCls:
        return None
    dp = (lambda x: max(1, int(util_cls.dp(x)))) if util_cls else (lambda x: max(1, int(x * 3)))
    bar_h_px = dp(10)
    stroke_px = float(max(dp(3.5), 3))
    gap_px = dp(5) + int(round(stroke_px))
    stop_d_px = dp(4)
    stop_pad_px = dp(2)
    ratio = max(0.0, min(1.0, float(ratio)))

    root = FrameLayout(context)
    track_view = ViewCls(context)
    track_bg = GradientDrawable()
    track_bg.setColor(as_java_color(track_col))
    track_bg.setCornerRadius(float(stroke_px * 0.5))
    track_view.setBackground(track_bg)
    track_lp = FrameLayout.LayoutParams(0, int(round(stroke_px)))
    track_lp.gravity = Gravity.LEFT | Gravity.CENTER_VERTICAL
    root.addView(track_view, track_lp)

    stop_dot = ViewCls(context)
    stop_bg = GradientDrawable()
    stop_bg.setShape(GradientDrawable.OVAL)
    stop_bg.setColor(as_java_color(active_col))
    stop_dot.setBackground(stop_bg)
    stop_lp = FrameLayout.LayoutParams(stop_d_px, stop_d_px)
    stop_lp.gravity = Gravity.RIGHT | Gravity.CENTER_VERTICAL
    stop_lp.rightMargin = stop_pad_px
    stop_dot.setVisibility(ViewCls.VISIBLE if ratio < 0.99 else ViewCls.GONE)
    root.addView(stop_dot, stop_lp)

    active_clip = FrameLayout(context)
    active_clip.setClipChildren(True)
    active_clip.setClipToPadding(True)
    clip_lp = FrameLayout.LayoutParams(0, bar_h_px)
    clip_lp.gravity = Gravity.LEFT | Gravity.CENTER_VERTICAL
    root.addView(active_clip, clip_lp)

    wave_img = ImageView(context)
    img_lp = FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, bar_h_px)
    img_lp.gravity = Gravity.LEFT | Gravity.CENTER_VERTICAL
    active_clip.addView(wave_img, img_lp)

    wl_px = max(12, int(dp(34)))

    def _draw_wave_bitmap(w_px: int):
        Bitmap = find_class('android.graphics.Bitmap')
        BitmapConfig = find_class('android.graphics.Bitmap$Config')
        Canvas = find_class('android.graphics.Canvas')
        BitmapDrawable = find_class('android.graphics.drawable.BitmapDrawable')
        Paint = find_class('android.graphics.Paint')
        Path = find_class('android.graphics.Path')
        if not Bitmap or not Canvas or not BitmapDrawable or not Paint or not Path or w_px <= 0:
            return None
        cfg = getattr(BitmapConfig, 'ARGB_8888', None)
        if not cfg:
            return None
        bmp = Bitmap.createBitmap(w_px, bar_h_px, cfg)
        cvs = Canvas(bmp)
        pt = Paint(Paint.ANTI_ALIAS_FLAG)
        pt.setStyle(Paint.Style.STROKE)
        pt.setStrokeWidth(stroke_px)
        pt.setStrokeCap(Paint.Cap.ROUND)
        pt.setStrokeJoin(Paint.Join.ROUND)
        _paint_set_argb(pt, active_col)
        amp = float(dp(2.2))
        wl = float(wl_px)
        mid_y = bar_h_px * 0.5
        x0 = 0.0
        x1 = float(w_px)
        pth = Path()
        step_x = max(2.0, wl / 18.0)
        x = x0
        first = True
        while x < x1:
            sv = math.sin(2.0 * math.pi * x / wl)
            y = mid_y + amp * ((1.0 if sv >= 0 else -1.0) * (abs(sv) ** 0.8))
            if first:
                pth.moveTo(float(x), float(y))
                first = False
            else:
                pth.lineTo(float(x), float(y))
            x += step_x
        sv_end = math.sin(2.0 * math.pi * x1 / wl)
        y_end = mid_y + amp * ((1.0 if sv_end >= 0 else -1.0) * (abs(sv_end) ** 0.8))
        if first:
            pth.moveTo(float(x0), float(mid_y))
        pth.lineTo(float(x1), float(y_end))
        cvs.drawPath(pth, pt)
        res = context.getResources() if hasattr(context, 'getResources') else None
        drw = BitmapDrawable(res, bmp) if res else BitmapDrawable(bmp)
        drw.setBounds(0, 0, w_px, bar_h_px)
        return drw

    def _layout_at(cur_w: int, total_w: int):
        cw = max(0, min(total_w, cur_w))
        alp = active_clip.getLayoutParams()
        if alp:
            alp.width = cw
            active_clip.setLayoutParams(alp)
        t_start = min(total_w, cw + (gap_px if cw > 0 else 0))
        t_w = max(0, total_w - t_start)
        tlp = track_view.getLayoutParams()
        if tlp:
            tlp.leftMargin = t_start
            tlp.width = t_w
            track_view.setLayoutParams(tlp)

    try:
        OLCL = find_class('android.view.View$OnLayoutChangeListener')
        OACL = find_class('android.view.View$OnAttachStateChangeListener')
        ValueAnimator = find_class('android.animation.ValueAnimator')
        ObjectAnimator = find_class('android.animation.ObjectAnimator')
        OvershootInterpolator = find_class('android.view.animation.OvershootInterpolator')
        PathInterpolator = find_class('android.view.animation.PathInterpolator')
        LinearInterpolator = find_class('android.view.animation.LinearInterpolator')
        AUL = find_class('android.animation.ValueAnimator$AnimatorUpdateListener')
        anims_ref = [None, None]
        if OACL and hasattr(root, 'addOnAttachStateChangeListener'):
            try:

                class WaveAttach(dynamic_proxy(OACL)):

                    def onViewAttachedToWindow(self_at, v):
                        pass

                    def onViewDetachedFromWindow(self_at, v):
                        try:
                            for idx_a in (0, 1):
                                if anims_ref[idx_a] is not None:
                                    anims_ref[idx_a].cancel()
                                    anims_ref[idx_a] = None
                        except Exception:
                            pass
                        finally:
                            del v

                root.addOnAttachStateChangeListener(WaveAttach())
            except Exception:
                pass
        if OLCL:
            started = [False]

            class WaveLay(dynamic_proxy(OLCL)):

                def onLayoutChange(self_l, v, left, top, right, bottom, ol, ot, orr, ob):
                    try:
                        total_w = int(right - left)
                        if total_w <= 0 or started[0]:
                            return
                        started[0] = True
                        target_w = max(0, int(round(total_w * ratio)))
                        wave_w = max(int(stroke_px * 2), target_w)
                        bmp_w = wave_w + wl_px
                        bmp_drw = _draw_wave_bitmap(bmp_w)
                        if bmp_drw:
                            ilp = wave_img.getLayoutParams()
                            if ilp:
                                ilp.width = bmp_w
                                wave_img.setLayoutParams(ilp)
                            if hasattr(ImageView, 'ScaleType'):
                                try:
                                    wave_img.setScaleType(ImageView.ScaleType.FIT_XY)
                                except Exception:
                                    pass
                            wave_img.setImageDrawable(bmp_drw)
                        else:
                            flat = GradientDrawable()
                            flat.setColor(as_java_color(active_col))
                            flat.setCornerRadius(float(stroke_px * 0.5))
                            wave_img.setImageDrawable(flat)
                        if bmp_drw and ObjectAnimator and ValueAnimator and target_w > 0:
                            try:
                                prop = getattr(ViewCls, 'TRANSLATION_X', 'translationX')
                                fa = ObjectAnimator.ofFloat(wave_img, prop, [-float(wl_px), 0.0])
                                fa.setDuration(1350)
                                fa.setRepeatCount(int(getattr(ValueAnimator, 'INFINITE', -1)))
                                fa.setRepeatMode(int(getattr(ValueAnimator, 'RESTART', 1)))
                                if LinearInterpolator:
                                    fa.setInterpolator(LinearInterpolator())
                                fa.start()
                                anims_ref[0] = fa
                            except Exception:
                                pass
                        if ValueAnimator and AUL and target_w > 0:
                            if score_tv is not None:
                                score_tv.setText(score_formatter(0) if score_formatter else '0')
                            anim = ValueAnimator.ofFloat([0.0, 1.0])
                            anim.setDuration(1450)
                            anim.setStartDelay(200)
                            if OvershootInterpolator:
                                anim.setInterpolator(OvershootInterpolator(1.25))
                            elif PathInterpolator:
                                anim.setInterpolator(PathInterpolator(0.22, 1.28, 0.36, 1.0))

                            class WaveAnim(dynamic_proxy(AUL)):

                                def onAnimationUpdate(self_a, a_obj):
                                    try:
                                        f = float(a_obj.getAnimatedValue())
                                        _layout_at(int(round(target_w * f)), total_w)
                                        if score_tv is not None:
                                            fc = min(1.0, max(0.0, f))
                                            val = max(0, min(100, int(round(target_score * fc))))
                                            score_tv.setText(score_formatter(val) if score_formatter else str(val))
                                    except Exception:
                                        pass
                                    finally:
                                        del a_obj

                            anim.addUpdateListener(WaveAnim())
                            anims_ref[1] = anim
                            anim.start()
                        else:
                            _layout_at(target_w, total_w)
                            if score_tv is not None:
                                score_tv.setText(score_formatter(target_score) if score_formatter else str(target_score))
                    except Exception:
                        pass
                    finally:
                        del v

            root.addOnLayoutChangeListener(WaveLay())
    except Exception:
        _layout_at(0, 100)
    return root

def _compute_ml_profile(ai_stats: Dict[str, Any], reports: List[Dict[str, Any]], has_static_danger: bool=False) -> Dict[str, Any]:
    ai = ai_stats if isinstance(ai_stats, dict) else {}
    reps = reports or ()
    avg_sim = float(ai.get('avg_similarity', 0.0) or 0.0)
    min_sim = float(ai.get('min_similarity', 0.0) or 0.0)
    max_sim = float(ai.get('max_similarity', 0.0) or 0.0)
    mal_sim = float(ai.get('max_malware_similarity', 0.0) or 0.0)
    threshold = float(ai.get('threshold') or DEFAULT_VECTOR_THRESHOLD)
    chunks = int(ai.get('scanned_chunks', 0) or 0)
    ent = float(ai.get('entropy', 0.0) or 0.0)
    ent_v = str(ai.get('entropy_verdict', 'NORMAL') or 'NORMAL').upper()
    layers = int(ai.get('obfuscation_layers', 0) or 0)
    v4_v = str(ai.get('v4_verdict', '') or '').upper()
    has_mal_sig = any((r.get('rule') == 'KNOWN_MALWARE_SIGNATURE_MATCH' for r in reps))
    has_susp_sig = any((r.get('rule') == 'SUSPICIOUS_SIGNATURE_MATCH' for r in reps))
    out_cnt = sum((1 for r in reps if r.get('rule') in ('SEMANTIC_ANOMALY_OUTLIER', 'SUSPICIOUS_SIGNATURE_MATCH', 'KNOWN_MALWARE_SIGNATURE_MATCH')))

    if chunks <= 0 and avg_sim <= 0.0:
        pct_sem = 28 if has_static_danger else 72
    else:
        sim_comb = 0.6 * avg_sim + 0.4 * max_sim
        if sim_comb >= threshold:
            pct_sem = int(round(72.0 + 28.0 * min(1.0, (sim_comb - threshold) / max(0.08, 1.0 - threshold))))
        else:
            pct_sem = int(round(max(10.0, min(71.0, 72.0 * ((max(0.0, sim_comb) / max(0.1, threshold)) ** 1.35)))))

    if v4_v == 'MALICIOUS' or has_mal_sig:
        pct_mal = int(round(max(6.0, min(22.0, (1.0 - mal_sim) * 100.0))))
    elif v4_v == 'ANOMALY' or has_susp_sig:
        pct_mal = int(round(max(26.0, min(58.0, (1.0 - max(mal_sim, 0.45)) * 100.0))))
    elif v4_v == 'CLEAN':
        pct_mal = int(round(max(76.0, min(98.0, 98.0 - max(0.0, mal_sim - 0.35) * 76.0))))
        if has_static_danger:
            pct_mal = min(pct_mal, 42)
    else:
        pct_mal = int(round(max(20.0, min(98.0, 98.0 - max(0.0, mal_sim - 0.35) * 95.0))))
        if has_static_danger:
            pct_mal = min(pct_mal, 42)

    raw_read = 98.0 - max(0.0, ent - 4.2) * 20.0 - layers * 18.0
    if ent_v == 'HIGH':
        raw_read = min(raw_read, 46.0)
    pct_read = int(round(max(10.0, min(98.0, raw_read))))

    if chunks <= 1:
        pct_con = 25 if out_cnt else (48 if has_static_danger else 86)
    else:
        gap_avg = max(0.0, avg_sim - min_sim)
        ratio_ma = min_sim / max(0.25, avg_sim)
        raw_c = 100.0 * (0.45 * (1.0 - min(1.0, max(0.0, gap_avg - 0.10) * 1.45)) + 0.55 * min(1.0, ratio_ma / 0.68)) - out_cnt * 14.0
        pct_con = int(round(max(10.0, min(98.0, raw_c))))

    if v4_v == 'MALICIOUS' or has_mal_sig or (has_static_danger and pct_mal < 30):
        role = 'error'
        badge = _tr('ui_malware')
    elif v4_v == 'ANOMALY' or has_susp_sig or has_static_danger or out_cnt > 0 or ent_v == 'HIGH' or layers > 0 or (v4_v != 'CLEAN' and min(pct_sem, pct_mal, pct_con) < 55) or min(pct_sem, pct_mal, pct_con) < 40:
        role = 'warning'
        badge = _tr('ui_anomaly')
    else:
        role = 'success'
        badge = _tr('ui_clean')

    axes = [
        {
            'short': _tr('ui_semantics'),
            'label': _tr('ui_clean_plugin_similarity'),
            'pct': pct_sem,
        },
        {
            'short': _tr('ui_safety'),
            'label': _tr('ui_pattern_safety'),
            'pct': pct_mal,
        },
        {
            'short': _tr('ui_clarity'),
            'label': _tr('ui_code_clarity_no_obfuscation'),
            'pct': pct_read,
        },
        {
            'short': _tr('ui_consistency'),
            'label': _tr('ui_function_consistency'),
            'pct': pct_con,
        },
    ]
    return {'role': role, 'badge': badge, 'axes': axes, 'chunks': chunks}

def create_m3_model_radar_card(context: Any, util_cls: Any, pal: Dict[str, Any], ai_stats: Dict[str, Any], reports: List[Dict[str, Any]], m_ver: str, verdict_desc: str, tech_text: List[str], has_static_danger: bool=False, icon_fn: Any=None):
    LinearLayoutClass = find_class('android.widget.LinearLayout')
    FrameLayout = find_class('android.widget.FrameLayout')
    TextView = find_class('android.widget.TextView')
    ImageView = find_class('android.widget.ImageView')
    ViewCls = find_class('android.view.View')
    Gravity = find_class('android.view.Gravity')
    GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
    LLP = find_class('android.widget.LinearLayout$LayoutParams') or getattr(LinearLayoutClass, 'LayoutParams', None)
    FLP = find_class('android.widget.FrameLayout$LayoutParams') or getattr(FrameLayout, 'LayoutParams', None)
    if not LinearLayoutClass or not FrameLayout or not TextView or not ViewCls or not LLP or not FLP:
        return None
    dp = (lambda x: max(1, int(util_cls.dp(x)))) if util_cls else (lambda x: max(1, int(x * 3)))
    is_dark = pal['is_dark']
    on_surface = pal['on_surface']
    on_surface_var = pal['on_surface_variant']
    prof = _compute_ml_profile(ai_stats, reports, has_static_danger)
    p_role = prof['role']
    v_col = pal[p_role]
    v_cont = pal[f'{p_role}_container']
    v_on_cont = pal[f'on_{p_role}_container']

    def _axis_style(pct: int):
        if pct >= 70:
            return (pal['success'], _tr('ui_normal'))
        if pct >= 45:
            return (pal['warning'], _tr('ui_below_norm'))
        return (pal['error'], _tr('rs_critical'))

    card = LinearLayoutClass(context)
    card.setOrientation(LinearLayoutClass.VERTICAL)
    r_lg = float(dp(M3_SHAPE['lg']))
    cbg = make_m3_surface_drawable(pal['surface_container'], [r_lg] * 8)
    if cbg:
        card.setBackground(cbg)
    card.setPadding(dp(16), dp(14), dp(16), dp(14))

    hdr = LinearLayoutClass(context)
    hdr.setOrientation(LinearLayoutClass.HORIZONTAL)
    hdr.setGravity(Gravity.CENTER_VERTICAL)
    h_ic_box = FrameLayout(context)
    h_ic_bg = GradientDrawable()
    h_ic_bg.setCornerRadius(float(dp(9)))
    h_ic_bg.setColor(as_java_color(with_alpha(v_col, 38 if is_dark else 26)))
    h_ic_box.setBackground(h_ic_bg)
    if ImageView and icon_fn:
        h_iv = ImageView(context)
        icon_fn(h_iv, 'audit', v_col, 16)
        h_ic_box.addView(h_iv, FLP(dp(16), dp(16), Gravity.CENTER))
    lp_ic = LLP(dp(28), dp(28))
    lp_ic.gravity = Gravity.CENTER_VERTICAL
    lp_ic.rightMargin = dp(10)
    hdr.addView(h_ic_box, lp_ic)

    t_col = LinearLayoutClass(context)
    t_col.setOrientation(LinearLayoutClass.VERTICAL)
    t_tv = TextView(context)
    t_tv.setText(_tr('ui_model_profile'))
    apply_m3_type(t_tv, 'title_medium', on_surface, util_cls)
    t_col.addView(t_tv, LLP(-1, -2))
    sub_m = TextView(context)
    ch_n = prof['chunks']
    sub_m.setText(f"Model v{m_ver}, {ch_n} {_tr('ui_chunks')}" if ch_n > 0 else f"Model v{m_ver}")
    apply_m3_type(sub_m, 'label_small', on_surface_var, util_cls, tabular=True)
    t_col.addView(sub_m, LLP(-1, -2))
    lp_tc = LLP(0, -2, 1.0)
    lp_tc.gravity = Gravity.CENTER_VERTICAL
    lp_tc.rightMargin = dp(8)
    hdr.addView(t_col, lp_tc)

    b_pill = FrameLayout(context)
    bp_bg = GradientDrawable()
    bp_bg.setCornerRadius(float(dp(M3_SHAPE['full'])))
    bp_bg.setColor(as_java_color(with_alpha(v_cont, 215)))
    b_pill.setBackground(bp_bg)
    b_pill.setPadding(dp(10), dp(4), dp(10), dp(4))
    bp_tv = TextView(context)
    bp_tv.setText(prof['badge'])
    apply_m3_type(bp_tv, 'label_medium', v_on_cont, util_cls)
    b_pill.addView(bp_tv, FLP(-2, -2, Gravity.CENTER))
    lp_bp = LLP(-2, -2)
    lp_bp.gravity = Gravity.CENTER_VERTICAL
    hdr.addView(b_pill, lp_bp)
    lp_hdr = LLP(-1, -2)
    lp_hdr.bottomMargin = dp(10)
    card.addView(hdr, lp_hdr)

    desc_box = FrameLayout(context)
    desc_bg = GradientDrawable()
    desc_bg.setCornerRadius(float(dp(M3_SHAPE['md'])))
    desc_bg.setColor(as_java_color(m3_mix(pal['surface_high'], v_cont, 0.18 if is_dark else 0.24)))
    desc_box.setBackground(desc_bg)
    desc_box.setPadding(dp(12), dp(8), dp(12), dp(8))
    desc_tv = TextView(context)
    desc_tv.setText(verdict_desc)
    apply_m3_type(desc_tv, 'body_small', on_surface, util_cls)
    desc_box.addView(desc_tv, FLP(-1, -2))
    lp_db = LLP(-1, -2)
    lp_db.bottomMargin = dp(10)
    card.addView(desc_box, lp_db)

    radar_h = dp(192)
    radar_box = FrameLayout(context)
    radar_bg_img = ImageView(context) if ImageView else None
    radar_poly_img = ImageView(context) if ImageView else None
    if radar_bg_img and radar_poly_img:
        for img_v in (radar_bg_img, radar_poly_img):
            if hasattr(ImageView, 'ScaleType'):
                try:
                    img_v.setScaleType(ImageView.ScaleType.FIT_XY)
                except Exception:
                    pass
            radar_box.addView(img_v, FLP(-1, radar_h, Gravity.CENTER))
        radar_poly_img.setAlpha(0.0)
        radar_poly_img.setScaleX(0.1)
        radar_poly_img.setScaleY(0.1)

    def _draw_radar(w_px: int):
        Bitmap = find_class('android.graphics.Bitmap')
        BitmapConfig = find_class('android.graphics.Bitmap$Config')
        Canvas = find_class('android.graphics.Canvas')
        BitmapDrawable = find_class('android.graphics.drawable.BitmapDrawable')
        Paint = find_class('android.graphics.Paint')
        Path = find_class('android.graphics.Path')
        if not Bitmap or not Canvas or not BitmapDrawable or not Paint or not Path or not radar_bg_img or not radar_poly_img or w_px <= 0:
            return False
        cfg = getattr(BitmapConfig, 'ARGB_8888', None)
        if not cfg:
            return False
        cx = float(w_px) * 0.5
        cy = float(radar_h) * 0.5
        r_max = float(min(radar_h * 0.31, w_px * 0.22))
        dirs = ((0.0, -1.0), (1.0, 0.0), (0.0, 1.0), (-1.0, 0.0))

        bmp_bg = Bitmap.createBitmap(w_px, radar_h, cfg)
        cvs_bg = Canvas(bmp_bg)
        pt_grid = Paint(Paint.ANTI_ALIAS_FLAG)
        pt_grid.setStyle(Paint.Style.STROKE)
        pt_grid.setStrokeWidth(float(max(1, dp(1))))
        for ring in (0.25, 0.50, 0.75, 1.0):
            _paint_set_argb(pt_grid, with_alpha(pal['outline'], 44 if ring < 1.0 else 78))
            rp = Path()
            rr = r_max * ring
            for i_d, (dx, dy) in enumerate(dirs):
                px, py = cx + dx * rr, cy + dy * rr
                if i_d == 0:
                    rp.moveTo(float(px), float(py))
                else:
                    rp.lineTo(float(px), float(py))
            rp.close()
            cvs_bg.drawPath(rp, pt_grid)

        _paint_set_argb(pt_grid, with_alpha(pal['success'], 105))
        pt_grid.setStrokeWidth(float(dp(1.2)))
        rp_norm = Path()
        rn = r_max * 0.70
        for i_d, (dx, dy) in enumerate(dirs):
            px, py = cx + dx * rn, cy + dy * rn
            if i_d == 0:
                rp_norm.moveTo(float(px), float(py))
            else:
                rp_norm.lineTo(float(px), float(py))
        rp_norm.close()
        cvs_bg.drawPath(rp_norm, pt_grid)

        _paint_set_argb(pt_grid, with_alpha(pal['outline'], 68))
        pt_grid.setStrokeWidth(float(max(1, dp(1))))
        cvs_bg.drawLine(float(cx), float(cy - r_max), float(cx), float(cy + r_max), pt_grid)
        cvs_bg.drawLine(float(cx - r_max), float(cy), float(cx + r_max), float(cy), pt_grid)

        Align = getattr(Paint, 'Align', None)
        pt_lbl = Paint(Paint.ANTI_ALIAS_FLAG)
        pt_lbl.setTextSize(float(dp(10.5)))
        _paint_set_argb(pt_lbl, on_surface_var)
        pt_pct = Paint(Paint.ANTI_ALIAS_FLAG)
        pt_pct.setTextSize(float(dp(11.5)))
        if util_cls and hasattr(util_cls, 'bold'):
            try:
                pt_pct.setTypeface(util_cls.bold())
            except Exception:
                pass

        axes = prof['axes']
        lbl_specs = [
            (axes[0], cx, cy - r_max - dp(19), cx, cy - r_max - dp(6), 'CENTER'),
            (axes[1], cx + r_max + dp(10), cy - dp(2), cx + r_max + dp(10), cy + dp(11), 'LEFT'),
            (axes[2], cx, cy + r_max + dp(13), cx, cy + r_max + dp(26), 'CENTER'),
            (axes[3], cx - r_max - dp(10), cy - dp(2), cx - r_max - dp(10), cy + dp(11), 'RIGHT'),
        ]
        for ax, lx, ly, px, py, al_name in lbl_specs:
            if Align and hasattr(Align, al_name):
                al_v = getattr(Align, al_name)
                pt_lbl.setTextAlign(al_v)
                pt_pct.setTextAlign(al_v)
            ax_col, _ = _axis_style(ax['pct'])
            _paint_set_argb(pt_pct, ax_col)
            cvs_bg.drawText(str(ax['short']), float(lx), float(ly), pt_lbl)
            cvs_bg.drawText(f"{ax['pct']}%", float(px), float(py), pt_pct)

        bmp_poly = Bitmap.createBitmap(w_px, radar_h, cfg)
        cvs_poly = Canvas(bmp_poly)
        pts = []
        for (dx, dy), ax in zip(dirs, axes):
            rr = r_max * max(0.10, float(ax['pct']) / 100.0)
            pts.append((cx + dx * rr, cy + dy * rr, _axis_style(ax['pct'])[0]))
        poly_path = Path()
        for i_p, (px, py, _) in enumerate(pts):
            if i_p == 0:
                poly_path.moveTo(float(px), float(py))
            else:
                poly_path.lineTo(float(px), float(py))
        poly_path.close()
        pt_fill = Paint(Paint.ANTI_ALIAS_FLAG)
        pt_fill.setStyle(Paint.Style.FILL)
        _paint_set_argb(pt_fill, with_alpha(v_col, 72 if is_dark else 56))
        cvs_poly.drawPath(poly_path, pt_fill)
        pt_str = Paint(Paint.ANTI_ALIAS_FLAG)
        pt_str.setStyle(Paint.Style.STROKE)
        pt_str.setStrokeWidth(float(dp(2.4)))
        pt_str.setStrokeJoin(Paint.Join.ROUND)
        _paint_set_argb(pt_str, v_col)
        cvs_poly.drawPath(poly_path, pt_str)

        pt_dot = Paint(Paint.ANTI_ALIAS_FLAG)
        pt_dot.setStyle(Paint.Style.FILL)
        for px, py, dcol in pts:
            _paint_set_argb(pt_dot, pal['surface_container'])
            cvs_poly.drawCircle(float(px), float(py), float(dp(5.5)), pt_dot)
            _paint_set_argb(pt_dot, dcol)
            cvs_poly.drawCircle(float(px), float(py), float(dp(3.8)), pt_dot)

        res = context.getResources() if hasattr(context, 'getResources') else None
        drw_bg = BitmapDrawable(res, bmp_bg) if res else BitmapDrawable(bmp_bg)
        drw_bg.setBounds(0, 0, w_px, radar_h)
        drw_poly = BitmapDrawable(res, bmp_poly) if res else BitmapDrawable(bmp_poly)
        drw_poly.setBounds(0, 0, w_px, radar_h)
        radar_bg_img.setImageDrawable(drw_bg)
        radar_poly_img.setImageDrawable(drw_poly)
        if hasattr(radar_poly_img, 'setPivotX'):
            radar_poly_img.setPivotX(cx)
            radar_poly_img.setPivotY(cy)
        return True

    OLCL = find_class('android.view.View$OnLayoutChangeListener')
    Overshoot = find_class('android.view.animation.OvershootInterpolator')
    if OLCL and radar_bg_img:
        drawn_radar = [False]

        class RadarLay(dynamic_proxy(OLCL)):

            def onLayoutChange(self_rl, v, left, top, right, bottom, ol, ot, orr, ob):
                try:
                    w_px = int(right - left)
                    if w_px <= 0 or drawn_radar[0]:
                        return
                    drawn_radar[0] = True
                    if _draw_radar(w_px) and radar_poly_img and hasattr(radar_poly_img, 'animate'):
                        ra = radar_poly_img.animate().alpha(1.0).scaleX(1.0).scaleY(1.0).setDuration(1080).setStartDelay(280)
                        if Overshoot:
                            ra.setInterpolator(Overshoot(1.4))
                        ra.start()
                except Exception:
                    pass
                finally:
                    del v

        radar_box.addOnLayoutChangeListener(RadarLay())

    lp_rad = LLP(-1, radar_h)
    lp_rad.bottomMargin = dp(10)
    card.addView(radar_box, lp_rad)

    bar_interp = Overshoot(1.2) if Overshoot else None
    for b_idx, ax in enumerate(prof['axes']):
        pct = ax['pct']
        ax_col, ax_st = _axis_style(pct)
        row = LinearLayoutClass(context)
        row.setOrientation(LinearLayoutClass.VERTICAL)
        r_top = LinearLayoutClass(context)
        r_top.setOrientation(LinearLayoutClass.HORIZONTAL)
        r_top.setGravity(Gravity.CENTER_VERTICAL)
        l_tv = TextView(context)
        l_tv.setText(ax['label'])
        apply_m3_type(l_tv, 'body_small', on_surface, util_cls)
        r_top.addView(l_tv, LLP(0, -2, 1.0))
        v_tv = TextView(context)
        v_tv.setText(f"{ax_st}  {pct}%")
        apply_m3_type(v_tv, 'label_medium', ax_col, util_cls, tabular=True)
        r_top.addView(v_tv, LLP(-2, -2))
        lp_rt = LLP(-1, -2)
        lp_rt.bottomMargin = dp(4)
        row.addView(r_top, lp_rt)

        trk = LinearLayoutClass(context)
        trk.setOrientation(LinearLayoutClass.HORIZONTAL)
        trk_bg = GradientDrawable()
        trk_bg.setCornerRadius(float(dp(3)))
        trk_bg.setColor(as_java_color(pal['surface_highest']))
        trk.setBackground(trk_bg)
        w_fill = max(2, pct)
        fill_v = ViewCls(context)
        f_bg = GradientDrawable()
        f_bg.setCornerRadius(float(dp(3)))
        f_bg.setColor(as_java_color(ax_col))
        fill_v.setBackground(f_bg)
        fill_v.setPivotX(0.0)
        fill_v.setScaleX(0.0)
        trk.addView(fill_v, LLP(0, dp(6), float(w_fill)))
        if w_fill < 100:
            trk.addView(ViewCls(context), LLP(0, dp(6), float(100 - w_fill)))
        if hasattr(fill_v, 'animate'):
            ba = fill_v.animate().scaleX(1.0).setDuration(720).setStartDelay(320 + b_idx * 75)
            if bar_interp:
                ba.setInterpolator(bar_interp)
            ba.start()
        row.addView(trk, LLP(-1, dp(6)))
        lp_row = LLP(-1, -2)
        lp_row.bottomMargin = dp(9) if b_idx < len(prof['axes']) - 1 else dp(10)
        card.addView(row, lp_row)

    if tech_text:
        div = ViewCls(context)
        div_bg = GradientDrawable()
        div_bg.setColor(as_java_color(with_alpha(pal['outline_variant'], 100)))
        div.setBackground(div_bg)
        lp_div = LLP(-1, dp(1))
        lp_div.bottomMargin = dp(8)
        card.addView(div, lp_div)

        det_hdr = LinearLayoutClass(context)
        det_hdr.setOrientation(LinearLayoutClass.HORIZONTAL)
        det_hdr.setGravity(Gravity.CENTER_VERTICAL)
        det_hdr.setPadding(dp(8), dp(7), dp(8), dp(7))
        dh_bg = make_m3_surface_drawable(0, [float(dp(10))] * 8, with_alpha(v_col, 32))
        if dh_bg:
            det_hdr.setBackground(dh_bg)
        det_hdr.setClickable(True)
        det_hdr.setFocusable(True)
        dh_tv = TextView(context)
        dh_tv.setText(_tr('ui_model_technical_details'))
        apply_m3_type(dh_tv, 'label_medium', on_surface_var, util_cls)
        det_hdr.addView(dh_tv, LLP(0, -2, 1.0))
        dh_chev = ImageView(context) if ImageView else None
        if dh_chev and icon_fn:
            icon_fn(dh_chev, 'chevron_down', on_surface_var, 16)
            lp_ch = LLP(dp(18), dp(18))
            lp_ch.gravity = Gravity.CENTER_VERTICAL
            det_hdr.addView(dh_chev, lp_ch)
        card.addView(det_hdr, LLP(-1, -2))

        det_box = LinearLayoutClass(context)
        det_box.setOrientation(LinearLayoutClass.VERTICAL)
        det_box.setVisibility(ViewCls.GONE)
        det_box.setPadding(0, dp(4), 0, 0)
        for t_idx, item in enumerate(tech_text):
            txt = str(item).strip()
            if ':' in txt:
                kp, vp = txt.split(':', 1)
                kp, vp = kp.strip(), vp.strip()
            else:
                kp, vp = txt, ''
            dr = LinearLayoutClass(context)
            dr.setOrientation(LinearLayoutClass.HORIZONTAL)
            dr.setGravity(Gravity.CENTER_VERTICAL)
            dr.setPadding(0, dp(3), 0, dp(3))
            ktv = TextView(context)
            ktv.setText(kp)
            apply_m3_type(ktv, 'body_small', on_surface_var, util_cls)
            lp_k = LLP(-2, -2)
            lp_k.rightMargin = dp(10)
            dr.addView(ktv, lp_k)
            vtv = TextView(context)
            vtv.setText(vp)
            vtv.setGravity(Gravity.RIGHT)
            apply_m3_type(vtv, 'label_medium', on_surface, util_cls, tabular=True)
            dr.addView(vtv, LLP(0, -2, 1.0))
            det_box.addView(dr, LLP(-1, -2))
        card.addView(det_box, LLP(-1, -2))

        det_open = [False]

        class DetClick(dynamic_proxy(ViewCls.OnClickListener)):

            def onClick(self_d, v):
                try:
                    _vibrate(v)
                    det_open[0] = not det_open[0]
                    det_box.setVisibility(ViewCls.VISIBLE if det_open[0] else ViewCls.GONE)
                    if dh_chev and hasattr(dh_chev, 'animate'):
                        dh_chev.animate().rotation(180.0 if det_open[0] else 0.0).setDuration(200).start()
                    elif dh_chev and hasattr(dh_chev, 'setRotation'):
                        dh_chev.setRotation(180.0 if det_open[0] else 0.0)
                except Exception:
                    pass
                finally:
                    del v

        det_hdr.setOnClickListener(DetClick())

    return card

def is_liquid_glass_active() -> bool:
    try:
        BuildVer = find_class('android.os.Build$VERSION')
        if not BuildVer or int(getattr(BuildVer, 'SDK_INT', 0)) < 31:
            return False
        LiteMode = find_class('org.telegram.messenger.LiteMode')
        if not LiteMode:
            return False
        flag = getattr(LiteMode, 'FLAG_LIQUID_GLASS', 1 << 18)
        if not bool(LiteMode.isEnabled(int(flag))):
            return False
        SharedConfig = find_class('org.telegram.messenger.SharedConfig')
        if SharedConfig and hasattr(SharedConfig, 'chatBlurEnabled') and not bool(SharedConfig.chatBlurEnabled()):
            return False
        return True
    except Exception:
        return False

def setup_sheet_liquid_glass(sheet: Any, sheet_root: Any, scroll_view: Any, bar_specs: List[Tuple[Any, Any]], pal: Dict[str, Any], resources_provider: Any=None, util_cls: Any=None) -> bool:
    dp = (lambda x: max(1, int(util_cls.dp(x)))) if util_cls else (lambda x: max(1, int(x * 3)))
    used_glass = False
    glass_engine_ref = [None]
    if is_liquid_glass_active() and sheet_root is not None and scroll_view is not None:
        try:
            GlassEngine = find_class('org.telegram.utils.glass.GlassEngine')
            BaseSimpleGlass = find_class('org.telegram.utils.glass.BaseFragmentSimpleGlass')
            ProvImpl = find_class('org.telegram.ui.Components.blur3.drawable.color.impl.BlurredBackgroundProviderImpl')
            SectionsSV = find_class('org.telegram.ui.Components.SectionsScrollView')
            ThemedDel = find_class('org.telegram.utils.glass.GlassEngine$ThemedColorDelegate')
            IBlurCap = find_class('org.telegram.ui.Components.blur3.capture.IBlur3Capture')
            is_sec_sv = bool(SectionsSV and SectionsSV.isInstance(scroll_view))
            if GlassEngine and BaseSimpleGlass and ProvImpl and ThemedDel and (is_sec_sv or IBlurCap):
                engine = GlassEngine()
                engine.setRoot(sheet_root)
                bg_col = as_java_color(pal['surface_low'])

                class TDelegate(dynamic_proxy(ThemedDel)):

                    def getThemedColor(self_t):
                        return bg_col

                sg = BaseSimpleGlass(engine, TDelegate())
                if is_sec_sv:
                    sg.setViews(sheet_root, scroll_view, None, resources_provider)
                else:
                    sg.setViews(sheet_root, None, resources_provider)

                    class SVBlurCapture(dynamic_proxy(IBlurCap)):

                        def capture(self_c, canvas, position):
                            try:
                                if scroll_view is None or canvas is None or position is None:
                                    return
                                canvas.save()
                                canvas.clipRect(position)
                                sx = int(scroll_view.getScrollX() or 0) if hasattr(scroll_view, 'getScrollX') else 0
                                sy = int(scroll_view.getScrollY() or 0) if hasattr(scroll_view, 'getScrollY') else 0
                                canvas.translate(float((scroll_view.getX() or 0.0) - sx), float((scroll_view.getY() or 0.0) - sy))
                                child = scroll_view.getChildAt(0) if hasattr(scroll_view, 'getChildCount') and scroll_view.getChildCount() > 0 else None
                                if child is not None:
                                    canvas.translate(float(child.getX() or 0.0), float(child.getY() or 0.0))
                                    child.draw(canvas)
                                else:
                                    scroll_view.draw(canvas)
                                canvas.restore()
                            except Exception:
                                pass
                            finally:
                                del canvas, position

                    sg.setCapture(SVBlurCapture())
                    OSCL = find_class('android.view.View$OnScrollChangeListener')
                    if OSCL and hasattr(scroll_view, 'setOnScrollChangeListener'):

                        class ScrollGlassSync(dynamic_proxy(OSCL)):

                            def onScrollChange(self_sc, v, sx, sy, osx, osy):
                                try:
                                    engine.onScrolled(int(sx - osx), int(sy - osy))
                                except Exception:
                                    pass
                                finally:
                                    del v

                        scroll_view.setOnScrollChangeListener(ScrollGlassSync())
                provider = ProvImpl.topPanel(resources_provider)
                factory = sg.factory
                for bar_v, corner_dp in bar_specs:
                    if bar_v is None:
                        continue
                    drw = factory.create(bar_v, provider)
                    if drw:
                        if hasattr(drw, 'setRadius'):
                            if isinstance(corner_dp, (tuple, list)) and len(corner_dp) == 4:
                                try:
                                    drw.setRadius(float(dp(corner_dp[0])), float(dp(corner_dp[1])), float(dp(corner_dp[2])), float(dp(corner_dp[3])))
                                except Exception:
                                    drw.setRadius(float(dp(corner_dp[0])))
                            else:
                                drw.setRadius(float(dp(corner_dp)))
                        if hasattr(drw, 'setPadding'):
                            drw.setPadding(0 if isinstance(corner_dp, (tuple, list)) else dp(2))
                        bar_v.setBackground(drw)
                glass_engine_ref[0] = engine
                used_glass = True
        except Exception:
            used_glass = False
    if not used_glass:
        fb_col = with_alpha(pal['surface_high'], 240)
        stroke_col = with_alpha(pal['outline_variant'], 120)
        for bar_v, corner_dp in bar_specs:
            if bar_v is None:
                continue
            if isinstance(corner_dp, (tuple, list)) and len(corner_dp) == 4:
                tl, tr, br, bl = [float(dp(x)) for x in corner_dp]
                radii = [tl, tl, tr, tr, br, br, bl, bl]
            else:
                r = float(dp(corner_dp))
                radii = [r] * 8
            drw = make_m3_surface_drawable(fb_col, radii, 0, dp(1), stroke_col)
            if drw:
                bar_v.setBackground(drw)
            try:
                bar_v.setElevation(float(dp(6)))
            except Exception:
                pass
    else:
        try:
            ODL = find_class('android.content.DialogInterface$OnDismissListener')
            if ODL and sheet is not None:

                class GlassDismiss(dynamic_proxy(ODL)):

                    def onDismiss(self_d, dialog):
                        try:
                            eng = glass_engine_ref[0]
                            if eng is not None:
                                eng.setRoot(None)
                                glass_engine_ref[0] = None
                        except Exception:
                            pass
                        finally:
                            del dialog

                sheet.setOnDismissListener(GlassDismiss())
        except Exception:
            pass
    return used_glass

def _create_confirmation_card(self, context, install_btn, orig_listener, parent_layout, lin_cls=None, util_cls=None, theme_cls=None, resources_provider=None):
    if not context or not parent_layout:
        return None
    if hasattr(parent_layout, 'findViewWithTag') and parent_layout.findViewWithTag('pg_confirm_card') is not None:
        return parent_layout.findViewWithTag('pg_confirm_card')
    try:
        FrameLayout = find_class('android.widget.FrameLayout')
        LinearLayoutClass = find_class('android.widget.LinearLayout')
        TextView = find_class('android.widget.TextView')
        ImageView = find_class('android.widget.ImageView')
        GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
        RippleDrawable = find_class('android.graphics.drawable.RippleDrawable')
        ColorStateList = find_class('android.content.res.ColorStateList')
        Gravity = find_class('android.view.Gravity')
        AU = find_class('org.telegram.messenger.AndroidUtilities')
        Theme = find_class('org.telegram.ui.ActionBar.Theme')
        LLP = find_class('android.widget.LinearLayout$LayoutParams') or getattr(LinearLayoutClass, 'LayoutParams', None)
        FLP = find_class('android.widget.FrameLayout$LayoutParams') or getattr(FrameLayout, 'LayoutParams', None)
        ViewClass = find_class('android.view.View')
        dp = (lambda x: max(1, int(AU.dp(x)))) if AU else (lambda x: max(1, int(x * 3)))
        dp16, dp12, dp8, dp4, dp2, dp1 = dp(16), dp(12), dp(8), dp(4), dp(2), dp(1)
        dp18, dp40 = dp(18), dp(40)
        pal = build_m3_palette(theme_cls or Theme, context, resources_provider)
        is_dark = pal['is_dark']
        err_c = pal['error_container']
        on_err_c = pal['on_error_container']
        err_col = pal['error']
        on_surface = pal['on_surface']
        rest_bg = pal['surface_high']
        rest_stroke = with_alpha(pal['outline_variant'], 110 if is_dark else 130)
        card_rad = float(dp(26))
        card = FrameLayout(context)
        card.setTag('pg_confirm_card')
        card_bg = GradientDrawable()
        card_bg.setCornerRadius(card_rad)
        self._set_drawable_color(card_bg, rest_bg)
        self._set_drawable_stroke(card_bg, dp1, rest_stroke)
        card.setBackground(_wrap_m3_ripple(card_bg, rest_bg, [card_rad] * 8, with_alpha(err_col, 38), dp1, rest_stroke))
        card.setClickable(True)
        card.setFocusable(True)
        card.setMinimumHeight(dp(52))
        row = LinearLayoutClass(context)
        row.setOrientation(0)
        row.setGravity(Gravity.CENTER_VERTICAL)
        row.setPadding(dp12, dp(6), dp16, dp(6))
        state = {'checked': False}
        halo = FrameLayout(context)
        halo_bg = GradientDrawable()
        halo_bg.setShape(GradientDrawable.OVAL)
        self._set_drawable_color(halo_bg, 0)
        halo.setBackground(halo_bg)
        icon_frame = FrameLayout(context)
        icon_bg = GradientDrawable()
        icon_bg.setCornerRadius(float(dp2))
        self._set_drawable_color(icon_bg, 0)
        self._set_drawable_stroke(icon_bg, dp2, with_alpha(err_col, 220))
        icon_frame.setBackground(icon_bg)
        chk_icon = _load_png_icon_drawable('check_mark', pal['on_error'], 12, context) or self._create_vector_drawable('check', pal['on_error'], 12)
        if ImageView and chk_icon:
            check_view = ImageView(context)
            check_view.setImageDrawable(chk_icon)
            if hasattr(ImageView, 'ScaleType'):
                check_view.setScaleType(ImageView.ScaleType.FIT_CENTER)
        else:
            check_view = TextView(context)
            check_view.setText('✓')
            apply_m3_type(check_view, 'label_small', pal['on_error'], AU)
            check_view.setGravity(Gravity.CENTER)
        check_view.setVisibility(8)
        flp_chk = FLP(dp(12), dp(12), Gravity.CENTER) if FLP else None
        if flp_chk:
            icon_frame.addView(check_view, flp_chk)
        else:
            icon_frame.addView(check_view)
        flp_box = FLP(dp18, dp18, Gravity.CENTER) if FLP else None
        if flp_box:
            halo.addView(icon_frame, flp_box)
        else:
            halo.addView(icon_frame)
        llp_icon = LLP(dp40, dp40) if LLP else None
        if llp_icon:
            llp_icon.gravity = Gravity.CENTER_VERTICAL
            llp_icon.rightMargin = dp4
            row.addView(halo, llp_icon)
        else:
            row.addView(halo)
        is_update = getattr(self, '_current_is_update', False)
        label = TextView(context)
        label.setText(_tr('ui_i_understand_all_risks_update') if is_update else _tr('ui_i_understand_all_risks_install'))
        apply_m3_type(label, 'label_large', on_surface, AU)
        label.setGravity(Gravity.CENTER_VERTICAL)
        llp_label = LLP(0, -2, 1.0) if LLP else None
        if llp_label:
            llp_label.gravity = Gravity.CENTER_VERTICAL
            row.addView(label, llp_label)
        else:
            row.addView(label)
        flp_row = FLP(-1, -2, Gravity.CENTER_VERTICAL) if FLP else None
        if flp_row:
            card.addView(row, flp_row)
        else:
            card.addView(row)

        class BlockedClickListener(dynamic_proxy(ViewClass.OnClickListener)):

            def onClick(self_inner, v):
                try:
                    frag = get_last_fragment()
                    if frag:
                        BulletinHelper.show_error(_tr('elyx_update_blocked_by_pluginguard_danger') if is_update else _tr('elyx_installation_blocked_by_pluginguard'), frag)
                except Exception:
                    pass
                finally:
                    del v

        def update_card_state(is_checked: bool):
            state['checked'] = is_checked
            self._current_scan_passed = is_checked
            if getattr(self, '_current_sheet', None):
                if is_checked:
                    _verified_guard_sheets.add(_get_sheet_id(self._current_sheet))
                else:
                    _verified_guard_sheets.discard(_get_sheet_id(self._current_sheet))
            try:
                if is_checked:
                    self._set_drawable_color(icon_bg, err_col)
                    self._set_drawable_stroke(icon_bg, dp2, err_col)
                    self._set_drawable_color(halo_bg, with_alpha(err_col, 28))
                    check_view.setVisibility(0)
                    if hasattr(check_view, 'animate'):
                        check_view.setScaleX(0.45)
                        check_view.setScaleY(0.45)
                        Overshoot = find_class('android.view.animation.OvershootInterpolator')
                        ca = check_view.animate().scaleX(1.0).scaleY(1.0).setDuration(190)
                        if Overshoot:
                            ca.setInterpolator(Overshoot(2.0))
                        ca.start()
                    self._set_drawable_color(card_bg, err_c)
                    self._set_drawable_stroke(card_bg, dp1, with_alpha(err_col, 140))
                    self._set_text_color(label, on_err_c)
                    if install_btn:
                        install_btn.setTag('pg_verified')
                        install_btn.setEnabled(True)
                        install_btn.setClickable(True)
                        install_btn.setAlpha(1.0)
                        self._safe_set_text(install_btn, _tr('elyx_update') if is_update else _tr('elyx_install'))
                        if orig_listener:
                            install_btn.setOnClickListener(orig_listener)
                else:
                    self._set_drawable_color(icon_bg, 0)
                    self._set_drawable_stroke(icon_bg, dp2, with_alpha(err_col, 220))
                    self._set_drawable_color(halo_bg, 0)
                    check_view.setVisibility(8)
                    self._set_drawable_color(card_bg, rest_bg)
                    self._set_drawable_stroke(card_bg, dp1, rest_stroke)
                    self._set_text_color(label, on_surface)
                    if install_btn:
                        install_btn.setTag('pg_blocked')
                        install_btn.setEnabled(False)
                        install_btn.setClickable(False)
                        install_btn.setAlpha(0.4)
                        self._safe_set_text(install_btn, _tr('elyx_update_blocked') if is_update else _tr('elyx_installation_blocked'))
                        install_btn.setOnClickListener(BlockedClickListener())
            except Exception as ex:
                self.log(f'[PluginGuard UI ERROR] update_card_state: {ex}')

        class CardClickListener(dynamic_proxy(ViewClass.OnClickListener)):

            def onClick(self_inner, v):
                try:
                    _vibrate(v)
                    new_state = not state['checked']
                    update_card_state(new_state)
                except Exception:
                    pass
                finally:
                    del v
        card.setOnClickListener(CardClickListener())
        attach_m3_spring(card, card_bg, 26, 14, AU)
        cb_lp = LLP(-1, -2) if LLP else None
        if cb_lp:
            inst_lp = install_btn.getLayoutParams() if install_btn else None
            if inst_lp and hasattr(inst_lp, 'leftMargin') and (inst_lp.leftMargin > 0):
                cb_lp.leftMargin = inst_lp.leftMargin
                cb_lp.rightMargin = inst_lp.rightMargin
            else:
                cb_lp.leftMargin = dp16
                cb_lp.rightMargin = dp16
            cb_lp.topMargin = dp8
            cb_lp.bottomMargin = dp4
        analyze_btn = getattr(self, '_current_analyze_btn', None)
        idx = -1
        if analyze_btn and hasattr(parent_layout, 'indexOfChild'):
            try:
                idx = parent_layout.indexOfChild(analyze_btn)
            except Exception:
                idx = -1
        if idx >= 0:
            parent_layout.addView(card, idx + 1, cb_lp if cb_lp else None)
        elif cb_lp:
            parent_layout.addView(card, cb_lp)
        else:
            parent_layout.addView(card)
        self._current_chk_box = card
        return card
    except Exception as e:
        self.log(f'[PluginGuard UI ERROR] _create_confirmation_card: {e}')
        return None

def _fix_sheet_navigation_bar(self, sheet: Any, color: int):
    try:
        sheet.fixNavigationBar(as_java_color(color))
    except Exception:
        pass

def _resolve_theme_color(theme_cls: Any, key: Any, default_color: int, resources_provider: Any=None) -> int:
    if theme_cls is None or key is None:
        return default_color
    try:
        if resources_provider is not None:
            try:
                return int(theme_cls.getColor(key, resources_provider)) & 0xFFFFFFFF
            except Exception:
                pass
        return int(theme_cls.getColor(key)) & 0xFFFFFFFF
    except Exception:
        return default_color

def _resolve_is_dark(theme_cls: Any, resources_provider: Any=None) -> bool:
    bg = _resolve_theme_color(theme_cls, getattr(theme_cls, 'key_windowBackgroundWhite', None), 0xFF141218, resources_provider)
    return is_dark_color(bg)

def _shift_lum(color: int, delta: int) -> int:
    r = max(0, min(255, (color >> 16 & 255) + delta))
    g = max(0, min(255, (color >> 8 & 255) + delta))
    b = max(0, min(255, (color & 255) + delta))
    a = color >> 24 & 255
    if a == 0 and color != 0:
        a = 255
    return a << 24 | r << 16 | g << 8 | b

def _resolve_accent(context: Any, theme_cls: Any, resources_provider: Any=None) -> int:
    return _resolve_monet_info(context, theme_cls, resources_provider)['primary']

def _theme_color(self, theme_cls: Any, key: Any, default_color: int, resources_provider: Any=None) -> int:
    return _resolve_theme_color(theme_cls, key, default_color, resources_provider)

def _get_monet_or_theme_accent(self, context: Any, theme_cls: Any, resources_provider: Any=None) -> int:
    return _resolve_accent(context, theme_cls, resources_provider)

def _is_dark_theme(self, theme_cls: Any, resources_provider: Any=None) -> bool:
    return _resolve_is_dark(theme_cls, resources_provider)

def _adjust_luminance(self, color: int, delta: int) -> int:
    return _shift_lum(color, delta)

def _get_m3_surface_container(self, theme_cls: Any, resources_provider: Any=None, level: int=1) -> int:
    base_bg = _resolve_theme_color(theme_cls, getattr(theme_cls, 'key_dialogBackground', None), 0xFF141218, resources_provider)
    is_dark = _resolve_is_dark(theme_cls, resources_provider)
    base_L, _, _ = _rgb_to_lab(base_bg)
    if is_dark:
        amoled = base_L <= 4.0
        tones = {
            0: base_L if amoled else max(2.0, base_L - 4.0),
            1: base_L if amoled else max(8.0, min(12.0, base_L + 3.0)),
            2: 10.0 if amoled else 13.5,
            3: 15.0 if amoled else 18.0,
            4: 21.0 if amoled else 23.0,
        }
        if amoled and level in (0, 1):
            return base_bg
        return m3_tone_color(base_bg, tones.get(level, 10.0), 0.85)
    tones_light = {0: 100.0, 1: 96.0, 2: 93.5, 3: 91.0, 4: 88.0}
    return m3_tone_color(base_bg, tones_light.get(level, 96.0), 0.9)

def _set_drawable_color(self, drawable: Any, color: int):
    if drawable is None:
        return
    try:
        drawable.setColor(as_java_color(color))
    except Exception:
        pass

def _set_drawable_stroke(self, drawable: Any, width: int, color: int):
    if drawable is None:
        return
    try:
        drawable.setStroke(int(width), as_java_color(color))
    except Exception:
        pass

def _set_text_color(self, view: Any, color: int):
    if view is None:
        return
    try:
        view.setTextColor(as_java_color(color))
    except Exception:
        pass

def _set_background_color(self, view: Any, color: int):
    if view is None:
        return
    try:
        view.setBackgroundColor(as_java_color(color))
    except Exception:
        pass

def _set_color_filter(self, image_view: Any, color: int):
    if image_view is None:
        return
    try:
        PorterDuff = find_class('android.graphics.PorterDuff$Mode')
        PorterDuffColorFilter = find_class('android.graphics.PorterDuffColorFilter')
        if PorterDuff and PorterDuffColorFilter:
            image_view.setColorFilter(PorterDuffColorFilter(as_java_color(color), PorterDuff.SRC_IN))
        else:
            image_view.setColorFilter(as_java_color(color))
    except Exception:
        pass

_ICON_BMP_CACHE: Dict[str, Any] = {}
_ICON_PNG_ALIASES = {'danger': 'critical', 'error': 'critical'}

def _load_png_icon_drawable(icon_type: str, color: int, size_dp: int=18, context: Any=None):
    key = _ICON_PNG_ALIASES.get(icon_type, icon_type)
    try:
        BitmapFactory = _m3_cls('android.graphics.BitmapFactory')
        BitmapDrawable = _m3_cls('android.graphics.drawable.BitmapDrawable')
        PorterDuff = _m3_cls('android.graphics.PorterDuff$Mode')
        PorterDuffColorFilter = _m3_cls('android.graphics.PorterDuffColorFilter')
        AU = _m3_cls('org.telegram.messenger.AndroidUtilities')
        if not BitmapFactory or not BitmapDrawable or not PorterDuff or not PorterDuffColorFilter or not AU:
            return None
        bmp = _ICON_BMP_CACHE.get(key)
        if bmp is None:
            raw = load_asset_bytes(f'icons/{key}.png')
            if not raw:
                return None
            bmp = BitmapFactory.decodeByteArray(raw, 0, len(raw))
            if bmp is None:
                return None
            _ICON_BMP_CACHE[key] = bmp
        size_px = max(int(AU.dp(size_dp)), 1)
        res = context.getResources() if (context and hasattr(context, 'getResources')) else None
        if res is None:
            ApplicationLoader = _m3_cls('org.telegram.messenger.ApplicationLoader')
            app_ctx = ApplicationLoader.applicationContext if ApplicationLoader else None
            if app_ctx and hasattr(app_ctx, 'getResources'):
                res = app_ctx.getResources()
        drw = BitmapDrawable(res, bmp) if res else BitmapDrawable(bmp)
        if hasattr(drw, 'setFilterBitmap'):
            drw.setFilterBitmap(True)
        jc = as_java_color(color)
        cf = _CF_CACHE.get(jc)
        if cf is None:
            cf = PorterDuffColorFilter(jc, PorterDuff.SRC_IN)
            if len(_CF_CACHE) < 64:
                _CF_CACHE[jc] = cf
        drw.setColorFilter(cf)
        drw.setBounds(0, 0, size_px, size_px)
        return drw
    except Exception:
        return None

def _apply_icon_to_view(self, image_view: Any, icon_type: str, color: int, size_dp: int=18, context: Any=None):
    if image_view is None:
        return
    try:
        if hasattr(image_view, 'clearColorFilter'):
            image_view.clearColorFilter()
    except Exception:
        pass
    try:
        png_drw = _load_png_icon_drawable(icon_type, color, size_dp=size_dp, context=context)
        if png_drw:
            image_view.setImageDrawable(png_drw)
            return
    except Exception:
        pass
    try:
        vec = self._create_vector_drawable(icon_type, color, size_dp=size_dp, context=context)
        if vec:
            image_view.setImageDrawable(vec)
            return
    except Exception:
        pass
    try:
        RClass = find_class('org.telegram.messenger.R$drawable')
        if not RClass:
            return
        res_id = None
        if icon_type in ('critical', 'danger', 'error'):
            res_id = getattr(RClass, 'msg2_block2', None) or getattr(RClass, 'msg_block', None) or getattr(RClass, 'msg_round_warning', None)
        elif icon_type == 'warning':
            res_id = getattr(RClass, 'menu_feature_warning', None) or getattr(RClass, 'msg_round_warning', None) or getattr(RClass, 'msg2_warning', None) or getattr(RClass, 'msg2_block2', None)
        elif icon_type == 'info':
            res_id = getattr(RClass, 'msg_round_info', None) or getattr(RClass, 'msg_info', None) or getattr(RClass, 'menu_feature_reliable', None)
        elif icon_type == 'audit':
            res_id = getattr(RClass, 'msg_stats', None) or getattr(RClass, 'msg_search', None) or getattr(RClass, 'menu_feature_analytics', None) or getattr(RClass, 'msg_round_info', None)
        elif icon_type == 'check':
            res_id = getattr(RClass, 'menu_feature_reliable', None) or getattr(RClass, 'msg_round_check', None) or getattr(RClass, 'msg_check', None)
        elif icon_type == 'folder':
            res_id = getattr(RClass, 'msg_folder', None) or getattr(RClass, 'folder', None)
        elif icon_type in ('chevron_down', 'chevron_up'):
            res_id = getattr(RClass, 'arrow_more', None) or getattr(RClass, 'msg_arrow_expand', None)
        if res_id:
            image_view.setImageResource(int(res_id))
            self._set_color_filter(image_view, color)
    except Exception:
        pass

_VECTOR_ICONS = {'shield_check', 'shield_alert', 'check_mark', 'alert_mark', 'chevron_down', 'chevron_up', 'chevron_right', 'code', 'copy', 'check', 'warning', 'critical', 'danger', 'error', 'info', 'audit'}

def _create_vector_drawable(self, icon_type: str, color: int, size_dp: int=24, context: Any=None):
    if icon_type not in _VECTOR_ICONS:
        return None
    try:
        Bitmap = find_class('android.graphics.Bitmap')
        BitmapConfig = find_class('android.graphics.Bitmap$Config')
        Canvas = find_class('android.graphics.Canvas')
        BitmapDrawable = find_class('android.graphics.drawable.BitmapDrawable')
        Paint = find_class('android.graphics.Paint')
        Path = find_class('android.graphics.Path')
        RectF = find_class('android.graphics.RectF')
        AndroidUtilitiesClass = find_class('org.telegram.messenger.AndroidUtilities')
        if not Bitmap or not Canvas or (not BitmapDrawable) or (not Paint) or (not Path) or (not AndroidUtilitiesClass):
            return None
        size_px = max(int(AndroidUtilitiesClass.dp(size_dp)), 1)
        config = getattr(BitmapConfig, 'ARGB_8888', None)
        if not config:
            return None
        bmp = Bitmap.createBitmap(size_px, size_px, config)
        if not bmp:
            return None
        canvas = Canvas(bmp)
        paint = Paint(Paint.ANTI_ALIAS_FLAG)
        paint.setStyle(Paint.Style.STROKE)
        paint.setStrokeCap(Paint.Cap.ROUND)
        paint.setStrokeJoin(Paint.Join.ROUND)
        _paint_set_argb(paint, color)
        fill_paint = Paint(Paint.ANTI_ALIAS_FLAG)
        fill_paint.setStyle(Paint.Style.FILL)
        _paint_set_argb(fill_paint, color)
        fill_tonal_paint = Paint(Paint.ANTI_ALIAS_FLAG)
        fill_tonal_paint.setStyle(Paint.Style.FILL)
        _paint_set_argb(fill_tonal_paint, with_alpha(color, 54))
        s = float(size_px) / 24.0
        paint.setStrokeWidth(float(max(2.1 * s, 1.4)))
        p = Path()
        if icon_type == 'check_mark':
            paint.setStrokeWidth(float(max(2.8 * s, 1.8)))
            p.moveTo(float(5.5 * s), float(12.2 * s))
            p.lineTo(float(10.0 * s), float(16.8 * s))
            p.lineTo(float(18.5 * s), float(7.5 * s))
            canvas.drawPath(p, paint)
        elif icon_type == 'alert_mark':
            paint.setStrokeWidth(float(max(2.8 * s, 1.8)))
            canvas.drawLine(float(12.0 * s), float(5.5 * s), float(12.0 * s), float(13.5 * s), paint)
            canvas.drawCircle(float(12.0 * s), float(17.8 * s), float(1.4 * s), fill_paint)
        elif icon_type == 'shield_check':
            p.moveTo(float(12.0 * s), float(2.5 * s))
            p.lineTo(float(4.5 * s), float(5.8 * s))
            p.lineTo(float(4.5 * s), float(12.0 * s))
            p.cubicTo(float(4.5 * s), float(17.2 * s), float(7.7 * s), float(21.0 * s), float(12.0 * s), float(22.2 * s))
            p.cubicTo(float(16.3 * s), float(21.0 * s), float(19.5 * s), float(17.2 * s), float(19.5 * s), float(12.0 * s))
            p.lineTo(float(19.5 * s), float(5.8 * s))
            p.close()
            canvas.drawPath(p, fill_tonal_paint)
            canvas.drawPath(p, paint)
            p.reset()
            p.moveTo(float(8.5 * s), float(12.0 * s))
            p.lineTo(float(11.0 * s), float(14.5 * s))
            p.lineTo(float(15.5 * s), float(9.5 * s))
            canvas.drawPath(p, paint)
        elif icon_type == 'shield_alert':
            p.moveTo(float(12.0 * s), float(2.5 * s))
            p.lineTo(float(4.5 * s), float(5.8 * s))
            p.lineTo(float(4.5 * s), float(12.0 * s))
            p.cubicTo(float(4.5 * s), float(17.2 * s), float(7.7 * s), float(21.0 * s), float(12.0 * s), float(22.2 * s))
            p.cubicTo(float(16.3 * s), float(21.0 * s), float(19.5 * s), float(17.2 * s), float(19.5 * s), float(12.0 * s))
            p.lineTo(float(19.5 * s), float(5.8 * s))
            p.close()
            canvas.drawPath(p, fill_tonal_paint)
            canvas.drawPath(p, paint)
            canvas.drawLine(float(12.0 * s), float(7.6 * s), float(12.0 * s), float(13.0 * s), paint)
            canvas.drawCircle(float(12.0 * s), float(16.4 * s), float(1.15 * s), fill_paint)
        elif icon_type == 'chevron_down':
            p.moveTo(float(6.5 * s), float(9.5 * s))
            p.lineTo(float(12.0 * s), float(15.0 * s))
            p.lineTo(float(17.5 * s), float(9.5 * s))
            canvas.drawPath(p, paint)
        elif icon_type == 'chevron_up':
            p.moveTo(float(6.5 * s), float(14.5 * s))
            p.lineTo(float(12.0 * s), float(9.0 * s))
            p.lineTo(float(17.5 * s), float(14.5 * s))
            canvas.drawPath(p, paint)
        elif icon_type == 'chevron_right':
            p.moveTo(float(9.5 * s), float(6.5 * s))
            p.lineTo(float(15.0 * s), float(12.0 * s))
            p.lineTo(float(9.5 * s), float(17.5 * s))
            canvas.drawPath(p, paint)
        elif icon_type == 'code':
            p.moveTo(float(8.5 * s), float(7.5 * s))
            p.lineTo(float(4.5 * s), float(12.0 * s))
            p.lineTo(float(8.5 * s), float(16.5 * s))
            p.moveTo(float(15.5 * s), float(7.5 * s))
            p.lineTo(float(19.5 * s), float(12.0 * s))
            p.lineTo(float(15.5 * s), float(16.5 * s))
            p.moveTo(float(13.5 * s), float(6.0 * s))
            p.lineTo(float(10.5 * s), float(18.0 * s))
            canvas.drawPath(p, paint)
        elif icon_type == 'check':
            canvas.drawCircle(float(12.0 * s), float(12.0 * s), float(9.2 * s), fill_tonal_paint)
            canvas.drawCircle(float(12.0 * s), float(12.0 * s), float(9.2 * s), paint)
            p.moveTo(float(8.2 * s), float(12.2 * s))
            p.lineTo(float(10.8 * s), float(14.8 * s))
            p.lineTo(float(16.0 * s), float(9.4 * s))
            canvas.drawPath(p, paint)
        elif icon_type == 'warning':
            p.moveTo(float(12.0 * s), float(3.4 * s))
            p.lineTo(float(20.6 * s), float(18.8 * s))
            p.lineTo(float(3.4 * s), float(18.8 * s))
            p.close()
            canvas.drawPath(p, fill_tonal_paint)
            canvas.drawPath(p, paint)
            canvas.drawLine(float(12.0 * s), float(9.2 * s), float(12.0 * s), float(13.6 * s), paint)
            canvas.drawCircle(float(12.0 * s), float(16.3 * s), float(1.05 * s), fill_paint)
        elif icon_type in ('critical', 'danger', 'error'):
            canvas.drawCircle(float(12.0 * s), float(12.0 * s), float(9.2 * s), fill_tonal_paint)
            canvas.drawCircle(float(12.0 * s), float(12.0 * s), float(9.2 * s), paint)
            canvas.drawLine(float(12.0 * s), float(7.8 * s), float(12.0 * s), float(13.0 * s), paint)
            canvas.drawCircle(float(12.0 * s), float(16.2 * s), float(1.15 * s), fill_paint)
        elif icon_type == 'info':
            canvas.drawCircle(float(12.0 * s), float(12.0 * s), float(9.2 * s), fill_tonal_paint)
            canvas.drawCircle(float(12.0 * s), float(12.0 * s), float(9.2 * s), paint)
            canvas.drawCircle(float(12.0 * s), float(8.0 * s), float(1.05 * s), fill_paint)
            canvas.drawLine(float(12.0 * s), float(11.2 * s), float(12.0 * s), float(16.4 * s), paint)
        elif icon_type == 'audit':
            canvas.drawLine(float(6.5 * s), float(18.0 * s), float(6.5 * s), float(12.5 * s), paint)
            canvas.drawLine(float(12.0 * s), float(18.0 * s), float(12.0 * s), float(6.5 * s), paint)
            canvas.drawLine(float(17.5 * s), float(18.0 * s), float(17.5 * s), float(9.8 * s), paint)
        elif icon_type == 'copy':
            p.moveTo(float(9.5 * s), float(8.5 * s))
            p.lineTo(float(18.5 * s), float(8.5 * s))
            p.lineTo(float(18.5 * s), float(19.5 * s))
            p.lineTo(float(9.5 * s), float(19.5 * s))
            p.close()
            canvas.drawPath(p, fill_tonal_paint)
            canvas.drawPath(p, paint)
            p.reset()
            p.moveTo(float(15.5 * s), float(8.5 * s))
            p.lineTo(float(15.5 * s), float(5.5 * s))
            p.quadTo(float(15.5 * s), float(4.2 * s), float(14.2 * s), float(4.2 * s))
            p.lineTo(float(6.2 * s), float(4.2 * s))
            p.quadTo(float(4.8 * s), float(4.2 * s), float(4.8 * s), float(5.5 * s))
            p.lineTo(float(4.8 * s), float(14.5 * s))
            p.quadTo(float(4.8 * s), float(15.8 * s), float(6.2 * s), float(15.8 * s))
            p.lineTo(float(9.5 * s), float(15.8 * s))
            canvas.drawPath(p, paint)
        if context and hasattr(context, 'getResources'):
            try:
                res = context.getResources()
                drawable = BitmapDrawable(res, bmp)
            except Exception:
                drawable = BitmapDrawable(bmp)
        else:
            try:
                ApplicationLoader = find_class('org.telegram.messenger.ApplicationLoader')
                app_ctx = ApplicationLoader.applicationContext if ApplicationLoader else None
                if app_ctx and hasattr(app_ctx, 'getResources'):
                    drawable = BitmapDrawable(app_ctx.getResources(), bmp)
                else:
                    drawable = BitmapDrawable(bmp)
            except Exception:
                drawable = BitmapDrawable(bmp)
        drawable.setBounds(0, 0, size_px, size_px)
        return drawable
    except Exception:
        return None

def _make_button_bg(self, theme_cls, util_cls, color_bg, color_selector, resources_provider=None, corner_dp: int=24):
    if theme_cls and hasattr(theme_cls, 'createSimpleSelectorRoundRectDrawable') and util_cls:
        try:
            drawable = theme_cls.createSimpleSelectorRoundRectDrawable(util_cls.dp(corner_dp), as_java_color(color_bg), as_java_color(color_selector))
            if drawable:
                return drawable
        except Exception:
            pass
        try:
            drawable = theme_cls.createSimpleSelectorRoundRectDrawable(util_cls.dp(corner_dp), as_java_color(color_bg), as_java_color(color_selector), as_java_color(color_selector))
            if drawable:
                return drawable
        except Exception:
            pass
    try:
        StateListDrawable = find_class('android.graphics.drawable.StateListDrawable')
        GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
        if StateListDrawable and GradientDrawable and util_cls:
            normal = GradientDrawable()
            normal.setCornerRadius(float(util_cls.dp(corner_dp)))
            normal.setColor(as_java_color(color_bg))
            pressed = GradientDrawable()
            pressed.setCornerRadius(float(util_cls.dp(corner_dp)))
            pressed.setColor(as_java_color(color_selector))
            sld = StateListDrawable()
            sld.addState([16842919], pressed)
            sld.addState([], normal)
            return sld
    except Exception:
        pass
    try:
        GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
        if GradientDrawable and util_cls:
            gd = GradientDrawable()
            gd.setCornerRadius(float(util_cls.dp(corner_dp)))
            gd.setColor(as_java_color(color_bg))
            return gd
    except Exception:
        pass
    return None

def _get_theme_provider(self, sheet):
    provider = self._get_field_deep(sheet, 'resourcesProvider')
    if provider:
        return provider
    activity = self._get_field_deep(sheet, 'parentActivity')
    if activity:
        current_frag = self._get_field_deep(activity, 'currentFragment')
        if current_frag:
            frag_provider = self._get_field_deep(current_frag, 'resourcesProvider')
            if frag_provider:
                return frag_provider
    return None

def _find_install_button_pair(self, root_view, btn_cls=None):
    if not root_view or not hasattr(root_view, 'getChildCount'):
        return (None, None)
    try:
        for i in range(root_view.getChildCount()):
            child = root_view.getChildAt(i)
            if child is None:
                continue
            c_name = child.getClass().getName()
            if 'ButtonWithCounterView' in c_name:
                return (child, root_view)
            if btn_cls and btn_cls.isInstance(child):
                return (child, root_view)
        for i in range(root_view.getChildCount()):
            child = root_view.getChildAt(i)
            if child is None or not hasattr(child, 'getChildCount'):
                continue
            res, parent = self._find_install_button_pair(child, btn_cls)
            if res and parent:
                return (res, parent)
        for i in range(root_view.getChildCount()):
            child = root_view.getChildAt(i)
            if child is None:
                continue
            text_val = ''
            if hasattr(child, 'getText'):
                try:
                    text_val = str(child.getText() or '').lower()
                except Exception:
                    pass
            if any((w in text_val for w in ['установ', 'обнов', 'install', 'update', 'reinstall'])):
                return (child, root_view)
    except Exception:
        pass
    return (None, None)

def _find_view_pair(self, root_view, target_cls):
    if not root_view or not hasattr(root_view, 'getChildCount'):
        return (None, None)
    try:
        for i in range(root_view.getChildCount()):
            child = root_view.getChildAt(i)
            if isinstance(child, target_cls):
                return (child, root_view)
            res, parent = self._find_view_pair(child, target_cls)
            if res and parent:
                return (res, parent)
    except Exception:
        pass
    return (None, None)
