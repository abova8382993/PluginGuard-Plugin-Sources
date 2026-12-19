import os
import time
import base64
import zlib
import math
import re
from typing import List, Dict, Any, Tuple, Optional
from .styling import (
    as_java_color, with_alpha, is_dark_color, _theme_color, _get_monet_or_theme_accent,
    _is_dark_theme, _adjust_luminance, _get_m3_surface_container, _set_drawable_color,
    _set_drawable_stroke, _set_text_color, _set_background_color, _set_color_filter,
    _apply_icon_to_view, _create_vector_drawable, _make_button_bg, _get_theme_provider,
    _fix_sheet_navigation_bar, build_m3_palette, apply_m3_type, make_m3_surface_drawable,
    _wrap_m3_ripple, attach_m3_spring, m3_mix, M3_SHAPE
)
from ..compat.reflection import find_class, _get_field_deep, _set_field_deep
from android.view import View
from java import dynamic_proxy
from ui.bulletin import BulletinHelper
from client_utils import get_last_fragment
from ..methods import (
    get_pg_instance, _tr, _beautify_code, _vibrate, _vibrate_tap,
    run_on_ui_thread, _format_rule_title, _plural_layers
)

def _show_payload_viewer(self, context: Any, unpacked_payloads: List[Dict[str, Any]], ThemeClass: Any, resources_provider: Any=None):
    try:
        if not context or not unpacked_payloads:
            return
        BottomSheet = find_class('org.telegram.ui.ActionBar.BottomSheet')
        LayoutHelper = find_class('org.telegram.ui.Components.LayoutHelper')
        LinearLayoutClass = find_class('android.widget.LinearLayout')
        ScrollView = find_class('android.widget.ScrollView')
        HorizontalScrollView = find_class('android.widget.HorizontalScrollView')
        TextView = find_class('android.widget.TextView')
        FrameLayout = find_class('android.widget.FrameLayout')
        View = find_class('android.view.View')
        TypedValue = find_class('android.util.TypedValue')
        Gravity = find_class('android.view.Gravity')
        GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
        AndroidUtilitiesClass = find_class('org.telegram.messenger.AndroidUtilities')
        Typeface = find_class('android.graphics.Typeface')
        if not BottomSheet:
            return
        sheet = BottomSheet(context, False)
        try:
            sheet.setCanDismissWithSwipe(False)
        except Exception:
            pass
        try:
            sheet.setCanDismissWithTouchOutside(True)
        except Exception:
            pass
        try:
            sheet.setApplyTopPadding(False)
            sheet.setApplyBottomPadding(False)
        except Exception:
            pass
        dp = AndroidUtilitiesClass.dp
        pal = build_m3_palette(ThemeClass, context, resources_provider)
        is_dark = pal['is_dark']
        sheet_bg = pal['surface_low']
        text_primary = pal['on_surface']
        text_muted = pal['on_surface_variant']
        pri = pal['primary']
        on_pri = pal['on_primary']
        pri_cont = pal['primary_container']
        on_pri_cont = pal['on_primary_container']
        crit_fg = pal['error']
        crit_cont = pal['error_container']
        warn_fg = pal['warning']
        warn_cont = pal['warning_container']
        outline_var = pal['outline_variant']
        code_bg = pal['surface_lowest']
        gutter_col = m3_mix(pal['surface_lowest'], pal['surface_container'], 0.45)
        self._fix_sheet_navigation_bar(sheet, sheet_bg)
        try:
            sheet.setBackgroundColor(as_java_color(sheet_bg))
        except Exception:
            pass
        top_r = float(dp(M3_SHAPE['xl']))
        sheet_bg_draw = make_m3_surface_drawable(sheet_bg, [top_r, top_r, top_r, top_r, 0.0, 0.0, 0.0, 0.0])
        screen_h = 0
        try:
            dm = context.getResources().getDisplayMetrics()
            screen_h = dm.heightPixels
        except Exception:
            pass
        target_sheet_h = max(dp(440), int(screen_h * 0.72)) if screen_h > 0 else dp(480)
        code_card_min_h = max(dp(240), int(target_sheet_h * 0.52))
        root = LinearLayoutClass(context)
        root.setOrientation(LinearLayoutClass.VERTICAL)
        if sheet_bg_draw:
            root.setBackground(sheet_bg_draw)
        root.setMinimumHeight(target_sheet_h)
        root.setPadding(dp(16), dp(10), dp(16), dp(18))
        handle_wrap = FrameLayout(context)
        handle = View(context)
        handle_draw = GradientDrawable()
        handle_draw.setCornerRadius(float(dp(2)))
        self._set_drawable_color(handle_draw, with_alpha(pal['outline'], 110))
        handle.setBackground(handle_draw)
        handle_wrap.addView(handle, LayoutHelper.createFrame(36, 4, Gravity.CENTER))
        root.addView(handle_wrap, LayoutHelper.createLinear(-1, 8, 0, 0, 0, 0, 10))
        top_row = LinearLayoutClass(context)
        top_row.setOrientation(LinearLayoutClass.HORIZONTAL)
        top_row.setGravity(Gravity.CENTER_VERTICAL)
        title_col = LinearLayoutClass(context)
        title_col.setOrientation(LinearLayoutClass.VERTICAL)
        h_title = TextView(context)
        h_title.setText(_tr('pv_code_inspector'))
        apply_m3_type(h_title, 'title_large', text_primary, AndroidUtilitiesClass)
        try:
            h_title.setSingleLine(True)
        except Exception:
            pass
        title_col.addView(h_title, LayoutHelper.createLinear(-2, -2))
        total_layers = len(unpacked_payloads)
        h_sub = TextView(context)
        layer_s = _plural_layers(total_layers)
        h_sub.setText(_tr('pv_payload', p0=layer_s))
        apply_m3_type(h_sub, 'body_small', text_muted, AndroidUtilitiesClass)
        try:
            h_sub.setSingleLine(True)
        except Exception:
            pass
        title_col.addView(h_sub, LayoutHelper.createLinear(-2, -2, 0, 0, 2, 0, 0))
        top_row.addView(title_col, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL))
        active_layer_idx = [0]
        wrap_mode = [False]
        full_view = {}
        r_pill = float(dp(18))
        r_pill_p = float(dp(12))
        btns_row = LinearLayoutClass(context)
        btns_row.setOrientation(LinearLayoutClass.HORIZONTAL)
        btns_row.setGravity(Gravity.CENTER_VERTICAL)
        wrap_btn = FrameLayout(context)
        wrap_bg = GradientDrawable()
        wrap_bg.setCornerRadius(r_pill)
        wrap_btn.setPadding(dp(12), dp(6), dp(12), dp(6))
        wrap_btn.setMinimumHeight(dp(34))
        wrap_btn.setClickable(True)
        wrap_btn.setFocusable(True)
        wrap_txt = TextView(context)
        wrap_txt.setText(_tr('pv_wrap'))
        wrap_txt.setSingleLine(True)
        wrap_btn.addView(wrap_txt, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))

        def _update_wrap_btn_style():
            if wrap_mode[0]:
                bg_c = pri_cont
                st_c = with_alpha(pri, 120 if is_dark else 90)
                fg_c = on_pri_cont
            else:
                bg_c = pal['surface_high']
                st_c = with_alpha(outline_var, 110)
                fg_c = text_muted
            self._set_drawable_color(wrap_bg, bg_c)
            self._set_drawable_stroke(wrap_bg, dp(1), st_c)
            wrap_btn.setBackground(_wrap_m3_ripple(wrap_bg, bg_c, [r_pill] * 8, with_alpha(fg_c, 36), dp(1), st_c))
            apply_m3_type(wrap_txt, 'label_medium', fg_c, AndroidUtilitiesClass)
        _update_wrap_btn_style()
        attach_m3_spring(wrap_btn, wrap_bg, [r_pill] * 8, [r_pill_p] * 8, AndroidUtilitiesClass)

        class WrapClickListener(dynamic_proxy(View.OnClickListener)):

            def onClick(self_w, v_w):
                try:
                    _vibrate(v_w)
                    wrap_mode[0] = not wrap_mode[0]
                    _update_wrap_btn_style()
                    render_content(active_layer_idx[0])
                finally:
                    del v_w
        wrap_btn.setOnClickListener(WrapClickListener())
        btns_row.addView(wrap_btn, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 0, 0, 8, 0))
        copy_btn = FrameLayout(context)
        copy_bg = GradientDrawable()
        copy_bg.setCornerRadius(r_pill)
        copy_st = with_alpha(pri, 80 if is_dark else 56) if not pal.get('is_monet') else 0
        self._set_drawable_color(copy_bg, pri_cont)
        if copy_st:
            self._set_drawable_stroke(copy_bg, dp(1), copy_st)
        copy_btn.setBackground(_wrap_m3_ripple(copy_bg, pri_cont, [r_pill] * 8, with_alpha(on_pri_cont, 40), dp(1) if copy_st else 0, copy_st))
        copy_btn.setPadding(dp(14), dp(6), dp(14), dp(6))
        copy_btn.setMinimumHeight(dp(34))
        copy_btn.setClickable(True)
        copy_btn.setFocusable(True)
        copy_txt = TextView(context)
        copy_txt.setText(_tr('pv_copy'))
        copy_txt.setSingleLine(True)
        apply_m3_type(copy_txt, 'label_medium', on_pri_cont, AndroidUtilitiesClass)
        copy_btn.addView(copy_txt, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
        attach_m3_spring(copy_btn, copy_bg, [r_pill] * 8, [r_pill_p] * 8, AndroidUtilitiesClass)

        class CopyClickListener(dynamic_proxy(View.OnClickListener)):

            def onClick(self_inner, v):
                try:
                    _vibrate(v)
                    cur_l = unpacked_payloads[active_layer_idx[0]]
                    c_text = cur_l.get('_b_code') or _beautify_code(cur_l.get('code', ''))
                    if AndroidUtilitiesClass and hasattr(AndroidUtilitiesClass, 'addToClipboard'):
                        AndroidUtilitiesClass.addToClipboard(c_text)
                        try:
                            BulletinHelper.show_success(_tr('pv_payload_code_copied'))
                        except Exception:
                            pass
                except Exception:
                    pass
                finally:
                    del v
        copy_btn.setOnClickListener(CopyClickListener())
        btns_row.addView(copy_btn, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL))
        top_row.addView(btns_row, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 10, 0, 0, 0))
        root.addView(top_row, LayoutHelper.createLinear(-1, -2, 0, 0, 2, 0, 12))
        tab_scroll = HorizontalScrollView(context)
        tab_scroll.setHorizontalScrollBarEnabled(False)
        tab_row = LinearLayoutClass(context)
        tab_row.setOrientation(LinearLayoutClass.HORIZONTAL)
        tab_views = []
        viewer_holder = FrameLayout(context)

        def _style_tabs(target_idx: int):
            active_layer_idx[0] = target_idx
            for idx_btn, btn_view in enumerate(tab_views):
                is_active = idx_btn == target_idx
                bg_c = pri_cont if is_active else pal['surface_high']
                st_c = 0 if is_active else with_alpha(outline_var, 96)
                fg_c = on_pri_cont if is_active else text_muted
                b_bg = make_m3_surface_drawable(bg_c, [r_pill] * 8, with_alpha(fg_c, 36), dp(1) if st_c else 0, st_c)
                if b_bg:
                    btn_view.setBackground(b_bg)
                tv = btn_view.getChildAt(0)
                if tv:
                    apply_m3_type(tv, 'label_medium', fg_c, AndroidUtilitiesClass)

        def switch_tab(target_idx: int):
            _style_tabs(target_idx)
            render_content(target_idx)
        if total_layers > 1:
            for idx_layer in range(total_layers):
                tb = FrameLayout(context)
                tb.setClickable(True)
                tb.setFocusable(True)
                tb.setMinimumHeight(dp(34))
                tb.setPadding(dp(14), dp(6), dp(14), dp(6))
                t_tv = TextView(context)
                l_obj_prev = unpacked_payloads[idx_layer]
                t_name = l_obj_prev.get('title') or _tr('pv_layer', p0=idx_layer + 1)
                if len(t_name) > 22:
                    t_name = t_name[:9] + '...' + t_name[-10:]
                t_tv.setText(t_name)
                t_tv.setSingleLine(True)
                apply_m3_type(t_tv, 'label_medium', text_muted, AndroidUtilitiesClass)
                tb.addView(t_tv, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
                attach_m3_spring(tb, None, 18, 12, AndroidUtilitiesClass)

                class TabClickListener(dynamic_proxy(View.OnClickListener)):

                    def __init__(self_inner, target_i):
                        super().__init__()
                        self_inner.target_i = target_i

                    def onClick(self_inner, v):
                        try:
                            _vibrate(v)
                            switch_tab(self_inner.target_i)
                        finally:
                            del v
                tb.setOnClickListener(TabClickListener(idx_layer))
                tab_views.append(tb)
                tab_row.addView(tb, LayoutHelper.createLinear(-2, -2, 0, 0, 0, 6, 0))
            tab_scroll.addView(tab_row, LayoutHelper.createFrame(-2, -2))
            root.addView(tab_scroll, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 10))

        def render_content(layer_idx: int):
            viewer_holder.removeAllViews()
            layer_obj = unpacked_payloads[layer_idx]
            if '_b_code' not in layer_obj:
                layer_obj['_b_code'] = _beautify_code(layer_obj.get('code', ''))
            code_raw = layer_obj['_b_code']
            raw_lines = code_raw.split('\n')
            total_code_lines = len(raw_lines)
            threats_list = layer_obj.get('threats', [])
            threat_lines_map = {}
            raw_lines_lower = None
            for th in threats_list:
                th_l = th.get('line', 0)
                detail = th.get('detail', '')
                if th_l > 0 and th_l <= total_code_lines:
                    l_content = raw_lines[th_l - 1].strip()
                    if l_content in ['[', '{', ']', '}'] or len(l_content) <= 1:
                        target_kw = None
                        if '(' in detail and ')' in detail:
                            target_kw = detail[detail.rfind('(') + 1:detail.rfind(')')].strip()
                        if not target_kw:
                            for w in detail.split():
                                if len(w) >= 4 and any((c in w for c in ['_', '/', '.', ';'])):
                                    target_kw = w.strip('()[]\'",')
                                    break
                        if target_kw and len(target_kw) >= 3:
                            kw_low = target_kw.lower()
                            if raw_lines_lower is None:
                                raw_lines_lower = [rl.lower() for rl in raw_lines]
                            for r_idx, r_line_low in enumerate(raw_lines_lower, 1):
                                if kw_low in r_line_low:
                                    th_l = r_idx
                                    th['line'] = r_idx
                                    break
                if th_l > 0 and th_l <= total_code_lines:
                    if raw_lines[th_l - 1].strip() not in ['[', '{', ']', '}']:
                        threat_lines_map[th_l] = th
            content_box = LinearLayoutClass(context)
            content_box.setOrientation(LinearLayoutClass.VERTICAL)
            vert_scroll = ScrollView(context)
            try:
                vert_scroll.setFillViewport(True)
                vert_scroll.setVerticalScrollBarEnabled(True)
            except Exception:
                pass
            horiz_scroll = HorizontalScrollView(context)
            row_views = {}
            code_view_ref = [None]
            display_lines_ref = [None]
            active_scroll_anim = [None]

            def _animate_scroll(target_y):
                try:
                    if active_scroll_anim[0]:
                        try:
                            active_scroll_anim[0].cancel()
                        except Exception:
                            pass
                        active_scroll_anim[0] = None
                    start_y = vert_scroll.getScrollY()
                    if start_y == target_y:
                        return
                    ValueAnimator = find_class('android.animation.ValueAnimator')
                    DecelerateInterpolator = find_class('android.view.animation.DecelerateInterpolator')
                    AnimatorUpdateListener = find_class('android.animation.ValueAnimator$AnimatorUpdateListener')
                    if ValueAnimator and DecelerateInterpolator and AnimatorUpdateListener:
                        anim = ValueAnimator.ofInt([start_y, target_y])
                        anim.setDuration(320)
                        anim.setInterpolator(DecelerateInterpolator(1.5))

                        class ScrollUpdate(dynamic_proxy(AnimatorUpdateListener)):

                            def onAnimationUpdate(self_u, a):
                                try:
                                    vert_scroll.scrollTo(0, int(a.getAnimatedValue()))
                                except Exception:
                                    pass
                                finally:
                                    del a
                        anim.addUpdateListener(ScrollUpdate())
                        active_scroll_anim[0] = anim
                        anim.start()
                    else:
                        vert_scroll.smoothScrollTo(0, target_y)
                except Exception:
                    try:
                        vert_scroll.smoothScrollTo(0, target_y)
                    except Exception:
                        pass

            def _navigate_to_line(target_line):
                actual_line = target_line
                if actual_line <= 0:
                    non_zero = [t.get('line', 0) for t in threats_list if t.get('line', 0) > 0]
                    actual_line = min(non_zero) if non_zero else 1

                def _run_scroll():
                    try:
                        target_y = 0
                        if display_lines_ref[0] and total_code_lines > 1000:
                            d_idx = 0
                            for idx_d, (l_no_d, _) in enumerate(display_lines_ref[0]):
                                if l_no_d == actual_line:
                                    d_idx = idx_d
                                    break
                            target_y = int(d_idx * AndroidUtilitiesClass.dp(16))
                        else:
                            cv = code_view_ref[0]
                            if cv and hasattr(cv, 'getLayout') and cv.getLayout():
                                layout = cv.getLayout()
                                if layout and hasattr(layout, 'getLineTop') and (actual_line <= layout.getLineCount()):
                                    target_y = int(layout.getLineTop(max(0, actual_line - 1)))
                                else:
                                    lh = cv.getLineHeight() if hasattr(cv, 'getLineHeight') else AndroidUtilitiesClass.dp(16)
                                    target_y = int((actual_line - 1) * lh)
                            elif actual_line in row_views:
                                cur_v = row_views[actual_line]
                                total_y = 0
                                while cur_v and cur_v != vert_scroll:
                                    if hasattr(cur_v, 'getTop'):
                                        total_y += int(cur_v.getTop())
                                    if hasattr(cur_v, 'getParent'):
                                        cur_v = cur_v.getParent()
                                    else:
                                        break
                                target_y = total_y
                            elif total_code_lines > 0:
                                ratio = float(min(actual_line, total_code_lines)) / float(max(1, total_code_lines))
                                child_v = vert_scroll.getChildAt(0) if vert_scroll.getChildCount() > 0 else None
                                total_h = child_v.getHeight() if child_v and hasattr(child_v, 'getHeight') else 0
                                if total_h > 0:
                                    target_y = int(ratio * total_h)
                                else:
                                    target_y = int((actual_line - 1) * AndroidUtilitiesClass.dp(16))
                        scroll_target_y = max(0, target_y - AndroidUtilitiesClass.dp(44))
                        _animate_scroll(scroll_target_y)
                    except Exception:
                        pass
                run_on_ui_thread(_run_scroll)

            class ThreatClickListener(dynamic_proxy(View.OnClickListener)):

                def __init__(self_inner, target_line):
                    super().__init__()
                    self_inner.target_line = target_line

                def onClick(self_inner, v):
                    try:
                        _vibrate(v)
                        _navigate_to_line(self_inner.target_line)
                    finally:
                        del v
            if threats_list:
                grouped_threats = []
                seen_lines = {}
                for th in threats_list:
                    l_num = th.get('line', 0)
                    rule = th.get('rule', 'ALERT')
                    level = th.get('level', 'WARNING')
                    if l_num > 0:
                        if l_num not in seen_lines:
                            entry = {'line': l_num, 'rules': [rule], 'level': level}
                            seen_lines[l_num] = entry
                            grouped_threats.append(entry)
                        else:
                            if rule not in seen_lines[l_num]['rules']:
                                seen_lines[l_num]['rules'].append(rule)
                            if level == 'CRITICAL':
                                seen_lines[l_num]['level'] = 'CRITICAL'
                    else:
                        r_key = f'r_{rule}'
                        if r_key not in seen_lines:
                            entry = {'line': 0, 'rules': [rule], 'level': level}
                            seen_lines[r_key] = entry
                            grouped_threats.append(entry)

                def _open_threats_list_sheet():
                    try:
                        list_sheet = BottomSheet(context, False)
                        try:
                            list_sheet.setCanDismissWithSwipe(False)
                        except Exception:
                            pass
                        try:
                            list_sheet.setCanDismissWithTouchOutside(True)
                        except Exception:
                            pass
                        try:
                            list_sheet.setApplyTopPadding(False)
                            list_sheet.setApplyBottomPadding(False)
                        except Exception:
                            pass
                        self._fix_sheet_navigation_bar(list_sheet, sheet_bg)
                        try:
                            list_sheet.setBackgroundColor(as_java_color(sheet_bg))
                        except Exception:
                            pass
                        sh_draw = make_m3_surface_drawable(sheet_bg, [top_r, top_r, top_r, top_r, 0.0, 0.0, 0.0, 0.0])
                        sh_root = LinearLayoutClass(context)
                        sh_root.setOrientation(LinearLayoutClass.VERTICAL)
                        if sh_draw:
                            sh_root.setBackground(sh_draw)
                        sh_root.setPadding(dp(16), dp(10), dp(16), dp(18))
                        drag_h = View(context)
                        drag_d = GradientDrawable()
                        drag_d.setCornerRadius(float(dp(2)))
                        self._set_drawable_color(drag_d, with_alpha(pal['outline'], 110))
                        drag_h.setBackground(drag_d)
                        sh_root.addView(drag_h, LayoutHelper.createLinear(36, 4, Gravity.CENTER_HORIZONTAL, 0, 0, 0, 12))
                        header_row = LinearLayoutClass(context)
                        header_row.setOrientation(LinearLayoutClass.HORIZONTAL)
                        header_row.setGravity(Gravity.CENTER_VERTICAL)
                        title_col = LinearLayoutClass(context)
                        title_col.setOrientation(LinearLayoutClass.VERTICAL)
                        h_title = TextView(context)
                        h_title.setText(_tr('pv_all_threats', p0=len(grouped_threats)))
                        apply_m3_type(h_title, 'title_large', text_primary, AndroidUtilitiesClass)
                        title_col.addView(h_title, LayoutHelper.createLinear(-2, -2))
                        h_sub = TextView(context)
                        h_sub.setText(_tr('pv_tap_a_threat_to_jump'))
                        apply_m3_type(h_sub, 'body_small', text_muted, AndroidUtilitiesClass)
                        title_col.addView(h_sub, LayoutHelper.createLinear(-2, -2, 0, 0, 2, 0, 0))
                        header_row.addView(title_col, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL))

                        class CloseClickListener(dynamic_proxy(View.OnClickListener)):

                            def onClick(self_c, v_c):
                                try:
                                    _vibrate(v_c)
                                    try:
                                        list_sheet.dismiss()
                                    except Exception:
                                        pass
                                finally:
                                    del v_c
                        close_btn = FrameLayout(context)
                        close_btn.setBackground(make_m3_surface_drawable(pal['surface_high'], [float(dp(18))] * 8, with_alpha(text_primary, 32), dp(1), with_alpha(outline_var, 96)))
                        close_btn.setClickable(True)
                        close_btn.setFocusable(True)
                        close_txt = TextView(context)
                        close_txt.setText('✕')
                        apply_m3_type(close_txt, 'label_large', text_muted, AndroidUtilitiesClass)
                        close_btn.addView(close_txt, LayoutHelper.createFrame(-2, -2, Gravity.CENTER))
                        close_btn.setOnClickListener(CloseClickListener())
                        attach_m3_spring(close_btn, None, 18, 12, AndroidUtilitiesClass)
                        header_row.addView(close_btn, LayoutHelper.createLinear(36, 36, Gravity.CENTER_VERTICAL))
                        sh_root.addView(header_row, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 12))
                        list_scroll = ScrollView(context)
                        try:
                            list_scroll.setFillViewport(True)
                            list_scroll.setVerticalScrollBarEnabled(True)
                        except Exception:
                            pass
                        list_col = LinearLayoutClass(context)
                        list_col.setOrientation(LinearLayoutClass.VERTICAL)

                        class SheetItemClickListener(dynamic_proxy(View.OnClickListener)):

                            def __init__(self_s, target_l):
                                super().__init__()
                                self_s.target_l = target_l

                            def onClick(self_s, v_s):
                                try:
                                    _vibrate(v_s)
                                    try:
                                        list_sheet.dismiss()
                                    except Exception:
                                        pass

                                    def _delayed_jump():
                                        _navigate_to_line(self_s.target_l)
                                    self._schedule_timer(0.18, _delayed_jump)
                                finally:
                                    del v_s
                        for th_item in grouped_threats:
                            it_line = th_item.get('line', 0)
                            it_rules = th_item.get('rules', [])
                            it_is_crit = th_item.get('level') == 'CRITICAL'
                            it_col = crit_fg if it_is_crit else warn_fg
                            it_cont = crit_cont if it_is_crit else warn_cont
                            it_first_rule = it_rules[0] if it_rules else 'ALERT'
                            item_row = LinearLayoutClass(context)
                            item_row.setOrientation(LinearLayoutClass.HORIZONTAL)
                            item_row.setGravity(Gravity.CENTER_VERTICAL)
                            it_r = float(dp(M3_SHAPE['lg']))
                            it_bg_c = m3_mix(pal['surface_container'], it_cont, 0.16 if is_dark else 0.24)
                            it_bg = make_m3_surface_drawable(it_bg_c, [it_r] * 8, with_alpha(it_col, 36), dp(1), with_alpha(it_col, 56 if is_dark else 40))
                            if it_bg:
                                item_row.setBackground(it_bg)
                            item_row.setPadding(dp(12), dp(10), dp(12), dp(10))
                            item_row.setMinimumHeight(dp(48))
                            item_row.setClickable(True)
                            item_row.setFocusable(True)
                            attach_m3_spring(item_row, None, 16, 10, AndroidUtilitiesClass)
                            if it_line > 0:
                                badge_b = GradientDrawable()
                                badge_b.setCornerRadius(float(dp(M3_SHAPE['sm'])))
                                self._set_drawable_color(badge_b, with_alpha(it_col, 48 if is_dark else 32))
                                b_txt = TextView(context)
                                b_txt.setBackground(badge_b)
                                b_txt.setText(f'L{it_line}')
                                apply_m3_type(b_txt, 'label_small', it_col, AndroidUtilitiesClass, tabular=True)
                                b_txt.setPadding(dp(7), dp(3), dp(7), dp(3))
                                item_row.addView(b_txt, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 0, 0, 10, 0))
                            else:
                                w_icon = TextView(context)
                                w_icon.setText('⚠')
                                apply_m3_type(w_icon, 'label_medium', it_col, AndroidUtilitiesClass)
                                item_row.addView(w_icon, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 2, 0, 10, 0))
                            mid_col = LinearLayoutClass(context)
                            mid_col.setOrientation(LinearLayoutClass.VERTICAL)
                            m_title = TextView(context)
                            m_title.setText(_format_rule_title(it_first_rule))
                            apply_m3_type(m_title, 'title_small', text_primary, AndroidUtilitiesClass)
                            mid_col.addView(m_title, LayoutHelper.createLinear(-2, -2))
                            if len(it_rules) > 1:
                                extra_names = ', '.join([_format_rule_title(r) for r in it_rules[1:]])
                                m_sub = TextView(context)
                                m_sub.setText(f'+ {extra_names}')
                                apply_m3_type(m_sub, 'body_small', text_muted, AndroidUtilitiesClass)
                                mid_col.addView(m_sub, LayoutHelper.createLinear(-2, -2, 0, 0, 2, 0, 0))
                            item_row.addView(mid_col, LayoutHelper.createLinear(0, -2, 1.0, Gravity.CENTER_VERTICAL))
                            sev_bg = GradientDrawable()
                            sev_bg.setCornerRadius(float(dp(M3_SHAPE['full'])))
                            self._set_drawable_color(sev_bg, with_alpha(it_cont, 210))
                            sev_view = TextView(context)
                            sev_view.setBackground(sev_bg)
                            sev_view.setText('CRITICAL' if it_is_crit else 'WARNING')
                            apply_m3_type(sev_view, 'label_small', pal['on_error_container'] if it_is_crit else pal['on_warning_container'], AndroidUtilitiesClass)
                            sev_view.setPadding(dp(8), dp(3), dp(8), dp(3))
                            item_row.addView(sev_view, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 8, 0, 0, 0))
                            item_row.setOnClickListener(SheetItemClickListener(it_line))
                            list_col.addView(item_row, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 8))
                        list_scroll.addView(list_col, LayoutHelper.createFrame(-1, -2))
                        sh_root.addView(list_scroll, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 0))
                        list_sheet._kpm_custom_sheet = True
                        list_sheet.setCustomView(sh_root)
                        list_sheet.show()
                    except Exception:
                        pass

                class AllThreatsClickListener(dynamic_proxy(View.OnClickListener)):

                    def onClick(self_a, v_a):
                        try:
                            _vibrate(v_a)
                            _open_threats_list_sheet()
                        finally:
                            del v_a
                threat_chip_scroll = HorizontalScrollView(context)
                threat_chip_scroll.setHorizontalScrollBarEnabled(False)
                threat_chip_row = LinearLayoutClass(context)
                threat_chip_row.setOrientation(LinearLayoutClass.HORIZONTAL)
                all_chip = LinearLayoutClass(context)
                all_chip.setOrientation(LinearLayoutClass.HORIZONTAL)
                all_chip.setGravity(Gravity.CENTER_VERTICAL)
                r_chip = float(dp(16))
                all_bg = make_m3_surface_drawable(pri_cont, [r_chip] * 8, with_alpha(on_pri_cont, 36), 0, 0)
                if all_bg:
                    all_chip.setBackground(all_bg)
                all_chip.setPadding(dp(12), dp(6), dp(12), dp(6))
                all_chip.setMinimumHeight(dp(32))
                all_chip.setClickable(True)
                all_chip.setFocusable(True)
                all_txt = TextView(context)
                all_txt.setText(_tr('pv_all', p0=len(grouped_threats)))
                all_txt.setSingleLine(True)
                apply_m3_type(all_txt, 'label_medium', on_pri_cont, AndroidUtilitiesClass)
                all_chip.addView(all_txt, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL))
                all_chip.setOnClickListener(AllThreatsClickListener())
                attach_m3_spring(all_chip, None, 16, 10, AndroidUtilitiesClass)
                threat_chip_row.addView(all_chip, LayoutHelper.createLinear(-2, -2, 0, 0, 0, 8, 0))
                for th in grouped_threats:
                    th_chip = LinearLayoutClass(context)
                    th_chip.setOrientation(LinearLayoutClass.HORIZONTAL)
                    th_chip.setGravity(Gravity.CENTER_VERTICAL)
                    is_crit = th.get('level') == 'CRITICAL'
                    th_col = crit_fg if is_crit else warn_fg
                    th_cont = crit_cont if is_crit else warn_cont
                    th_bg_c = m3_mix(pal['surface_high'], th_cont, 0.24 if is_dark else 0.34)
                    th_bg = make_m3_surface_drawable(th_bg_c, [r_chip] * 8, with_alpha(th_col, 36), dp(1), with_alpha(th_col, 72 if is_dark else 52))
                    if th_bg:
                        th_chip.setBackground(th_bg)
                    th_chip.setPadding(dp(6), dp(5), dp(10), dp(5))
                    th_chip.setMinimumHeight(dp(32))
                    th_chip.setClickable(True)
                    th_chip.setFocusable(True)
                    l_num = th.get('line', 0)
                    rules = th.get('rules', [])
                    first_rule = rules[0] if rules else 'ALERT'
                    if l_num > 0:
                        badge_bg = GradientDrawable()
                        badge_bg.setCornerRadius(float(dp(10)))
                        self._set_drawable_color(badge_bg, with_alpha(th_col, 44 if is_dark else 30))
                        badge_view = TextView(context)
                        badge_view.setBackground(badge_bg)
                        badge_view.setText(f'L{l_num}')
                        apply_m3_type(badge_view, 'label_small', th_col, AndroidUtilitiesClass, tabular=True)
                        badge_view.setPadding(dp(6), dp(2), dp(6), dp(2))
                        th_chip.addView(badge_view, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 0, 0, 6, 0))
                    else:
                        warn_icon = TextView(context)
                        warn_icon.setText('⚠')
                        apply_m3_type(warn_icon, 'label_small', th_col, AndroidUtilitiesClass)
                        th_chip.addView(warn_icon, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 4, 0, 6, 0))
                    th_txt = TextView(context)
                    th_txt.setText(_format_rule_title(first_rule))
                    th_txt.setSingleLine(True)
                    apply_m3_type(th_txt, 'label_medium', text_primary, AndroidUtilitiesClass)
                    th_chip.addView(th_txt, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL))
                    if len(rules) > 1:
                        cnt_bg = GradientDrawable()
                        cnt_bg.setCornerRadius(float(dp(8)))
                        self._set_drawable_color(cnt_bg, with_alpha(th_col, 40 if is_dark else 28))
                        count_badge = TextView(context)
                        count_badge.setBackground(cnt_bg)
                        count_badge.setText(f'+{len(rules) - 1}')
                        apply_m3_type(count_badge, 'label_small', th_col, AndroidUtilitiesClass, tabular=True)
                        count_badge.setPadding(dp(5), dp(1), dp(5), dp(1))
                        th_chip.addView(count_badge, LayoutHelper.createLinear(-2, -2, Gravity.CENTER_VERTICAL, 6, 0, 0, 0))
                    th_chip.setOnClickListener(ThreatClickListener(l_num))
                    attach_m3_spring(th_chip, None, 16, 10, AndroidUtilitiesClass)
                    threat_chip_row.addView(th_chip, LayoutHelper.createLinear(-2, -2, 0, 0, 0, 8, 0))
                threat_chip_scroll.addView(threat_chip_row, LayoutHelper.createFrame(-2, -2))
                content_box.addView(threat_chip_scroll, LayoutHelper.createLinear(-1, -2, 0, 0, 0, 0, 10))
            code_card = FrameLayout(context)
            code_r = float(dp(M3_SHAPE['lg_inc']))
            code_card_bg = make_m3_surface_drawable(code_bg, [code_r] * 8, 0, dp(1), with_alpha(outline_var, 90 if is_dark else 70))
            if code_card_bg:
                code_card.setBackground(code_card_bg)
            try:
                code_card.setClipToOutline(True)
            except Exception:
                pass
            raw_lines = code_raw.split('\n')
            total_code_lines = len(raw_lines)
            SpannableStringBuilder = find_class('android.text.SpannableStringBuilder')
            BackgroundColorSpan = find_class('android.text.style.BackgroundColorSpan')
            ForegroundColorSpan = find_class('android.text.style.ForegroundColorSpan')
            Spanned = find_class('android.text.Spanned')
            SPAN_EXCLUSIVE_EXCLUSIVE = getattr(Spanned, 'SPAN_EXCLUSIVE_EXCLUSIVE', 33) if Spanned else 33
            th_crit_col = as_java_color(with_alpha(crit_fg, 54 if is_dark else 38))
            th_warn_col = as_java_color(with_alpha(warn_fg, 54 if is_dark else 38))
            no_color = as_java_color(with_alpha(text_muted, 150))
            mono_tf = Typeface.MONOSPACE if Typeface else None
            editor_box = LinearLayoutClass(context)
            editor_box.setOrientation(LinearLayoutClass.HORIZONTAL)
            gutter_box = FrameLayout(context)
            gutter_bg = GradientDrawable()
            self._set_drawable_color(gutter_bg, gutter_col)
            gutter_box.setBackground(gutter_bg)
            gutter_tv = TextView(context)
            gutter_tv.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 11)
            if mono_tf:
                gutter_tv.setTypeface(mono_tf)
            gutter_tv.setIncludeFontPadding(False)
            gutter_tv.setLineSpacing(float(0), float(1.2))
            self._set_text_color(gutter_tv, no_color)
            gutter_tv.setPadding(dp(8), dp(10), dp(8), dp(10))
            gutter_tv.setGravity(Gravity.RIGHT | Gravity.TOP)
            gutter_tv.setTextIsSelectable(False)
            gutter_box.addView(gutter_tv, LayoutHelper.createFrame(-2, -2))
            divider_v = View(context)
            divider_v.setBackgroundColor(as_java_color(with_alpha(outline_var, 100 if is_dark else 76)))
            code_tv = TextView(context)
            code_tv.setTextSize(TypedValue.COMPLEX_UNIT_DIP, 11)
            if mono_tf:
                code_tv.setTypeface(mono_tf)
            code_tv.setIncludeFontPadding(False)
            code_tv.setLineSpacing(float(0), float(1.2))
            self._set_text_color(code_tv, text_primary)
            code_tv.setPadding(dp(12), dp(10), dp(14), dp(10))
            try:
                code_tv.setTextIsSelectable(True)
            except Exception:
                pass
            display_lines = []
            line_limit = int(full_view.get(layer_idx, 400))
            if total_code_lines <= line_limit:
                line_limit = total_code_lines
            if total_code_lines > 150:
                threat_linenos = sorted([l for l in threat_lines_map.keys() if l > 0])
                w_rad = 5 if len(threat_linenos) > 10 else 8 if len(threat_linenos) > 5 else 12
                included_set = set()
                for t_l in threat_linenos:
                    for w in range(max(1, t_l - w_rad), min(total_code_lines + 1, t_l + w_rad + 1)):
                        included_set.add(w)
                for w in range(1, line_limit + 1):
                    included_set.add(w)
                last_inc = 0
                for cur_l in range(1, total_code_lines + 1):
                    if cur_l in included_set:
                        if last_inc > 0 and cur_l > last_inc + 1:
                            skipped_cnt = cur_l - last_inc - 1
                            display_lines.append((-1, f"... [{_tr('pv_skipped_lines_2', p0=skipped_cnt)}] ..."))
                        display_lines.append((cur_l, raw_lines[cur_l - 1]))
                        last_inc = cur_l
                if last_inc < total_code_lines:
                    skipped_cnt = total_code_lines - last_inc
                    display_lines.append((-1, f"... [{_tr('pv_skipped_lines', p0=skipped_cnt)}] ..."))
            else:
                display_lines = [(i, l) for i, l in enumerate(raw_lines, 1)]
            display_lines_ref[0] = display_lines
            g_parts = []
            c_parts = []
            g_spans = []
            c_spans = []
            line_s_offs = []
            g_off = 0
            c_off = 0
            for item in display_lines:
                line_i, line_str = item
                if line_i == -1:
                    g_txt = ' ...'
                    g_end = g_off + len(g_txt)
                    c_txt = line_str
                    c_len = len(c_txt) if c_txt.isascii() else len(c_txt.encode('utf-16-le')) >> 1
                    line_s_offs.append(c_off)
                    c_parts.append(c_txt)
                    c_off += c_len + 1
                    g_parts.append(g_txt)
                    g_off = g_end + 1
                    continue
                g_txt = f'{line_i:>4}'
                g_end = g_off + len(g_txt)
                c_txt = line_str if line_str else ' '
                if len(c_txt) > 280:
                    c_txt = c_txt[:280] + ' ... [TRUNCATED]'
                c_len = len(c_txt) if c_txt.isascii() else len(c_txt.encode('utf-16-le')) >> 1
                line_s_offs.append(c_off)
                if line_i in threat_lines_map:
                    th_i = threat_lines_map[line_i]
                    th_c = th_i.get('level') == 'CRITICAL'
                    fg_col = as_java_color(crit_fg if th_c else warn_fg)
                    bg_col = th_crit_col if th_c else th_warn_col
                    g_spans.append((g_off, g_end, g_end + 1, fg_col, bg_col))
                    tag_str = f"  [{th_i.get('rule', 'ALERT')}]"
                    tag_len = len(tag_str) if tag_str.isascii() else len(tag_str.encode('utf-16-le')) >> 1
                    b_start = c_off + c_len
                    b_end = b_start + tag_len
                    c_spans.append((c_off, b_start, b_end, fg_col, bg_col))
                    c_parts.append(c_txt + tag_str)
                    c_off = b_end + 1
                else:
                    c_parts.append(c_txt)
                    c_off += c_len + 1
                g_parts.append(g_txt)
                g_off = g_end + 1
            line_s_offs.append(c_off)
            g_full = '\n'.join(g_parts) + '\n'
            c_full = '\n'.join(c_parts) + '\n'
            if SpannableStringBuilder:
                try:
                    if g_spans:
                        g_sb = SpannableStringBuilder(g_full)
                        for gs, ge, g_bg_e, fg_col, bg_col in g_spans:
                            if ForegroundColorSpan:
                                g_sb.setSpan(ForegroundColorSpan(fg_col), gs, ge, SPAN_EXCLUSIVE_EXCLUSIVE)
                            if BackgroundColorSpan:
                                g_sb.setSpan(BackgroundColorSpan(bg_col), gs, g_bg_e, SPAN_EXCLUSIVE_EXCLUSIVE)
                        gutter_tv.setText(g_sb)
                    else:
                        gutter_tv.setText(g_full)
                    if c_spans:
                        c_sb = SpannableStringBuilder(c_full)
                        for cs, bs, be, fg_col, bg_col in c_spans:
                            if ForegroundColorSpan:
                                c_sb.setSpan(ForegroundColorSpan(fg_col), bs, be, SPAN_EXCLUSIVE_EXCLUSIVE)
                            if BackgroundColorSpan:
                                c_sb.setSpan(BackgroundColorSpan(bg_col), cs, be, SPAN_EXCLUSIVE_EXCLUSIVE)
                        code_tv.setText(c_sb)
                    else:
                        code_tv.setText(c_full)
                except Exception:
                    gutter_tv.setText(g_full)
                    code_tv.setText(c_full)
            else:
                gutter_tv.setText(g_full)
                code_tv.setText(c_full)
            editor_box.addView(gutter_box, LayoutHelper.createLinear(-2, -2))
            editor_box.addView(divider_v, LayoutHelper.createLinear(AndroidUtilitiesClass.dp(1), -1))
            if wrap_mode[0]:
                editor_box.addView(code_tv, LayoutHelper.createLinear(0, -2, 1.0))
                RunnableClass = find_class('java.lang.Runnable')
                if RunnableClass:

                    class GutterSync(dynamic_proxy(RunnableClass)):

                        def run(self_gs):
                            try:
                                layout = code_tv.getLayout()
                                if not layout or layout.getLineCount() <= total_code_lines + 1:
                                    return
                                v_starts = [0] * (total_code_lines + 1)
                                v_starts[0] = layout.getLineForOffset(line_s_offs[0])
                                v_starts[total_code_lines] = layout.getLineForOffset(max(0, line_s_offs[total_code_lines] - 1)) + 1
                                step_b = 32
                                for b_s in range(0, total_code_lines, step_b):
                                    b_e = min(total_code_lines, b_s + step_b)
                                    if b_e < total_code_lines:
                                        v_starts[b_e] = layout.getLineForOffset(line_s_offs[b_e])
                                    if v_starts[b_e] - v_starts[b_s] == b_e - b_s:
                                        for k in range(b_s + 1, b_e):
                                            v_starts[k] = v_starts[b_s] + (k - b_s)
                                    else:
                                        for k in range(b_s + 1, b_e):
                                            v_starts[k] = layout.getLineForOffset(line_s_offs[k])
                                new_g_parts = []
                                new_g_spans = []
                                ng_off = 0
                                for idx_0 in range(total_code_lines):
                                    l_idx = idx_0 + 1
                                    extra = max(0, v_starts[idx_0 + 1] - 1 - v_starts[idx_0])
                                    num_s = f'{l_idx:>4}'
                                    g_txt = num_s + '\n' * extra
                                    g_num_end = ng_off + len(num_s)
                                    g_tot_end = ng_off + len(g_txt)
                                    if l_idx in threat_lines_map:
                                        th_i = threat_lines_map[l_idx]
                                        th_c = th_i.get('level') == 'CRITICAL'
                                        fg_col = as_java_color(crit_fg if th_c else warn_fg)
                                        bg_col = th_crit_col if th_c else th_warn_col
                                        new_g_spans.append((ng_off, g_num_end, g_tot_end + 1, fg_col, bg_col))
                                    new_g_parts.append(g_txt)
                                    ng_off = g_tot_end + 1
                                new_g_full = '\n'.join(new_g_parts) + '\n'
                                if new_g_spans and SpannableStringBuilder:
                                    new_g_sb = SpannableStringBuilder(new_g_full)
                                    for gs, ge, g_bg_e, fg_col, bg_col in new_g_spans:
                                        if ForegroundColorSpan:
                                            new_g_sb.setSpan(ForegroundColorSpan(fg_col), gs, ge, SPAN_EXCLUSIVE_EXCLUSIVE)
                                        if BackgroundColorSpan:
                                            new_g_sb.setSpan(BackgroundColorSpan(bg_col), gs, g_bg_e, SPAN_EXCLUSIVE_EXCLUSIVE)
                                    gutter_tv.setText(new_g_sb)
                                else:
                                    gutter_tv.setText(new_g_full)
                            except Exception:
                                pass
                    code_tv.post(GutterSync())
            else:
                horiz_scroll = HorizontalScrollView(context)
                try:
                    horiz_scroll.setHorizontalScrollBarEnabled(True)
                except Exception:
                    pass
                horiz_scroll.addView(code_tv, LayoutHelper.createFrame(-2, -2))
                editor_box.addView(horiz_scroll, LayoutHelper.createLinear(0, -2, 1.0))
            code_view_ref[0] = code_tv
            vert_scroll.addView(editor_box, LayoutHelper.createFrame(-1, -2))
            code_card.setMinimumHeight(code_card_min_h)
            vert_scroll.setMinimumHeight(code_card_min_h)
            code_card.addView(vert_scroll, LayoutHelper.createFrame(-1, -1))
            content_box.addView(code_card, LayoutHelper.createLinear(-1, 0, 1.0))
            if total_code_lines > 150:
                more_tv = TextView(context)
                if line_limit < total_code_lines:
                    more_n = min(2000, total_code_lines - line_limit)
                    more_tv.setText(_tr('pv_show_more_of_lines', p0=more_n, p1=total_code_lines))
                else:
                    more_tv.setText(_tr('pv_collapse_code'))
                apply_m3_type(more_tv, 'label_large', pri, AndroidUtilitiesClass)
                more_tv.setGravity(Gravity.CENTER)
                more_tv.setClickable(True)
                more_tv.setPadding(dp(8), dp(10), dp(8), dp(2))

                class MoreLinesClickListener(dynamic_proxy(View.OnClickListener)):

                    def onClick(self_m, v):
                        try:
                            _vibrate(v)
                            if line_limit < total_code_lines:
                                full_view[layer_idx] = min(total_code_lines, line_limit + 2000)
                            else:
                                full_view[layer_idx] = 400
                            render_content(layer_idx)
                        finally:
                            del v
                more_tv.setOnClickListener(MoreLinesClickListener())
                content_box.addView(more_tv, LayoutHelper.createLinear(-1, -2))
            viewer_holder.setMinimumHeight(code_card_min_h)
            viewer_holder.addView(content_box, LayoutHelper.createFrame(-1, -1))
        if total_layers > 1:
            _style_tabs(0)
        viewer_holder.setMinimumHeight(code_card_min_h)
        root.addView(viewer_holder, LayoutHelper.createLinear(-1, 0, 1.0, 0, 0, 0, 12))
        r_out = float(dp(25))
        r_po = float(dp(22))
        close_frame = FrameLayout(context)
        close_bg = GradientDrawable()
        close_bg.setCornerRadii([r_out] * 8)
        close_bg.setColor(as_java_color(pri))
        close_frame.setBackground(_wrap_m3_ripple(close_bg, pri, [r_out] * 8, with_alpha(on_pri, 42)))
        close_frame.setClickable(True)
        close_frame.setFocusable(True)
        close_frame.setMinimumHeight(dp(50))
        close_txt = TextView(context)
        close_txt.setText(_tr('msg_close'))
        close_txt.setSingleLine(True)
        close_txt.setGravity(Gravity.CENTER)
        apply_m3_type(close_txt, 'label_large', on_pri, AndroidUtilitiesClass)
        close_frame.addView(close_txt, LayoutHelper.createFrame(-1, 50, Gravity.CENTER))
        attach_m3_spring(close_frame, close_bg, [r_out] * 8, [r_po] * 8, AndroidUtilitiesClass)

        class CloseClickListener(dynamic_proxy(View.OnClickListener)):

            def onClick(self_inner, v):
                try:
                    _vibrate(v)
                    sheet.dismiss()
                finally:
                    del v
        close_frame.setOnClickListener(CloseClickListener())
        root.addView(close_frame, LayoutHelper.createLinear(-1, 50, 0, 0, 0, 0, 0))
        try:
            sheet.setApplyTopPadding(False)
            sheet.setApplyBottomPadding(False)
        except Exception:
            pass

        class ViewerDismissListener(dynamic_proxy(find_class('android.content.DialogInterface$OnDismissListener'))):

            def onDismiss(self_d, d):
                try:
                    if active_scroll_anim[0]:
                        try:
                            active_scroll_anim[0].cancel()
                        except Exception:
                            pass
                        active_scroll_anim[0] = None
                    viewer_holder.removeAllViews()
                    root.removeAllViews()
                    tab_views.clear()
                except Exception:
                    pass
                finally:
                    del d
        try:
            sheet.setOnDismissListener(ViewerDismissListener())
        except Exception:
            pass
        sheet.setCustomView(root)
        sheet.show()
        RunnableInit = find_class('java.lang.Runnable')
        if RunnableInit:

            class InitRenderTask(dynamic_proxy(RunnableInit)):

                def run(self_ir):
                    try:
                        render_content(0)
                    except Exception:
                        pass
            viewer_holder.post(InitRenderTask())
        else:
            render_content(0)
    except Exception:
        pass
