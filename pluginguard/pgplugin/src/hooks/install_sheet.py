import os
import time
import threading
import re
import json
from typing import List, Dict, Any, Tuple, Optional
from base_plugin import MethodHook, HookResult, HookStrategy
from android.view import View
from java import dynamic_proxy
from ui.bulletin import BulletinHelper
from client_utils import get_last_fragment
from ..compat.reflection import (
    find_class, _get_field_deep, _set_field_deep, _invoke_method_deep,
    _extract_file_path_from_any, _extract_path_from_object, _resolve_full_msg_path
)
from ..views.styling import (
    as_java_color, with_alpha, _theme_color, _get_monet_or_theme_accent,
    _is_dark_theme, _adjust_luminance, _get_m3_surface_container, _set_drawable_color,
    _set_drawable_stroke, _set_text_color, _set_background_color, _set_color_filter,
    _apply_icon_to_view, _create_vector_drawable, _make_button_bg, _get_theme_provider,
    _find_install_button_pair, _find_view_pair, _create_confirmation_card
)
from ..views.report_sheet import _show_report_bottom_sheet
from ..core.elyx_scanner import _is_elyx_plugin, _perform_file_scan, _file_hash
from ..core.cache_db import _get_cached_scan_result
from ..methods import (
    get_pg_instance, _tr, _plural_threats, _vibrate, _vibrate_tap, _vibrate_spring,
    _start_spring_waiting_haptic, _stop_spring_waiting_haptic, run_on_ui_thread
)
from .sheet_state import _pending_file_path, _install_sheet_ids, _sheet_orig_listeners, _modified_guard_sheets, _verified_guard_sheets, get_sheet_id
_sig_checked_hashes = set()
_sig_verified_hashes = set()
_sig_failed_hashes = set()

def _is_trusted_source(self, sheet, args):
    return self._is_plugin_trusted(sheet, args)

def _is_kpm_present(self, sheet=None, install_btn=None) -> bool:
    if install_btn and hasattr(install_btn, 'getParent'):
        p = install_btn.getParent()
        if p:
            tag = str(getattr(p, 'getTag', lambda: '')() or '')
            if tag == 'kpm_split_container':
                return True
            if hasattr(p, 'getOrientation') and p.getOrientation() == 0:
                return True
    if sheet:
        for fld in ['bottomContainer', 'customView', 'sheetContainer', 'containerView']:
            root = self._get_field_deep(sheet, fld)
            if root and hasattr(root, 'findViewWithTag'):
                try:
                    if root.findViewWithTag('kpm_split_container') is not None:
                        return True
                except Exception:
                    pass
    try:
        PluginsController = find_class('com.exteragram.messenger.plugins.PluginsController')
        if PluginsController:
            inst = PluginsController.getInstance()
            if inst and hasattr(inst, 'plugins') and inst.plugins:
                if inst.plugins.containsKey('kangel_plugins_manager'):
                    return True
    except BaseException:
        pass
    return False

def _is_kpm_active(self) -> bool:
    try:
        for p in ['com.exteragram.messenger.plugins.PluginsController', 'org.telegram.messenger.plugins.PluginsController']:
            PC = find_class(p)
            if PC:
                inst = PC.getInstance()
                if inst and hasattr(inst, 'plugins') and inst.plugins:
                    if inst.plugins.containsKey('kangel_plugins_manager'):
                        return True
    except BaseException:
        pass
    return False

def _track_hooks(self, hooks):
    if not hooks:
        return
    if isinstance(hooks, (list, tuple, set)):
        for h in hooks:
            if h:
                self._installed_hooks.append(h)
    else:
        self._installed_hooks.append(hooks)

def _suppress_sheet_analysis(self, sheet):
    if not sheet:
        return
    self._disable_extera_analysis()
    try:
        self._set_field_deep(sheet, 'analysisRunning', False)
        self._set_field_deep(sheet, 'riskAcknowledged', True)
    except Exception:
        pass
    try:
        sec = self._get_field_deep(sheet, 'analysisSection')
        if sec:
            if hasattr(sec, 'setDisabled'):
                sec.setDisabled()
            try:
                self._set_field_deep(sec, 'state', 4)
            except Exception:
                pass
    except Exception:
        pass
    try:
        task = self._get_field_deep(sheet, 'analysisTask')
        if task and hasattr(task, 'cancel'):
            task.cancel()
        self._set_field_deep(sheet, 'analysisTask', None)
    except Exception:
        pass

def _on_sheet_created_native(self, sheet):
    if not sheet:
        return
    if not self._is_kpm_active():
        self._suppress_sheet_analysis(sheet)
    saved_path = self._extract_file_path_from_any(sheet, [])
    if saved_path:
        sid = get_sheet_id(sheet)
        if sid:
            _install_sheet_ids[sid] = saved_path
    self._inject_guard_ui(sheet, [], 0)

def _is_etg_native_trusted(self, sheet, args=None) -> bool:
    candidates = []
    seen_ids = set()

    def _push(obj):
        if obj is None:
            return
        oid = get_sheet_id(obj)
        if oid in seen_ids:
            return
        seen_ids.add(oid)
        candidates.append(obj)

    sub_flds = ('params', 'installParams', 'pluginInstallParams', 'validationResult', 'validation', 'plugin', 'messageObject', 'source', 'channel')
    if sheet is not None:
        _push(sheet)
        for fld in sub_flds:
            try:
                v = self._get_field_deep(sheet, fld) or getattr(sheet, fld, None)
                if v is not None:
                    _push(v)
                    for nf in ('validationResult', 'validation', 'params', 'source', 'channel'):
                        try:
                            nv = self._get_field_deep(v, nf) or getattr(v, nf, None)
                            if nv is not None:
                                _push(nv)
                        except Exception:
                            pass
            except Exception:
                pass
    if args:
        for a in args:
            if a is not None:
                _push(a)
                for fld in ('params', 'installParams', 'pluginInstallParams', 'validationResult', 'validation', 'plugin', 'source'):
                    try:
                        v = self._get_field_deep(a, fld) or getattr(a, fld, None)
                        if v is not None:
                            _push(v)
                    except Exception:
                        pass
    m_names = ('isTrusted', 'getTrusted', 'isChannelTrusted', 'getChannelTrusted', 'isSourceTrusted', 'getSourceTrusted', 'isTrustedSource', 'getTrustedSource', 'isVerifiedSource')
    f_names = ('trusted', 'isTrusted', 'is_trusted', 'channelTrusted', 'isChannelTrusted', 'sourceTrusted', 'isSourceTrusted', 'trustedSource', 'isTrustedSource')
    for c in candidates:
        for m in m_names:
            if hasattr(c, m):
                try:
                    res = getattr(c, m)()
                    if hasattr(res, 'booleanValue'):
                        res = bool(res.booleanValue())
                    if res is True or res == 1:
                        return True
                except Exception:
                    pass
        for fld in f_names:
            try:
                val = self._get_field_deep(c, fld) or getattr(c, fld, None)
                if hasattr(val, 'booleanValue'):
                    val = bool(val.booleanValue())
                if val is True or val == 1:
                    return True
            except Exception:
                pass
    if sheet is not None:
        try:
            hv = self._get_field_deep(sheet, 'headerView') or self._get_field_deep(sheet, 'actionsPill')
            if hv is not None:
                stk = [hv]
                vis = 0
                while stk and vis < 40:
                    cur = stk.pop()
                    vis += 1
                    if hasattr(cur, 'getText'):
                        try:
                            tx = str(cur.getText() or '').strip()
                            if tx in ('Надёжный источник', 'Надежный источник', 'Trusted source', 'Trusted Source'):
                                tc = int(cur.getCurrentTextColor()) if hasattr(cur, 'getCurrentTextColor') else 0
                                tr = (tc >> 16) & 255
                                tg = (tc >> 8) & 255
                                if tg > tr + 12 or tc == 0:
                                    return True
                        except Exception:
                            pass
                    if hasattr(cur, 'getChildCount'):
                        try:
                            for idx_c in range(cur.getChildCount()):
                                ch = cur.getChildAt(idx_c)
                                if ch is not None:
                                    stk.append(ch)
                        except Exception:
                            pass
        except Exception:
            pass
    return False

def _check_is_kpm_topic_69_context(self, frag=None, second=None) -> bool:
    if not frag and (not second):
        return False
    is_kpm = False
    is_top69 = False
    chat = None
    if frag:
        try:
            if hasattr(frag, 'getCurrentChat'):
                chat = frag.getCurrentChat()
        except Exception:
            pass
        if not chat:
            chat = self._get_field_deep(frag, 'currentChat') or self._invoke_method_deep(frag, 'getCurrentChat')
    if not chat and second:
        try:
            if hasattr(second, 'getChat'):
                chat = second.getChat()
        except Exception:
            pass
        if not chat:
            chat = self._get_field_deep(second, 'chat') or self._invoke_method_deep(second, 'getChat')
    if chat is not None:
        uname = str(self._get_field_deep(chat, 'username') or getattr(chat, 'username', '') or '').lower()
        title = str(self._get_field_deep(chat, 'title') or getattr(chat, 'title', '') or '').lower()
        if 'kangel' in uname or 'kangel' in title:
            is_kpm = True
        if not is_kpm:
            unames = self._get_field_deep(chat, 'usernames') or getattr(chat, 'usernames', None)
            if unames is not None:
                try:
                    for u in unames:
                        u_str = str(self._get_field_deep(u, 'username') or getattr(u, 'username', '') or '').lower()
                        if 'kangel' in u_str:
                            is_kpm = True
                            break
                except Exception:
                    pass
    if frag:
        try:
            if hasattr(frag, 'getTopicId') and int(frag.getTopicId()) == 69:
                is_top69 = True
        except Exception:
            pass
        if not is_top69:
            try:
                if hasattr(frag, 'getThreadId') and int(frag.getThreadId()) == 69:
                    is_top69 = True
            except Exception:
                pass
        if not is_top69:
            tid = self._invoke_method_deep(frag, 'getTopicId') or self._invoke_method_deep(frag, 'getThreadId') or self._get_field_deep(frag, 'threadMessageId')
            if tid is not None:
                try:
                    if int(tid) == 69:
                        is_top69 = True
                except Exception:
                    pass
        if not is_top69:
            ft = self._get_field_deep(frag, 'forumTopic')
            if ft:
                ft_id = self._get_field_deep(ft, 'id') or self._get_field_deep(ft, 'f1325id')
                if ft_id is not None:
                    try:
                        if int(ft_id) == 69:
                            is_top69 = True
                    except Exception:
                        pass
                ft_t = str(self._get_field_deep(ft, 'title') or getattr(ft, 'title', '') or '').lower()
                if 'релиз' in ft_t or 'release' in ft_t:
                    is_top69 = True
        if not is_top69:
            av = self._get_field_deep(frag, 'avatarContainer')
            if av:
                ttv = av.getTitleTextView() if hasattr(av, 'getTitleTextView') else self._get_field_deep(av, 'titleTextView')
                if ttv:
                    av_t = str(ttv.getText() if hasattr(ttv, 'getText') else '').lower()
                    if 'релиз' in av_t or 'release' in av_t:
                        is_top69 = True
    if not is_top69 and second:
        try:
            if hasattr(second, 'getTopicId') and int(second.getTopicId()) == 69:
                is_top69 = True
        except Exception:
            pass
        if not is_top69:
            try:
                if hasattr(second, 'getReplyToMsgId') and int(second.getReplyToMsgId()) == 69:
                    is_top69 = True
            except Exception:
                pass
        if not is_top69:
            m_tid = self._invoke_method_deep(second, 'getTopicId') or self._get_field_deep(second, 'topicId')
            if m_tid is not None:
                try:
                    if int(m_tid) == 69:
                        is_top69 = True
                except Exception:
                    pass
        if not is_top69:
            owner = self._get_field_deep(second, 'messageOwner') or getattr(second, 'messageOwner', None)
            if owner:
                rep = self._get_field_deep(owner, 'reply_to') or getattr(owner, 'reply_to', None)
                if rep:
                    top_id = self._get_field_deep(rep, 'reply_to_top_id') or getattr(rep, 'reply_to_top_id', None)
                    msg_id = self._get_field_deep(rep, 'reply_to_msg_id') or getattr(rep, 'reply_to_msg_id', None)
                    if top_id is not None and int(top_id) == 69 or (msg_id is not None and int(msg_id) == 69):
                        is_top69 = True
                fwd = self._get_field_deep(owner, 'fwd_from') or getattr(owner, 'fwd_from', None)
                if fwd and (not is_top69):
                    for sf in ('saved_from_msg_id', 'channel_post', 'saved_from_topic_id'):
                        sf_id = self._get_field_deep(fwd, sf) or getattr(fwd, sf, None)
                        if sf_id is not None and int(sf_id) == 69:
                            is_top69 = True
                            break
    return is_kpm and is_top69
_check_message_is_kpm_topic_69 = _check_is_kpm_topic_69_context

def _resolve_sheet_file(self, sheet, saved_args=None):
    p = None
    try:
        p = self._extract_file_path_from_any(sheet, saved_args)
    except Exception:
        p = None
    if not p:
        try:
            p = self._resolve_full_msg_path(sheet)
        except Exception:
            p = None
    if p and os.path.exists(p):
        return p
    return None

def _is_kpm_hash_verified(self, path) -> bool:
    try:
        if not path or not os.path.exists(path):
            return False
        h = _file_hash(path)
        if not h:
            return False
        if h in _sig_verified_hashes:
            return True
        if h in _sig_failed_hashes:
            return False
        from ..core.signature import catalog_verdict_cached, read_plugin_id
        verdict = catalog_verdict_cached(read_plugin_id(path), h)
        if verdict == 'verified':
            _sig_verified_hashes.add(h)
            return True
        if verdict == 'failed':
            _sig_failed_hashes.add(h)
        return False
    except Exception:
        return False

def _is_kpm_topic_trusted(self, sheet, args=None) -> bool:
    try:
        p = self._resolve_sheet_file(sheet, args)
        return self._is_kpm_hash_verified(p)
    except Exception:
        return False

def _is_plugin_trusted(self, sheet, args=None) -> bool:
    if not sheet and not args:
        return False
    try:
        if self._is_etg_native_trusted(sheet, args):
            return True
    except BaseException:
        pass
    try:
        if self._is_kpm_topic_trusted(sheet, args):
            return True
    except BaseException:
        pass
    return False

def _unlock_trusted_install(self, sheet, is_kpm=None):
    if not sheet:
        return
    sid = get_sheet_id(sheet)
    install_btn = self._get_field_deep(sheet, 'button')
    if not install_btn and hasattr(sheet, 'getContainerView'):
        try:
            cv = sheet.getContainerView()
            if cv:
                f_btn, _ = self._find_install_button_pair(cv)
                if f_btn:
                    install_btn = f_btn
        except Exception:
            pass
    if install_btn:
        try:
            prev_tag = str(install_btn.getTag() or '') if hasattr(install_btn, 'getTag') else ''
            was_blocked = prev_tag == 'pg_blocked' or (sid is not None and sid in _sheet_orig_listeners)
            install_btn.setTag('pg_verified')
            install_btn.setEnabled(True)
            install_btn.setClickable(True)
            install_btn.setAlpha(1.0)
            if was_blocked:
                orig_listener = _sheet_orig_listeners.pop(sid, None) if sid is not None else None
                if orig_listener is not None:
                    install_btn.setOnClickListener(orig_listener)
                if hasattr(sheet, 'restoreButtonText'):
                    try:
                        sheet.restoreButtonText(False)
                    except Exception:
                        pass
                else:
                    is_up = bool(self._get_field_deep(sheet, 'isUpdate') or getattr(sheet, 'isUpdate', False))
                    self._safe_set_text(install_btn, _tr('elyx_update') if is_up else _tr('elyx_install'))
        except Exception:
            pass
    target_container = self._get_field_deep(sheet, 'bottomContainer')
    if not target_container and install_btn and hasattr(install_btn, 'getParent'):
        try:
            target_container = install_btn.getParent()
        except Exception:
            pass
    if target_container and hasattr(target_container, 'findViewWithTag') and hasattr(target_container, 'removeView'):
        for rm_tag in ('pg_analyze_btn', 'pg_report_btn', 'pg_confirm_card'):
            try:
                rv = target_container.findViewWithTag(rm_tag)
                if rv:
                    target_container.removeView(rv)
            except Exception:
                pass
    try:
        kpm_flag = self._is_kpm_topic_trusted(sheet) if is_kpm is None else bool(is_kpm)
        self._show_kpm_sign_notice(sheet, is_kpm=kpm_flag)
    except Exception:
        pass

def _check_kpm_signature_async(self, sheet, resolved_path=None):
    if not sheet:
        return
    path = resolved_path if (resolved_path and os.path.exists(resolved_path)) else self._resolve_sheet_file(sheet)
    if not path or not os.path.exists(path):
        return
    f_hash = _file_hash(path)
    if not f_hash or f_hash in _sig_verified_hashes or f_hash in _sig_failed_hashes or f_hash in _sig_checked_hashes:
        return
    _sig_checked_hashes.add(f_hash)

    def worker():
        try:
            from ..core.signature import catalog_verdict, read_plugin_id
            pid = read_plugin_id(path)
            verdict = catalog_verdict(pid, f_hash)
            if verdict == 'failed':
                _sig_failed_hashes.add(f_hash)
                return
            if verdict != 'verified':
                _sig_checked_hashes.discard(f_hash)
                return
            _sig_verified_hashes.add(f_hash)

            def unlock():
                try:
                    self._unlock_trusted_install(sheet, is_kpm=True)
                except Exception:
                    pass
            run_on_ui_thread(unlock)
        except Exception:
            pass
    threading.Thread(target=worker, daemon=True).start()

def _show_kpm_sign_notice(self, sheet, is_kpm: bool=True):
    if not sheet:
        return
    try:
        tc = self._get_field_deep(sheet, 'bottomContainer')
        ib = self._get_field_deep(sheet, 'button')
        if not tc and ib and hasattr(ib, 'getParent'):
            try:
                tc = ib.getParent()
            except Exception:
                pass
        if not tc:
            return
        msg_txt = _tr('guard_kpm_signature_matches_no_check') if is_kpm else _tr('guard_trusted_source_no_check_required')
        if hasattr(tc, 'findViewWithTag'):
            ex = tc.findViewWithTag('pg_kpm_sign_notice')
            if ex is not None:
                if hasattr(ex, 'setText'):
                    ex.setText(msg_txt)
                return
        TextView = find_class('android.widget.TextView')
        GradientDrawable = find_class('android.graphics.drawable.GradientDrawable')
        AU = find_class('org.telegram.messenger.AndroidUtilities')
        LLP = find_class('android.widget.LinearLayout$LayoutParams')
        Gravity = find_class('android.view.Gravity')
        Theme = find_class('org.telegram.ui.ActionBar.Theme')
        if not TextView or not GradientDrawable or not LLP:
            return
        ctx = None
        try:
            ctx = tc.getContext()
        except Exception:
            ctx = sheet.getContext()
        _dp = AU.dp if AU else (lambda v: int(v * 2.5))
        _green = self._theme_color(Theme, getattr(Theme, 'key_windowBackgroundWhiteGreenText', None), 4283215696, None) if Theme else 4283215696
        notice = TextView(ctx)
        notice.setTag('pg_kpm_sign_notice')
        notice.setText(msg_txt)
        notice.setTextSize(1, 13.0)
        if AU and hasattr(AU, 'bold'):
            try:
                notice.setTypeface(AU.bold())
            except Exception:
                pass
        notice.setGravity(Gravity.CENTER if Gravity else 17)
        notice.setPadding(_dp(12), _dp(6), _dp(12), _dp(6))
        self._set_text_color(notice, _green)
        bg = GradientDrawable()
        bg.setCornerRadius(float(_dp(20)))
        self._set_drawable_color(bg, with_alpha(_green, 25))
        notice.setBackground(bg)
        lp = LLP(-1, -2)
        lp.topMargin = _dp(8)
        lp.bottomMargin = _dp(4)
        if ib and hasattr(ib, 'getLayoutParams'):
            try:
                ib_lp = ib.getLayoutParams()
                if ib_lp and hasattr(ib_lp, 'leftMargin') and ib_lp.leftMargin > 0:
                    lp.leftMargin = ib_lp.leftMargin
                    lp.rightMargin = ib_lp.rightMargin
            except Exception:
                pass
        tc.addView(notice, lp)
    except Exception:
        pass

def _block_unverified_install(self, install_btn, sheet=None):
    cur_sheet = sheet or getattr(self, '_current_sheet', None)
    if not cur_sheet or not install_btn:
        return
    if self._is_plugin_trusted(cur_sheet):
        try:
            install_btn.setTag('pg_verified')
            install_btn.setEnabled(True)
            install_btn.setClickable(True)
            install_btn.setAlpha(1.0)
        except Exception:
            pass
        return
    if getattr(install_btn, 'getTag', None):
        try:
            t = str(install_btn.getTag() or '')
            if t in ('pg_blocked', 'pg_verified'):
                return
        except Exception:
            pass
    resolved_path = self._resolve_full_msg_path(cur_sheet)
    if resolved_path and os.path.exists(resolved_path):
        try:
            f_hash = _file_hash(resolved_path)
            cached_res = self._get_cached_scan_result(f_hash) if f_hash else None
            if cached_res:
                c_reports, c_stats = cached_res
                sc, _ = self._calculate_security_score(c_reports, c_stats)
                if sc >= 40 and (not any((r.get('level') == 'CRITICAL' for r in c_reports))):
                    install_btn.setTag('pg_verified')
                    install_btn.setEnabled(True)
                    install_btn.setClickable(True)
                    install_btn.setAlpha(1.0)
                    return
        except Exception:
            pass
    try:
        sid_b = get_sheet_id(cur_sheet)
        if sid_b is not None and sid_b not in _sheet_orig_listeners:
            m_info = self._get_field_deep(install_btn, 'mListenerInfo')
            prev_l = self._get_field_deep(m_info, 'mOnClickListener') if m_info else self._get_field_deep(install_btn, 'mOnClickListener')
            if prev_l is not None:
                _sheet_orig_listeners[sid_b] = prev_l
        install_btn.setTag('pg_blocked')
        install_btn.setEnabled(False)
        install_btn.setClickable(False)
        install_btn.setAlpha(0.4)
        self._safe_set_text(install_btn, _tr('guard_plugin_not_verified'))

        class UnverifiedClick(dynamic_proxy(View.OnClickListener)):

            def onClick(self_inner, v):
                try:
                    frag = get_last_fragment()
                    if frag:
                        BulletinHelper.show_error(_tr('guard_verify_plugin_first'), frag)
                except Exception:
                    pass
                finally:
                    del v
        install_btn.setOnClickListener(UnverifiedClick())
    except Exception:
        pass

def _inject_guard_ui(self, sheet, saved_args=None, retry=0):
    if not sheet or retry > 5:
        return
    try:
        _t = self._is_plugin_trusted(sheet, saved_args)
    except Exception:
        _t = False
    if _t:
        try:
            self.log('[PluginGuard] _inject_guard_ui: trusted -> skip')
        except Exception:
            pass
        self._unlock_trusted_install(sheet)
        return
    target_container = self._get_field_deep(sheet, 'bottomContainer')
    install_btn = self._get_field_deep(sheet, 'button')
    if not target_container and install_btn and hasattr(install_btn, 'getParent'):
        try:
            target_container = install_btn.getParent()
        except Exception:
            pass
    if (not target_container or not install_btn) and hasattr(sheet, 'getContainerView'):
        try:
            cv = sheet.getContainerView()
            if cv:
                f_btn, f_parent = self._find_install_button_pair(cv)
                if not install_btn:
                    install_btn = f_btn
                if not target_container:
                    target_container = f_parent
        except Exception:
            pass
    if not target_container or not install_btn:
        if retry < 5:
            run_on_ui_thread(lambda: self._inject_guard_ui(sheet, saved_args, retry + 1))
        else:
            try:
                self.log(f'[PluginGuard] _inject_guard_ui: no container/btn (container={bool(target_container)} btn={bool(install_btn)})')
            except Exception:
                pass
        return
    if hasattr(target_container, 'findViewWithTag') and target_container.findViewWithTag('pg_analyze_btn') is not None:
        self._block_unverified_install(install_btn, sheet)
        return
    sid = get_sheet_id(sheet)
    resolved_path = self._resolve_sheet_file(sheet, saved_args)
    if not resolved_path and _pending_file_path[0]:
        resolved_path = _pending_file_path[0]
        _pending_file_path[0] = None
    if not resolved_path and sid and sid in _install_sheet_ids:
        resolved_path = _install_sheet_ids[sid]
    if resolved_path and sid:
        _install_sheet_ids[sid] = resolved_path
    if resolved_path and os.path.exists(resolved_path):
        if self._is_kpm_hash_verified(resolved_path):
            self._unlock_trusted_install(sheet, is_kpm=True)
            return
        try:
            self._check_kpm_signature_async(sheet, resolved_path)
        except Exception:
            pass
    try:
        ctx = target_container.getContext()
    except Exception:
        ctx = sheet.getContext()
    BWCV = find_class('org.telegram.ui.Stories.recorder.ButtonWithCounterView') or (install_btn.getClass() if install_btn and hasattr(install_btn, 'getClass') else None)
    if not BWCV:
        try:
            self.log('[PluginGuard] _inject_guard_ui: BWCV class not found')
        except Exception:
            pass
        return
    resources_provider = self._get_theme_provider(sheet)
    btn = None
    try:
        btn = BWCV(ctx, True, resources_provider)
    except Exception:
        try:
            btn = BWCV(ctx, resources_provider)
        except Exception:
            try:
                btn = BWCV(ctx)
            except Exception:
                pass
    if not btn:
        return
    try:
        btn.setRound()
    except Exception:
        pass
    cached_score = None
    cached_has_critical = False
    if resolved_path and os.path.exists(resolved_path):
        try:
            f_hash = _file_hash(resolved_path)
            if f_hash:
                cached_res = self._get_cached_scan_result(f_hash)
                if cached_res:
                    c_reports, c_stats = cached_res
                    cached_score, _ = self._calculate_security_score(c_reports, c_stats)
                    cached_has_critical = any((r.get('level') == 'CRITICAL' for r in c_reports)) or cached_score < 40
        except Exception:
            pass
    if cached_score is not None:
        btn.setText(f'PG: {cached_score}/100', False)
    else:
        btn.setText(_tr('guard_check_btn'), False)
    btn.setTag('pg_analyze_btn')
    self._current_analyze_btn = btn
    self._current_sheet = sheet
    self._current_install_btn = install_btn
    self._current_parent_layout = target_container
    is_update = False
    try:
        v_up = self._get_field_deep(sheet, 'isUpdate')
        if isinstance(v_up, bool):
            is_update = v_up
    except Exception:
        pass
    self._current_is_update = is_update
    orig_listener = None
    if install_btn:
        try:
            m_info = self._get_field_deep(install_btn, 'mListenerInfo')
            orig_listener = self._get_field_deep(m_info, 'mOnClickListener') if m_info else self._get_field_deep(install_btn, 'mOnClickListener')
        except Exception:
            pass
    self._current_orig_listener = orig_listener
    if sid is not None and orig_listener is not None and sid not in _sheet_orig_listeners:
        _sheet_orig_listeners[sid] = orig_listener
    if cached_score is not None:
        if cached_score >= 40 and (not cached_has_critical):
            self._current_scan_passed = True
            try:
                install_btn.setTag('pg_verified')
                install_btn.setEnabled(True)
                install_btn.setClickable(True)
                install_btn.setAlpha(1.0)
                self._safe_set_text(install_btn, _tr('elyx_update') if is_update else _tr('elyx_install'))
                if orig_listener:
                    install_btn.setOnClickListener(orig_listener)
            except Exception:
                pass
        else:
            self._current_scan_passed = False
            try:
                install_btn.setTag('pg_blocked')
                install_btn.setEnabled(False)
                install_btn.setClickable(False)
                install_btn.setAlpha(0.4)
                self._safe_set_text(install_btn, _tr('elyx_update_blocked') if is_update else _tr('elyx_installation_blocked'))
                btn_cls, lin_cls, theme_cls, util_cls, _, _ = self._get_ui_classes()
                if target_container:
                    self._create_confirmation_card(install_btn.getContext(), install_btn, orig_listener, target_container, lin_cls, util_cls, theme_cls)
            except Exception:
                pass
    else:
        self._block_unverified_install(install_btn, sheet)

    class GuardClick(dynamic_proxy(View.OnClickListener)):

        def __init__(self, guard_ref, sheet_ref):
            super().__init__()
            self.g = guard_ref
            self.s = sheet_ref

        def onClick(self, v):
            try:
                if getattr(self.g, '_is_scanning', False):
                    return
                _vibrate_spring(v.getContext() if hasattr(v, 'getContext') else None)
                p = self.g._resolve_full_msg_path(self.s)
                if p:
                    self.g._scan_file_and_show_alert(p)
                else:
                    Toast = find_class('android.widget.Toast')
                    if Toast:
                        Toast.makeText(v.getContext(), _tr('guard_plugin_downloading'), 0).show()
            except Exception:
                pass
            finally:
                del v
    btn.setOnClickListener(GuardClick(self, sheet))
    LLP = find_class('android.widget.LinearLayout$LayoutParams')
    AU = find_class('org.telegram.messenger.AndroidUtilities')
    dp48 = AU.dp(48) if AU else 120
    dp8 = AU.dp(8) if AU else 20
    dp4 = AU.dp(4) if AU else 10
    lp = LLP(-1, dp48) if LLP else None
    if not lp:
        return
    try:
        inst_lp = install_btn.getLayoutParams() if install_btn and hasattr(install_btn, 'getLayoutParams') else None
        if inst_lp and hasattr(inst_lp, 'leftMargin') and (inst_lp.leftMargin > 0):
            lp.leftMargin = inst_lp.leftMargin
            lp.rightMargin = inst_lp.rightMargin
        else:
            bg_pad = int(self._get_field_deep(sheet, 'backgroundPaddingLeft') or getattr(sheet, 'backgroundPaddingLeft', 0) or 0)
            margin_h = bg_pad + (AU.dp(12) if AU else 24)
            lp.leftMargin = margin_h
            lp.rightMargin = margin_h
    except Exception:
        pass
    lp.topMargin = dp8
    lp.bottomMargin = 0
    try:
        if inst_lp:
            inst_lp.bottomMargin = dp4
            install_btn.setLayoutParams(inst_lp)
    except Exception:
        pass
    split_container = target_container.findViewWithTag('kpm_split_container') if hasattr(target_container, 'findViewWithTag') else None
    idx = -1
    if split_container and hasattr(target_container, 'indexOfChild'):
        try:
            idx = target_container.indexOfChild(split_container)
        except Exception:
            idx = -1
    if idx < 0 and install_btn and hasattr(target_container, 'indexOfChild'):
        try:
            idx = target_container.indexOfChild(install_btn)
        except Exception:
            idx = -1
    if idx >= 0:
        target_container.addView(btn, idx + 1, lp)
    else:
        target_container.addView(btn, lp)
    try:
        self.log('[PluginGuard] _inject_guard_ui: check button added')
    except Exception:
        pass

def _hook_install_ui(self):
    plugin_inst = self
    try:
        self.log('[PluginGuard] _hook_install_ui called')
    except Exception:
        pass
    try:
        PPE = find_class('com.exteragram.messenger.plugins.PythonPluginsEngine')
        if PPE:

            class PPEHook(MethodHook):

                def before_hooked_method(self, param):
                    try:
                        if param.args and len(param.args) > 1:
                            p = plugin_inst._extract_path_from_object(param.args[1])
                            if p:
                                _pending_file_path[0] = p
                    except Exception:
                        pass
                    finally:
                        del param
            self._track_hooks(self.hook_all_methods(PPE, 'showInstallDialog', PPEHook()))
    except Exception:
        pass
    try:
        PC = find_class('com.exteragram.messenger.plugins.PluginsController')
        if PC:

            class PCHook(MethodHook):

                def before_hooked_method(self, param):
                    try:
                        if param.args:
                            for a in param.args:
                                p = plugin_inst._extract_path_from_object(a)
                                if p:
                                    _pending_file_path[0] = p
                                    break
                    except Exception:
                        pass
                    finally:
                        del param
            self._track_hooks(self.hook_all_methods(PC, 'showInstallDialog', PCHook()))
    except Exception:
        pass
    try:
        BS = find_class('org.telegram.ui.ActionBar.BottomSheet')
        if BS:

            class BSShowHook(MethodHook):

                def after_hooked_method(self, param):
                    try:
                        sheet = param.thisObject
                        if sheet:
                            c_name = sheet.getClass().getName()
                            if 'InstallPluginBottomSheet' in c_name or 'PluginInstallBottomSheet' in c_name:
                                if plugin_inst._is_plugin_trusted(sheet):
                                    run_on_ui_thread(lambda: plugin_inst._unlock_trusted_install(sheet))
                                else:
                                    run_on_ui_thread(lambda: plugin_inst._inject_guard_ui(sheet))
                    except Exception:
                        pass
                    finally:
                        del param
            self._track_hooks(self.hook_all_methods(BS, 'show', BSShowHook()))

            class BSDismissHook(MethodHook):

                def after_hooked_method(self, param):
                    try:
                        sheet = param.thisObject
                        if sheet:
                            c_name = sheet.getClass().getName()
                            if 'InstallPluginBottomSheet' in c_name or 'PluginInstallBottomSheet' in c_name:
                                plugin_inst._cleanup_sheet_views()
                    except Exception:
                        pass
                    finally:
                        del param
            self._track_hooks(self.hook_all_methods(BS, 'dismiss', BSDismissHook()))
            self._track_hooks(self.hook_all_methods(BS, 'dismissInternal', BSDismissHook()))
    except Exception:
        pass
    target_classes = ('com.exteragram.messenger.plugins.p019ui.components.InstallPluginBottomSheet', 'com.exteragram.messenger.plugins.ui.components.InstallPluginBottomSheet', 'com.exteragram.messenger.plugins.p027ui.components.InstallPluginBottomSheet', 'com.exteragram.messenger.plugins.ui.InstallPluginBottomSheet', 'com.exteragram.messenger.plugins.ui.PluginInstallBottomSheet')
    for cName in target_classes:
        try:
            IPBS = find_class(cName)
            if not IPBS:
                continue

            class IPBSHook(MethodHook):

                def before_hooked_method(self, param):
                    try:
                        if param.args:
                            p = plugin_inst._extract_file_path_from_any(None, param.args) or plugin_inst._extract_path_from_object(param.args[2] if len(param.args) > 2 else param.args[1] if len(param.args) > 1 else None)
                            if p:
                                _pending_file_path[0] = p
                    except Exception:
                        pass
                    finally:
                        del param

                def after_hooked_method(self, param):
                    try:
                        sheet = param.thisObject
                        args = list(param.args) if param.args else None
                        if sheet:
                            sid = get_sheet_id(sheet)
                            if sid:
                                p = plugin_inst._extract_file_path_from_any(sheet, args)
                                if not p and _pending_file_path[0]:
                                    p = _pending_file_path[0]
                                    _pending_file_path[0] = None
                                if p:
                                    _install_sheet_ids[sid] = p
                            if plugin_inst._is_plugin_trusted(sheet, args):
                                run_on_ui_thread(lambda: plugin_inst._unlock_trusted_install(sheet))
                            else:
                                run_on_ui_thread(lambda: plugin_inst._inject_guard_ui(sheet, args))
                    except Exception:
                        pass
                    finally:
                        del param
            self._track_hooks(self.hook_all_constructors(IPBS, IPBSHook()))

            class OnInstallClickHook(MethodHook):

                def before_hooked_method(self, param):
                    try:
                        sheet = param.thisObject
                        if sheet and (not plugin_inst._is_plugin_trusted(sheet)):
                            b = plugin_inst._get_field_deep(sheet, 'button')
                            is_ok = False
                            if b and hasattr(b, 'getTag'):
                                try:
                                    if str(b.getTag() or '') == 'pg_verified':
                                        is_ok = True
                                except Exception:
                                    pass
                            if not is_ok:
                                p = plugin_inst._resolve_full_msg_path(sheet)
                                if p and os.path.exists(p):
                                    try:
                                        fh = _file_hash(p)
                                        cr = plugin_inst._get_cached_scan_result(fh) if fh else None
                                        if cr:
                                            reps, stats = cr
                                            sc, _ = plugin_inst._calculate_security_score(reps, stats)
                                            if sc >= 40 and (not any((r.get('level') == 'CRITICAL' for r in reps))):
                                                is_ok = True
                                    except Exception:
                                        pass
                            if not is_ok:
                                param.setResult(None)
                                try:
                                    from client_utils import get_last_fragment
                                    frag = get_last_fragment()
                                    if frag:
                                        BulletinHelper.show_error(_tr('guard_verify_plugin_first'), frag)
                                except Exception:
                                    pass
                    except Exception:
                        pass
                    finally:
                        del param
            self._track_hooks(self.hook_all_methods(IPBS, 'onInstallClick', OnInstallClickHook()))
        except Exception:
            pass

def _cleanup_sheet_views(self):
    _stop_spring_waiting_haptic()
    self._is_scanning = False
    self._current_scan_passed = False
    self._current_is_update = False
    self._current_analyze_btn = None
    self._current_sheet = None
    self._current_chk_box = None
    self._current_install_btn = None
    self._current_parent_layout = None
    self._current_orig_listener = None
    self._current_kpm_split = None
    _pending_file_path[0] = None
    _install_sheet_ids.clear()
    _sheet_orig_listeners.clear()
    _modified_guard_sheets.clear()
    _verified_guard_sheets.clear()
    _sig_checked_hashes.clear()
    _sig_failed_hashes.clear()

def _disable_extera_analysis(self):
    for pkg in ['com.exteragram.messenger.ExteraConfig', 'com.exteragram.messenger.plugins.ExteraConfig']:
        try:
            cfg = find_class(pkg)
            if cfg:
                try:
                    if hasattr(cfg, 'setPluginsStaticAnalysis'):
                        cfg.setPluginsStaticAnalysis(False)
                except Exception:
                    pass
                for m in cfg.getDeclaredMethods():
                    if m.getName() == 'setPluginsStaticAnalysis':
                        try:
                            m.setAccessible(True)
                            try:
                                Boolean = find_class('java.lang.Boolean')
                                m.invoke(None, [Boolean.valueOf(False)])
                            except Exception:
                                m.invoke(None, [False])
                        except Exception:
                            pass
        except Exception:
            pass
