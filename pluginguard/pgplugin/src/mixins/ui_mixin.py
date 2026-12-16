from ..views.styling import _create_confirmation_card, _fix_sheet_navigation_bar, _theme_color, _get_monet_or_theme_accent, _is_dark_theme, _adjust_luminance, _get_m3_surface_container, _set_drawable_color, _set_drawable_stroke, _set_text_color, _set_background_color, _set_color_filter, _apply_icon_to_view, _create_vector_drawable, _make_button_bg, _get_theme_provider, _find_install_button_pair, _find_view_pair
from ..views.report_sheet import _show_report_bottom_sheet
from ..views.payload_viewer import _show_payload_viewer

class UIMixin:
    _show_report_bottom_sheet = _show_report_bottom_sheet
    _show_payload_viewer = _show_payload_viewer
    _create_confirmation_card = _create_confirmation_card
    _fix_sheet_navigation_bar = _fix_sheet_navigation_bar
    _theme_color = _theme_color
    _get_monet_or_theme_accent = _get_monet_or_theme_accent
    _is_dark_theme = _is_dark_theme
    _adjust_luminance = _adjust_luminance
    _get_m3_surface_container = _get_m3_surface_container
    _set_drawable_color = _set_drawable_color
    _set_drawable_stroke = _set_drawable_stroke
    _set_text_color = _set_text_color
    _set_background_color = _set_background_color
    _set_color_filter = _set_color_filter
    _apply_icon_to_view = _apply_icon_to_view
    _create_vector_drawable = _create_vector_drawable
    _make_button_bg = _make_button_bg
    _get_theme_provider = _get_theme_provider
    _find_install_button_pair = _find_install_button_pair
    _find_view_pair = _find_view_pair
