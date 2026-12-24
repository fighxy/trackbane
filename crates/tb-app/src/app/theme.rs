//! Neutral, high-contrast palette for the desktop shell and gpui-kit controls.

use gpui_kit::component::Theme;
use gpui_kit::{App, px, rgb};

pub(super) const BG: u32 = 0x121417;
pub(super) const SIDEBAR: u32 = 0x17191d;
pub(super) const PANEL: u32 = 0x1a1d22;
pub(super) const PANEL_ALT: u32 = 0x20242b;
pub(super) const PANEL_HOVER: u32 = 0x252932;
pub(super) const BORDER: u32 = 0x2c313a;
pub(super) const BORDER_STRONG: u32 = 0x3d434f;
pub(super) const TEXT: u32 = 0xebedf0;
pub(super) const MUTED: u32 = 0x9ba1ac;
pub(super) const SUBTLE: u32 = 0x6f7682;

pub(super) const PRIMARY: u32 = 0x2f7d5b;
pub(super) const PRIMARY_HOVER: u32 = 0x38916b;
pub(super) const PRIMARY_SOFT: u32 = 0x1d342a;
pub(super) const ACCENT_TEXT: u32 = 0x67d6a4;
pub(super) const BLOCK: u32 = 0xe56860;
pub(super) const BLOCK_SOFT: u32 = 0x382224;
pub(super) const ALLOW: u32 = 0x4cc38a;
pub(super) const WARN: u32 = 0xd9a441;

pub(super) fn apply_theme(cx: &mut App) {
    Theme::update(cx, |theme| {
        let mut colors = theme.colors;
        colors.background = rgb(BG).into();
        colors.foreground = rgb(TEXT).into();
        colors.muted_foreground = rgb(MUTED).into();
        colors.border = rgb(BORDER).into();
        colors.input = rgb(BORDER_STRONG).into();
        colors.title_bar = rgb(SIDEBAR).into();
        colors.title_bar_border = rgb(BORDER).into();
        colors.sidebar = rgb(SIDEBAR).into();
        colors.sidebar_border = rgb(BORDER).into();
        colors.sidebar_foreground = rgb(MUTED).into();
        colors.sidebar_accent = rgb(PANEL_ALT).into();
        colors.sidebar_accent_foreground = rgb(TEXT).into();
        colors.primary = rgb(PRIMARY).into();
        colors.primary_hover = rgb(PRIMARY_HOVER).into();
        colors.primary_active = rgb(PRIMARY_HOVER).into();
        colors.primary_foreground = rgb(TEXT).into();
        colors.ring = rgb(PRIMARY).into();
        colors.selection = rgb(PRIMARY_SOFT).into();
        colors.caret = rgb(ACCENT_TEXT).into();
        colors.accent = rgb(PANEL_HOVER).into();
        colors.accent_foreground = rgb(TEXT).into();
        colors.muted = rgb(PANEL_ALT).into();
        colors.secondary = rgb(PANEL_ALT).into();
        colors.secondary_hover = rgb(PANEL_HOVER).into();
        colors.secondary_active = rgb(PANEL_ALT).into();
        colors.secondary_foreground = rgb(TEXT).into();
        colors.popover = rgb(PANEL).into();
        colors.popover_foreground = rgb(TEXT).into();
        colors.list = rgb(PANEL).into();
        colors.list_hover = rgb(PANEL_HOVER).into();
        colors.list_active = rgb(PRIMARY_SOFT).into();
        colors.list_active_border = rgb(PRIMARY).into();
        colors.switch = rgb(BORDER_STRONG).into();
        colors.switch_thumb = rgb(TEXT).into();
        colors.danger = rgb(BLOCK).into();
        colors.danger_foreground = rgb(BLOCK).into();
        colors.success = rgb(ALLOW).into();
        colors.success_foreground = rgb(ALLOW).into();
        colors.warning = rgb(WARN).into();
        colors.warning_foreground = rgb(WARN).into();
        colors.window_border = rgb(BORDER).into();
        theme.colors = colors;
        theme.radius = px(5.);
        theme.radius_lg = px(6.);
        theme.focus_ring = false;
    });
}
