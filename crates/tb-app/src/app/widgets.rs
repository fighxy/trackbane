//! Small, consistent UI primitives shared by all screens.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ButtonVariant {
    Primary,
    Secondary,
    Ghost,
}

pub(super) fn icon(name: IconName, size: f32, color: u32) -> Icon {
    Icon::new(name).with_size(px(size)).text_color(rgb(color))
}

pub(super) fn panel() -> Div {
    div()
        .flex()
        .flex_col()
        .bg(rgb(PANEL))
        .border_1()
        .border_color(rgb(BORDER))
        .rounded(px(6.))
}

pub(super) fn panel_header(title: impl Into<SharedString>) -> Div {
    div()
        .h(px(46.))
        .w_full()
        .px_4()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .border_b_1()
        .border_color(rgb(BORDER))
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(rgb(TEXT))
                .child(title.into()),
        )
}

pub(super) fn page_header(title: &str, subtitle: &str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .min_w_0()
        .child(
            div()
                .text_xl()
                .font_semibold()
                .text_color(rgb(TEXT))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_sm()
                .text_color(rgb(MUTED))
                .child(subtitle.to_owned()),
        )
}

pub(super) fn page_header_row(title: &str, subtitle: &str) -> Div {
    div()
        .w_full()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_4()
        .child(page_header(title, subtitle))
}

pub(super) fn dot(color: u32) -> Div {
    div()
        .size(px(7.))
        .flex_none()
        .rounded(px(4.))
        .bg(rgb(color))
}

pub(super) fn status_label(text: impl Into<SharedString>, color: u32) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_2()
        .flex_none()
        .child(dot(color))
        .child(
            div()
                .flex_none()
                .text_xs()
                .text_color(rgb(color))
                .child(text.into()),
        )
}

pub(super) fn tag(text: impl Into<SharedString>, color: u32) -> Div {
    div()
        .px_2()
        .py_1()
        .rounded(px(4.))
        .bg(rgb(PANEL_ALT))
        .text_color(rgb(color))
        .text_xs()
        .font_medium()
        .flex_none()
        .child(text.into())
}

pub(super) fn divider() -> Div {
    div().h(px(1.)).w_full().bg(rgb(BORDER)).flex_none()
}

pub(super) fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    enabled: bool,
    cx: &mut Context<AppView>,
    handler: impl Fn(&mut AppView, &mut Context<AppView>) + 'static,
) -> AnyElement {
    let label: SharedString = label.into();
    let el = div()
        .id(id)
        .h(px(30.))
        .px_3()
        .rounded(px(5.))
        .border_1()
        .text_sm()
        .font_medium()
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .gap_1()
        .flex_none()
        .when(!enabled, |el| el.opacity(0.45));

    let el = match variant {
        ButtonVariant::Primary => el
            .bg(rgb(PRIMARY))
            .border_color(rgb(PRIMARY))
            .text_color(rgb(TEXT)),
        ButtonVariant::Secondary => el
            .bg(rgb(PANEL_ALT))
            .border_color(rgb(BORDER_STRONG))
            .text_color(rgb(TEXT)),
        ButtonVariant::Ghost => el
            .bg(transparent_black())
            .border_color(transparent_black())
            .text_color(rgb(MUTED)),
    };

    if enabled {
        let hover_bg = match variant {
            ButtonVariant::Primary => PRIMARY_HOVER,
            ButtonVariant::Secondary => PANEL_HOVER,
            ButtonVariant::Ghost => PANEL_HOVER,
        };
        el.cursor_pointer()
            .hover(move |style| style.bg(rgb(hover_bg)).text_color(rgb(TEXT)))
            .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                handler(this, cx);
                cx.notify();
            }))
            .child(label)
            .into_any_element()
    } else {
        el.child(label).into_any_element()
    }
}

pub(super) fn segment_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
    enabled: bool,
    cx: &mut Context<AppView>,
    handler: impl Fn(&mut AppView, &mut Context<AppView>) + 'static,
) -> AnyElement {
    button_segment_style(
        div()
            .id(id)
            .h(px(28.))
            .px_3()
            .rounded(px(4.))
            .text_sm()
            .font_medium()
            .flex()
            .items_center()
            .justify_center()
            .flex_none()
            .when(selected, |el| el.font_semibold())
            .when(!enabled, |el| el.opacity(0.45)),
        selected,
        enabled,
        cx,
        handler,
    )
    .child(label.into())
    .into_any_element()
}

fn button_segment_style(
    el: Stateful<Div>,
    selected: bool,
    enabled: bool,
    cx: &mut Context<AppView>,
    handler: impl Fn(&mut AppView, &mut Context<AppView>) + 'static,
) -> Stateful<Div> {
    let el = el
        .bg(rgb(if selected { PANEL_ALT } else { PANEL }))
        .text_color(rgb(if selected { TEXT } else { MUTED }));
    if enabled {
        el.cursor_pointer()
            .hover(|style| style.text_color(rgb(TEXT)))
            .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                handler(this, cx);
                cx.notify();
            }))
    } else {
        el
    }
}

pub(super) fn segment_group() -> Div {
    div()
        .p_1()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .rounded(px(6.))
        .bg(rgb(SIDEBAR))
        .border_1()
        .border_color(rgb(BORDER))
}

pub(super) fn switch(
    id: impl Into<ElementId>,
    accessibility_label: &str,
    checked: bool,
    enabled: bool,
    cx: &mut Context<AppView>,
    handler: impl Fn(&mut AppView, bool, &mut Context<AppView>) + 'static,
) -> Switch {
    Switch::new(id)
        .checked(checked)
        .with_size(Size::Small)
        .color(rgb(PRIMARY))
        .accessibility_label(accessibility_label.to_owned())
        .disabled(!enabled)
        .on_change(cx.listener(move |this, next: &bool, _window, cx| {
            handler(this, *next, cx);
            cx.notify();
        }))
}

pub(super) fn metrics_strip(items: Vec<(&'static str, String, u32)>) -> Div {
    let count = items.len();
    let mut row = div()
        .w_full()
        .flex()
        .flex_row()
        .items_stretch()
        .bg(rgb(PANEL))
        .border_1()
        .border_color(rgb(BORDER))
        .rounded(px(6.));
    for (index, (label, value, color)) in items.into_iter().enumerate() {
        row = row.child(
            div()
                .flex_1()
                .min_w_0()
                .px_4()
                .py_3()
                .when(index > 0, |cell| {
                    cell.border_l_1().border_color(rgb(BORDER))
                })
                .when(index == 0, |cell| cell.rounded_bl(px(5.)))
                .when(index + 1 == count, |cell| cell.rounded_br(px(5.)))
                .child(div().text_xs().text_color(rgb(MUTED)).child(label))
                .child(
                    div()
                        .mt_1()
                        .text_2xl()
                        .font_semibold()
                        .text_color(rgb(color))
                        .child(value),
                ),
        );
    }
    row
}

pub(super) fn empty_state(name: IconName, title: &str, detail: &str) -> Div {
    div()
        .w_full()
        .py_6()
        .px_4()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .child(
            div()
                .size(px(36.))
                .rounded(px(6.))
                .bg(rgb(PANEL_ALT))
                .flex()
                .items_center()
                .justify_center()
                .child(icon(name, 18., MUTED)),
        )
        .child(
            div()
                .mt_1()
                .text_sm()
                .font_semibold()
                .text_color(rgb(TEXT))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(MUTED))
                .child(detail.to_owned()),
        )
}
