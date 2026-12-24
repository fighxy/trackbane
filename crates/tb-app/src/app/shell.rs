//! Window chrome: title bar, grouped navigation, global protection control, status bar.

use gpui_kit::component::TitleBar;

use super::*;

impl AppView {
    pub(in crate::app) fn protection_button(&self, cx: &mut Context<Self>) -> AnyElement {
        self.protection_button_styled(false, cx)
    }

    fn protection_button_styled(&self, full_width: bool, cx: &mut Context<Self>) -> AnyElement {
        let (label, variant) = if self.protection_busy {
            ("Подождите…", ButtonVariant::Secondary)
        } else if self.protection.is_some() {
            ("Выключить защиту", ButtonVariant::Secondary)
        } else if full_width {
            ("Включить защиту", ButtonVariant::Secondary)
        } else {
            ("Включить защиту", ButtonVariant::Primary)
        };
        let enabled = !self.protection_busy;
        let button_id = if full_width {
            "sidebar-protection-toggle"
        } else {
            "protection-toggle"
        };
        let el = div()
            .id(button_id)
            .h(px(32.))
            .px_3()
            .rounded(px(5.))
            .border_1()
            .text_sm()
            .font_semibold()
            .flex()
            .items_center()
            .justify_center()
            .flex_none()
            .when(full_width, |el| el.w_full())
            .when(!enabled, |el| el.opacity(0.55));
        let (el, hover_bg) = match variant {
            ButtonVariant::Primary => (
                el.bg(rgb(PRIMARY))
                    .border_color(rgb(PRIMARY))
                    .text_color(rgb(TEXT)),
                PRIMARY_HOVER,
            ),
            _ => (
                el.bg(rgb(PANEL_ALT))
                    .border_color(rgb(BORDER_STRONG))
                    .text_color(rgb(TEXT)),
                PANEL_HOVER,
            ),
        };
        if enabled {
            el.cursor_pointer()
                .hover(move |style| style.bg(rgb(hover_bg)))
                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                    this.toggle_protection(cx);
                    cx.notify();
                }))
                .child(label)
                .into_any_element()
        } else {
            el.child(label).into_any_element()
        }
    }

    fn nav_item(
        &self,
        section: Section,
        icon_name: IconName,
        label: &'static str,
        count: Option<usize>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let active = self.section == section;
        div()
            .id(SharedString::from(format!("nav-{label}")))
            .w_full()
            .h(px(34.))
            .px_2()
            .rounded(px(5.))
            .cursor_pointer()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .bg(rgb(if active { PANEL_ALT } else { SIDEBAR }))
            .when(!active, |el| {
                el.hover(|style| style.bg(rgb(PANEL)).text_color(rgb(TEXT)))
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.section = section;
                cx.notify();
            }))
            .child(icon(
                icon_name,
                16.,
                if active { ACCENT_TEXT } else { MUTED },
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_sm()
                    .font_medium()
                    .text_color(rgb(if active { TEXT } else { MUTED }))
                    .child(label),
            )
            .when_some(count, |el, count| {
                if count > 0 {
                    el.child(
                        div()
                            .px_2()
                            .rounded(px(4.))
                            .bg(rgb(if section == Section::Rules {
                                BLOCK_SOFT
                            } else {
                                PANEL_HOVER
                            }))
                            .text_color(rgb(if section == Section::Rules {
                                BLOCK
                            } else {
                                MUTED
                            }))
                            .text_xs()
                            .child(count.to_string()),
                    )
                } else {
                    el
                }
            })
            .into_any_element()
    }

    fn nav_caption(text: &'static str) -> Div {
        div()
            .px_2()
            .pt_3()
            .pb_1()
            .text_xs()
            .font_medium()
            .text_color(rgb(SUBTLE))
            .child(text)
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> AnyElement {
        let (status_text, status_color, info_text) = if self.protection_busy {
            (
                "Переключение…".to_owned(),
                WARN,
                "Применяются настройки".to_owned(),
            )
        } else if let Some(protection) = &self.protection {
            (
                format!("Защита · {}", protection.mode().label()),
                ALLOW,
                format!(
                    "Блок: {} · разреш.: {}",
                    self.store.total_blocked(),
                    self.store.total_allowed()
                ),
            )
        } else {
            (
                "Защита выключена".to_owned(),
                MUTED,
                "DNS не переключён".to_owned(),
            )
        };

        div()
            .flex()
            .flex_col()
            .w(px(208.))
            .h_full()
            .flex_none()
            .bg(rgb(SIDEBAR))
            .border_r_1()
            .border_color(rgb(BORDER))
            .px_2()
            .py_2()
            .child(Self::nav_caption("Мониторинг"))
            .child(self.nav_item(
                Section::Dashboard,
                IconName::LayoutDashboard,
                "Обзор",
                None,
                cx,
            ))
            .child(self.nav_item(
                Section::Processes,
                IconName::AppWindow,
                "Процессы",
                None,
                cx,
            ))
            .child(self.nav_item(
                Section::Activity,
                IconName::Activity,
                "Активность",
                None,
                cx,
            ))
            .child(self.nav_item(
                Section::Stats,
                IconName::ChartColumn,
                "Статистика",
                None,
                cx,
            ))
            .child(Self::nav_caption("Управление"))
            .child(self.nav_item(
                Section::Rules,
                IconName::ListFilter,
                "Правила",
                Some(self.suspicious.len()),
                cx,
            ))
            .child(self.nav_item(Section::Dns, IconName::Globe, "DNS", None, cx))
            .child(self.nav_item(Section::Settings, IconName::Settings, "Настройки", None, cx))
            .child(div().flex_1())
            .child(
                div()
                    .m_1()
                    .p_3()
                    .rounded(px(6.))
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(status_label(status_text, status_color))
                    .child(div().text_xs().text_color(rgb(SUBTLE)).child(info_text))
                    .child(self.protection_button_styled(true, cx)),
            )
            .into_any_element()
    }

    fn main_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let content = match self.section {
            Section::Dashboard => self.view_dashboard(cx),
            Section::Processes => self.view_processes(cx),
            Section::Activity => self.view_activity(cx),
            Section::Rules => self.view_analytics(cx),
            Section::Stats => self.view_stats(cx),
            Section::Dns => self.view_dns(cx),
            Section::Settings => self.view_settings(cx),
        };
        div()
            .id("main-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .h_full()
            .overflow_y_scroll()
            .child(div().w_full().max_w(px(1440.)).p_5().child(content))
            .into_any_element()
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_client_decorated = matches!(
            window.window_decorations(),
            gpui_kit::Decorations::Client { .. }
        );
        let (bar_status, bar_color) = if self.protection_busy {
            ("Переключение защиты…", WARN)
        } else if let Some(protection) = &self.protection {
            (protection.mode().label(), ALLOW)
        } else {
            ("Защита выключена", MUTED)
        };

        let title_bar = TitleBar::new()
            .bg(rgb(SIDEBAR))
            .border_color(rgb(BORDER))
            .text_color(rgb(TEXT))
            .child(
                div()
                    .w_full()
                    .h_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .pl_2()
                    .pr_4()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(icon(IconName::ShieldCheck, 16., ACCENT_TEXT))
                            .child(div().text_sm().font_semibold().child("Trackbane"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .child(format!("v{}", env!("CARGO_PKG_VERSION"))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .pr_2()
                            .child(dot(bar_color))
                            .child(div().text_xs().text_color(rgb(MUTED)).child(bar_status)),
                    ),
            );

        div()
            .flex()
            .flex_col()
            .w_full()
            .h_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .when(is_client_decorated, |el| el.child(title_bar))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.sidebar(cx))
                    .child(self.main_panel(cx)),
            )
            .child(
                div()
                    .h(px(26.))
                    .w_full()
                    .px_4()
                    .flex_none()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .bg(rgb(SIDEBAR))
                    .border_t_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .truncate()
                            .child(self.db_status.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(SUBTLE))
                            .flex_none()
                            .child(format!(
                                "{} · данные хранятся локально",
                                self.profile.computer_name
                            )),
                    ),
            )
    }
}
