use super::super::*;

impl AppView {
    fn dashboard_status_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let (title, subtitle, status_color, icon_color) = if self.protection_busy {
            (
                "Переключение защиты".to_owned(),
                "Применяются сетевые настройки, подождите.".to_owned(),
                WARN,
                WARN,
            )
        } else if let Some(protection) = &self.protection {
            (
                format!("Защита активна · {}", protection.mode().label()),
                "Системный DNS направлен в Trackbane, события поступают в реальном времени."
                    .to_owned(),
                ALLOW,
                ACCENT_TEXT,
            )
        } else {
            (
                "Защита выключена".to_owned(),
                "Трекеры и телеметрия сейчас не фильтруются.".to_owned(),
                MUTED,
                MUTED,
            )
        };

        let note = self
            .protection
            .as_ref()
            .and_then(|protection| protection.note())
            .map(str::to_owned);
        let status_message = self.status_message.clone();
        let mut panel = panel().w_full().overflow_hidden();
        panel = panel.child(
            div()
                .w_full()
                .p_4()
                .flex()
                .flex_row()
                .items_center()
                .gap_4()
                .child(
                    div()
                        .size(px(40.))
                        .flex_none()
                        .rounded(px(6.))
                        .bg(rgb(if self.protection.is_some() {
                            PRIMARY_SOFT
                        } else {
                            PANEL_ALT
                        }))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(IconName::ShieldCheck, 20., icon_color)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(dot(status_color))
                                .child(div().text_base().font_semibold().child(title)),
                        )
                        .child(div().text_sm().text_color(rgb(MUTED)).child(subtitle)),
                )
                .child(self.protection_button(cx)),
        );
        if note.is_some() || status_message.is_some() {
            let text = note.or(status_message).unwrap_or_default();
            panel = panel.child(divider()).child(
                div()
                    .px_4()
                    .py_2()
                    .w_full()
                    .text_xs()
                    .text_color(rgb(WARN))
                    .child(text),
            );
        }
        panel.into_any_element()
    }

    pub(in crate::app) fn view_dashboard(&self, cx: &mut Context<Self>) -> AnyElement {
        let processes = self.store.processes();
        let recent = self.store.recent(8);
        let blocked = self.store.total_blocked();
        let allowed = self.store.total_allowed();

        let mut process_rows = Vec::new();
        for (index, process) in processes.iter().take(7).enumerate() {
            let name = process.name.clone();
            let pid = process.pid;
            process_rows.push(
                div()
                    .id(SharedString::from(format!("dash-process-{index}-{pid}")))
                    .w_full()
                    .px_4()
                    .py_2()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .cursor_pointer()
                    .hover(|style| style.bg(rgb(PANEL_HOVER)))
                    .when(index > 0, |row| row.border_t_1().border_color(rgb(BORDER)))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        this.selected_process = Some((name.clone(), pid));
                        this.section = Section::Processes;
                        cx.notify();
                    }))
                    .child(icon(IconName::AppWindow, 15., MUTED))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_sm()
                                    .font_medium()
                                    .truncate()
                                    .child(process.name.clone()),
                            )
                            .child(div().text_xs().text_color(rgb(SUBTLE)).child(format!(
                                "PID {} · {} адресов",
                                process.pid, process.unique_hosts
                            ))),
                    )
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .text_color(rgb(if process.blocked > 0 {
                                        BLOCK
                                    } else {
                                        MUTED
                                    }))
                                    .child(process.blocked.to_string()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .child(format!("/ {}", process.allowed)),
                            ),
                    )
                    .into_any_element(),
            );
        }

        let mut event_rows = Vec::new();
        for (index, record) in recent.iter().enumerate() {
            let event = &record.event;
            let target = match event.port {
                Some(port) if port != 443 && port != 53 => format!("{}:{port}", event.host),
                _ => event.host.clone(),
            };
            event_rows.push(
                div()
                    .w_full()
                    .px_4()
                    .py_2()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .when(index > 0, |row| row.border_t_1().border_color(rgb(BORDER)))
                    .child(dot(match event.action {
                        Action::Block => BLOCK,
                        Action::Allow => ALLOW,
                    }))
                    .child(
                        div()
                            .w(px(64.))
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(SUBTLE))
                            .child(format_time_ms(event.timestamp_ms)),
                    )
                    .child(div().flex_1().min_w_0().text_sm().truncate().child(target))
                    .child(
                        div()
                            .w(px(104.))
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .truncate()
                            .child(event.process.name.clone()),
                    )
                    .into_any_element(),
            );
        }

        let processes_content: AnyElement = if process_rows.is_empty() {
            empty_state(
                IconName::AppWindow,
                if self.protection.is_some() {
                    "Запросов пока не было"
                } else {
                    "Нет наблюдаемых процессов"
                },
                if self.protection.is_some() {
                    "Процессы появятся после первых сетевых запросов."
                } else {
                    "Включите защиту в панели выше, чтобы собирать статистику."
                },
            )
            .into_any_element()
        } else {
            div()
                .flex()
                .flex_col()
                .w_full()
                .children(process_rows)
                .into_any_element()
        };

        let events_content: AnyElement = if event_rows.is_empty() {
            empty_state(
                IconName::Activity,
                "Журнал пуст",
                "Здесь появятся последние разрешённые и заблокированные запросы.",
            )
            .into_any_element()
        } else {
            div()
                .flex()
                .flex_col()
                .w_full()
                .children(event_rows)
                .into_any_element()
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(page_header(
                "Обзор",
                "Состояние фильтрации и текущая сетевая активность",
            ))
            .child(self.dashboard_status_panel(cx))
            .child(metrics_strip(vec![
                (
                    "Заблокировано за сеанс",
                    blocked.to_string(),
                    if blocked > 0 { BLOCK } else { TEXT },
                ),
                ("Разрешено за сеанс", allowed.to_string(), TEXT),
                ("Доля блокировок", block_rate(blocked, allowed), TEXT),
                ("Процессы", processes.len().to_string(), TEXT),
            ]))
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap_4()
                    .child(
                        panel()
                            .flex_1()
                            .min_w_0()
                            .child(panel_header("Активные процессы").child(button(
                                "dash-all-processes",
                                "Все процессы →",
                                ButtonVariant::Ghost,
                                true,
                                cx,
                                |this, _| {
                                    this.section = Section::Processes;
                                },
                            )))
                            .child(processes_content),
                    )
                    .child(
                        panel()
                            .flex_1()
                            .min_w_0()
                            .child(panel_header("Последние события").child(button(
                                "dash-all-activity",
                                "Открыть журнал →",
                                ButtonVariant::Ghost,
                                true,
                                cx,
                                |this, _| {
                                    this.section = Section::Activity;
                                },
                            )))
                            .child(events_content),
                    ),
            )
            .into_any_element()
    }
}
