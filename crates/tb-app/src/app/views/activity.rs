use super::super::*;

impl AppView {
    pub(in crate::app) fn view_activity(&self, cx: &mut Context<Self>) -> AnyElement {
        let scan_limit = if self.activity_filter == ActivityFilter::All {
            ACTIVITY_ROWS_LIMIT
        } else {
            HISTORY_CAPACITY.min(1000)
        };
        let records = self.store.recent(scan_limit);
        let query = self.activity_search_input.read(cx).value().to_string();
        let mut filtered: Vec<&RequestRecord> = records
            .iter()
            .filter(|record| {
                let event = &record.event;
                let action_matches = match self.activity_filter {
                    ActivityFilter::All => true,
                    ActivityFilter::Blocked => event.action == Action::Block,
                    ActivityFilter::Allowed => event.action == Action::Allow,
                };
                action_matches && query_matches(&query, &[&event.host, &event.process.name])
            })
            .collect();
        let total_filtered = filtered.len();
        filtered.truncate(ACTIVITY_ROWS_LIMIT);
        let shown_count = filtered.len();
        let count_text = if total_filtered > shown_count {
            format!("Показано {shown_count} из {total_filtered}")
        } else {
            format!("{total_filtered} событий")
        };

        let mut rows: Vec<AnyElement> = Vec::new();
        for (index, record) in filtered.iter().enumerate() {
            let event = &record.event;
            let action_label = if event.action == Action::Block {
                "Заблокирован"
            } else {
                "Разрешён"
            };
            let action_color = if event.action == Action::Block {
                BLOCK
            } else {
                ALLOW
            };
            let target = match event.port {
                Some(port) if port != 443 && port != 53 => format!("{}:{port}", event.host),
                _ => event.host.clone(),
            };
            let process_label = if event.process.pid == 0 {
                event.process.name.clone()
            } else {
                format!("{} · {}", event.process.name, event.process.pid)
            };

            rows.push(
                div()
                    .id(SharedString::from(format!("event-{}", record.id)))
                    .w_full()
                    .px_3()
                    .py_2()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .hover(|style| style.bg(rgb(PANEL_HOVER)))
                    .when(index > 0, |row| row.border_t_1().border_color(rgb(BORDER)))
                    .child(
                        div()
                            .w(px(70.))
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(SUBTLE))
                            .child(format_time_ms(event.timestamp_ms)),
                    )
                    .child(
                        div()
                            .w(px(110.))
                            .flex_none()
                            .child(status_label(action_label, action_color)),
                    )
                    .child(
                        div()
                            .w(px(156.))
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .truncate()
                            .child(process_label),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_sm().font_medium().truncate().child(target))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .truncate()
                                    .child(event_details(record)),
                            ),
                    )
                    .child(
                        div()
                            .w(px(64.))
                            .flex_none()
                            .text_right()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(event.source.as_str()),
                    )
                    .into_any_element(),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(
                page_header_row(
                    "Активность",
                    "Журнал перехваченных DNS- и TUN/SNI-запросов, новые сверху",
                )
                .child(button(
                    "activity-clear",
                    "Очистить историю",
                    ButtonVariant::Secondary,
                    !records.is_empty(),
                    cx,
                    |this, cx| this.clear_history(cx),
                )),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        segment_group()
                            .child(segment_item(
                                "activity-filter-all",
                                "Все",
                                self.activity_filter == ActivityFilter::All,
                                true,
                                cx,
                                |this, _| this.activity_filter = ActivityFilter::All,
                            ))
                            .child(segment_item(
                                "activity-filter-blocked",
                                "Заблокированные",
                                self.activity_filter == ActivityFilter::Blocked,
                                true,
                                cx,
                                |this, _| this.activity_filter = ActivityFilter::Blocked,
                            ))
                            .child(segment_item(
                                "activity-filter-allowed",
                                "Разрешённые",
                                self.activity_filter == ActivityFilter::Allowed,
                                true,
                                cx,
                                |this, _| this.activity_filter = ActivityFilter::Allowed,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .child(div().text_xs().text_color(rgb(SUBTLE)).child(count_text))
                            .child(
                                div()
                                    .w(px(260.))
                                    .child(Input::new(&self.activity_search_input).cleanable(true)),
                            ),
                    ),
            )
            .child(
                panel()
                    .w_full()
                    .overflow_hidden()
                    .child(
                        div()
                            .h(px(32.))
                            .w_full()
                            .px_3()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .bg(rgb(SIDEBAR))
                            .border_b_1()
                            .border_color(rgb(BORDER))
                            .child(table_head_cell("ВРЕМЯ", 70.))
                            .child(table_head_cell("СТАТУС", 110.))
                            .child(table_head_cell("ПРОЦЕСС", 156.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .child("АДРЕС"),
                            )
                            .child(
                                div()
                                    .w(px(64.))
                                    .flex_none()
                                    .text_right()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .child("КАНАЛ"),
                            ),
                    )
                    .child(if rows.is_empty() {
                        div()
                            .w_full()
                            .child(empty_state(
                                IconName::Activity,
                                "Нет событий по выбранному фильтру",
                                if self.protection.is_some() {
                                    "Попробуйте изменить фильтр или поисковый запрос."
                                } else {
                                    "Включите защиту — запросы появятся после начала фильтрации."
                                },
                            ))
                            .into_any_element()
                    } else {
                        div()
                            .flex()
                            .flex_col()
                            .w_full()
                            .children(rows)
                            .into_any_element()
                    }),
            )
            .into_any_element()
    }
}

fn table_head_cell(text: &'static str, width: f32) -> Div {
    div()
        .w(px(width))
        .flex_none()
        .text_xs()
        .text_color(rgb(SUBTLE))
        .child(text)
}
