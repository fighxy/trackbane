use super::super::*;

impl AppView {
    pub(in crate::app) fn view_processes(&self, cx: &mut Context<Self>) -> AnyElement {
        let all_processes = self.store.processes();
        let query = self.process_search_input.read(cx).value().to_string();
        let filtered: Vec<&ProcessSummary> = all_processes
            .iter()
            .filter(|process| {
                let pid = process.pid.to_string();
                query_matches(&query, &[&process.name, &pid])
            })
            .collect();

        let mut left_rows: Vec<AnyElement> = Vec::new();
        for (index, process) in filtered.iter().enumerate() {
            let selected = self
                .selected_process
                .as_ref()
                .is_some_and(|(name, pid)| *name == process.name && *pid == process.pid);
            let name = process.name.clone();
            let pid = process.pid;
            left_rows.push(
                div()
                    .id(SharedString::from(format!("process-{index}-{pid}")))
                    .w_full()
                    .px_3()
                    .py_2()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .cursor_pointer()
                    .bg(rgb(if selected { PRIMARY_SOFT } else { PANEL }))
                    .hover(|style| style.bg(rgb(if selected { PRIMARY_SOFT } else { PANEL_HOVER })))
                    .when(index > 0, |row| row.border_t_1().border_color(rgb(BORDER)))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        this.selected_process = Some((name.clone(), pid));
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_sm()
                                    .font_medium()
                                    .text_color(rgb(if selected { TEXT } else { TEXT }))
                                    .truncate()
                                    .child(process.name.clone()),
                            )
                            .child(div().text_xs().text_color(rgb(MUTED)).child(format!(
                                "PID {} · {} адресов · {}",
                                process.pid,
                                process.unique_hosts,
                                format_time_ms(process.last_seen_ms)
                            ))),
                    )
                    .child(
                        div()
                            .w(px(58.))
                            .flex_none()
                            .flex()
                            .flex_col()
                            .items_end()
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
                                    .child(format!("{} разр.", process.allowed)),
                            ),
                    )
                    .into_any_element(),
            );
        }
        if left_rows.is_empty() {
            left_rows.push(
                empty_state(
                    IconName::Search,
                    if all_processes.is_empty() {
                        "Список процессов пуст"
                    } else {
                        "Ничего не найдено"
                    },
                    if all_processes.is_empty() {
                        "Включите защиту или откройте «Процессы» после сетевой активности."
                    } else {
                        "Измените запрос поиска по имени или PID."
                    },
                )
                .into_any_element(),
            );
        }

        let details = match &self.selected_process {
            None => div()
                .flex_1()
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .child(empty_state(
                    IconName::AppWindow,
                    "Выберите процесс",
                    "Справа появятся адреса, счётчики и причины решений.",
                ))
                .into_any_element(),
            Some((name, pid)) => {
                let summary = all_processes
                    .iter()
                    .find(|process| process.name == *name && *pid == process.pid);
                let addresses = self.store.addresses(name, *pid);
                let path = summary
                    .and_then(|process| process.exe_path.clone())
                    .unwrap_or_else(|| {
                        if *pid == 0 {
                            "Системный DNS-резолвер: процесс не определяется".to_owned()
                        } else {
                            "Путь к исполняемому файлу неизвестен".to_owned()
                        }
                    });

                let mut address_items: Vec<AnyElement> = Vec::new();
                for (index, address) in addresses.iter().enumerate() {
                    let action_label = match address.last_action {
                        Some(Action::Block) => "Заблокирован",
                        Some(Action::Allow) => "Разрешён",
                        None => "Нет данных",
                    };
                    let action_color = match address.last_action {
                        Some(Action::Block) => BLOCK,
                        Some(Action::Allow) => ALLOW,
                        None => MUTED,
                    };
                    let details = address_details(address);
                    address_items.push(
                        div()
                            .w_full()
                            .px_4()
                            .py_2()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .when(index > 0, |row| row.border_t_1().border_color(rgb(BORDER)))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_sm()
                                            .font_semibold()
                                            .truncate()
                                            .child(address.host.clone()),
                                    )
                                    .child(status_label(action_label, action_color))
                                    .child(
                                        div()
                                            .w(px(92.))
                                            .flex_none()
                                            .text_right()
                                            .text_xs()
                                            .text_color(rgb(MUTED))
                                            .child(format!(
                                                "{} / {}",
                                                address.blocked, address.allowed
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .truncate()
                                    .child(format!(
                                        "{} · {}",
                                        describe_tracker(address.tracker.as_ref()),
                                        details
                                    )),
                            )
                            .into_any_element(),
                    );
                }
                if address_items.is_empty() {
                    address_items.push(
                        empty_state(
                            IconName::Network,
                            "У процесса пока нет адресов",
                            "Список обновится при следующих обращениях в сеть.",
                        )
                        .into_any_element(),
                    );
                }

                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .p_4()
                            .w_full()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .border_b_1()
                            .border_color(rgb(BORDER))
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_semibold()
                                            .truncate()
                                            .child(name.clone()),
                                    )
                                    .child(tag(format!("PID {pid}"), MUTED)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .truncate()
                                    .child(path),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_4()
                                    .child(div().text_xs().text_color(rgb(MUTED)).child(format!(
                                        "Заблокировано: {}",
                                        summary.map(|s| s.blocked).unwrap_or(0)
                                    )))
                                    .child(div().text_xs().text_color(rgb(MUTED)).child(format!(
                                        "Разрешено: {}",
                                        summary.map(|s| s.allowed).unwrap_or(0)
                                    )))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MUTED))
                                            .child(format!("Адресов: {}", addresses.len())),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("process-address-scroll")
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .overflow_y_scroll()
                            .children(address_items),
                    )
                    .into_any_element()
            }
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(page_header(
                "Процессы",
                "Атрибуция сетевых запросов по приложениям и целевым адресам",
            ))
            .child(
                div()
                    .w_full()
                    .h(px(540.))
                    .flex()
                    .flex_row()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .rounded(px(6.))
                    .overflow_hidden()
                    .child(
                        div()
                            .w(px(330.))
                            .h_full()
                            .flex_none()
                            .flex()
                            .flex_col()
                            .border_r_1()
                            .border_color(rgb(BORDER))
                            .child(
                                div()
                                    .p_3()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .border_b_1()
                                    .border_color(rgb(BORDER))
                                    .child(Input::new(&self.process_search_input).cleanable(true))
                                    .child(div().text_xs().text_color(rgb(SUBTLE)).child(format!(
                                        "Показано {} из {} процессов",
                                        filtered.len(),
                                        all_processes.len()
                                    ))),
                            )
                            .child(
                                div()
                                    .id("process-list-scroll")
                                    .flex_1()
                                    .min_h_0()
                                    .w_full()
                                    .overflow_y_scroll()
                                    .children(left_rows),
                            ),
                    )
                    .child(details),
            )
            .into_any_element()
    }
}

fn address_details(address: &AddressSummary) -> String {
    let mut parts = Vec::new();
    if let Some(matched) = &address.matched {
        parts.push(format!("правило {matched}"));
    }
    if let Some(skip) = address.skip_reason {
        parts.push(describe_skip(skip).to_owned());
    }
    if !address.ports.is_empty() {
        let ports: Vec<String> = address.ports.iter().map(u16::to_string).collect();
        parts.push(format!("порты {}", ports.join(", ")));
    }
    if !address.remote_ips.is_empty() {
        parts.push(format!("IP {}", address.remote_ips.join(", ")));
    }
    if parts.is_empty() {
        format!(
            "последняя активность {}",
            format_time_ms(address.last_seen_ms)
        )
    } else {
        parts.join(" · ")
    }
}
