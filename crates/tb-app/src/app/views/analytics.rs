use super::super::*;

impl AppView {
    pub(in crate::app) fn view_analytics(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut suspicious: Vec<&SuspiciousHost> = self.suspicious.values().collect();
        suspicious.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| a.host.cmp(&b.host))
        });
        let custom_count = self.custom_rules.blocked.len() + self.custom_rules.allowed.len();

        let mut root = div().flex().flex_col().gap_4().w_full().child(
            page_header_row(
                "Правила",
                "Решения по подозрительным доменам и ваши постоянные списки",
            )
            .child(
                segment_group()
                    .child(segment_item(
                        "rules-tab-queue",
                        format!("Очередь · {}", suspicious.len()),
                        self.rules_tab == RulesTab::Queue,
                        true,
                        cx,
                        |this, _| this.rules_tab = RulesTab::Queue,
                    ))
                    .child(segment_item(
                        "rules-tab-custom",
                        format!("Мои правила · {custom_count}"),
                        self.rules_tab == RulesTab::Custom,
                        true,
                        cx,
                        |this, _| this.rules_tab = RulesTab::Custom,
                    )),
            ),
        );

        if let Some(message) = &self.rules_message {
            root = root.child(
                div()
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded(px(5.))
                    .bg(rgb(PANEL_ALT))
                    .border_l_1()
                    .border_color(rgb(WARN))
                    .text_xs()
                    .text_color(rgb(TEXT))
                    .child(message.clone()),
            );
        }

        if self.rules_tab == RulesTab::Queue {
            root = root.child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Разрешённые домены, которые эвристика считает похожими на аналитику или счётчики."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                button(
                                    "open-list-settings",
                                    "Списки блокировки →",
                                    ButtonVariant::Ghost,
                                    true,
                                    cx,
                                    |this, _| this.section = Section::Settings,
                                ),
                            )
                            .child(
                                button(
                                    "suspicious-clear",
                                    "Очистить очередь",
                                    ButtonVariant::Secondary,
                                    !suspicious.is_empty(),
                                    cx,
                                    |this, cx| this.clear_suspicious(cx),
                                ),
                            ),
                    ),
            );

            let mut rows: Vec<AnyElement> = Vec::new();
            for (index, item) in suspicious.iter().take(ANALYTICS_ROWS_LIMIT).enumerate() {
                let block_host = item.host.clone();
                let allow_host = item.host.clone();
                let score_color = if item.score >= 70 { BLOCK } else { WARN };
                let processes = if item.processes.is_empty() {
                    "процесс неизвестен".to_owned()
                } else {
                    item.processes
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let meta = format!(
                    "{} · {} запр. · {} · {}",
                    item.signals.join(", "),
                    item.count,
                    processes,
                    format_time_ms(item.last_seen_ms)
                );
                rows.push(
                    div()
                        .w_full()
                        .px_4()
                        .py_3()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_4()
                        .when(index > 0, |row| row.border_t_1().border_color(rgb(BORDER)))
                        .child(
                            div()
                                .w(px(38.))
                                .flex_none()
                                .flex()
                                .flex_col()
                                .items_center()
                                .child(
                                    div()
                                        .text_base()
                                        .font_semibold()
                                        .text_color(rgb(score_color))
                                        .child(item.score.to_string()),
                                )
                                .child(div().text_xs().text_color(rgb(SUBTLE)).child("риск")),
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
                                        .text_sm()
                                        .font_semibold()
                                        .truncate()
                                        .child(item.host.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MUTED))
                                        .truncate()
                                        .child(meta),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .flex_none()
                                .child(button(
                                    SharedString::from(format!("insight-allow-{}", item.host)),
                                    "Разрешить",
                                    ButtonVariant::Secondary,
                                    true,
                                    cx,
                                    move |this, cx| this.allow_host(&allow_host, cx),
                                ))
                                .child(button(
                                    SharedString::from(format!("insight-block-{}", item.host)),
                                    "Блокировать",
                                    ButtonVariant::Primary,
                                    true,
                                    cx,
                                    move |this, cx| this.block_host(&block_host, cx),
                                )),
                        )
                        .into_any_element(),
                );
            }

            let content: AnyElement = if rows.is_empty() {
                empty_state(
                    IconName::CircleCheck,
                    "Очередь чиста",
                    "Подозрительных неизвестных доменов сейчас нет.",
                )
                .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .w_full()
                    .children(rows)
                    .into_any_element()
            };

            root = root.child(panel().w_full().overflow_hidden().child(content));
        } else {
            let add_bar = panel().w_full().p_3().child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.rule_input).cleanable(true)),
                    )
                    .child(button(
                        "rule-add-allow",
                        "Разрешить",
                        ButtonVariant::Secondary,
                        true,
                        cx,
                        |this, cx| this.add_rule_from_input(false, cx),
                    ))
                    .child(button(
                        "rule-add-block",
                        "Заблокировать",
                        ButtonVariant::Primary,
                        true,
                        cx,
                        |this, cx| this.add_rule_from_input(true, cx),
                    )),
            );
            root = root.child(add_bar).child(
                div()
                    .text_xs()
                    .text_color(rgb(SUBTLE))
                    .child(
                        "Правило применяется к домену и поддоменам, имеет приоритет над встроенной базой и сразу сохраняется в rules.json.",
                    ),
            );

            let mut rule_rows: Vec<AnyElement> = Vec::new();
            for host in &self.custom_rules.blocked {
                rule_rows.push(self.rule_row(host, true, cx));
            }
            for host in &self.custom_rules.allowed {
                rule_rows.push(self.rule_row(host, false, cx));
            }
            let list: AnyElement = if rule_rows.is_empty() {
                empty_state(
                    IconName::ListFilter,
                    "Своих правил пока нет",
                    "Добавьте домен вручную или решите по кандидату из очереди.",
                )
                .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .w_full()
                    .children(rule_rows)
                    .into_any_element()
            };
            let path_text = rules_file_path()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "путь недоступен".to_owned());
            root = root
                .child(panel().w_full().overflow_hidden().child(list))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(SUBTLE))
                        .truncate()
                        .child(format!("Файл правил: {path_text}")),
                );
        }

        root.into_any_element()
    }

    fn rule_row(&self, host: &str, blocked: bool, cx: &mut Context<Self>) -> AnyElement {
        let host_owned = host.to_owned();
        let id = SharedString::from(format!(
            "rule-{}-{}",
            if blocked { "block" } else { "allow" },
            host
        ));
        let button_id = SharedString::from(format!("rule-remove-{id}"));
        div()
            .id(id)
            .w_full()
            .px_4()
            .py_2()
            .min_h(px(42.))
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .hover(|style| style.bg(rgb(PANEL_HOVER)))
            .child(status_label(
                if blocked {
                    "Блокируется"
                } else {
                    "Разрешён"
                },
                if blocked { BLOCK } else { ALLOW },
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_sm()
                    .font_medium()
                    .truncate()
                    .child(host.to_owned()),
            )
            .child(button(
                button_id,
                "Удалить",
                ButtonVariant::Ghost,
                true,
                cx,
                move |this, cx| {
                    this.remove_rule(&host_owned, blocked, cx);
                },
            ))
            .into_any_element()
    }
}
