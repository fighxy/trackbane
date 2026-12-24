use super::super::*;

impl AppView {
    pub(in crate::app) fn view_dns(&self, cx: &mut Context<Self>) -> AnyElement {
        let adapter_text = self
            .primary_adapter
            .as_ref()
            .map(|adapter| format!("{} · ifIndex {}", adapter.name, adapter.if_index))
            .unwrap_or_else(|| "Активный адаптер не найден".to_owned());
        let system_dns_text = if self.system_dns.is_empty() {
            "—".to_owned()
        } else {
            self.system_dns
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let upstreams = self.selection.upstreams(&self.system_dns);
        let upstream_text = if upstreams.is_empty() {
            "Не выбрано — включите резолверы или fallback".to_owned()
        } else {
            upstreams
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" → ")
        };

        let manual_assign_enabled = !self.dns_busy && !self.protection_active();
        let mut network_panel = panel()
            .w_full()
            .overflow_hidden()
            .child(
                panel_header("Сеть и upstream").child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .when(self.dns_busy, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(ACCENT_TEXT))
                                    .child("Выполняется…"),
                            )
                        })
                        .child(button(
                            "dns-probe-all",
                            "Проверить все",
                            ButtonVariant::Secondary,
                            !self.dns_busy,
                            cx,
                            |this, cx| this.start_probe(cx, None),
                        )),
                ),
            )
            .child(
                div()
                    .p_4()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap_4()
                    .child(network_field("Основной адаптер", adapter_text))
                    .child(network_field("Системный DNS Windows", system_dns_text))
                    .child(network_field("Upstream-цепочка Trackbane", upstream_text)),
            )
            .child(divider())
            .child(
                div()
                    .px_4()
                    .py_3()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .child(switch(
                                "dns-fallbacks",
                                "Fallback-резолверы",
                                self.selection.include_fallbacks,
                                true,
                                cx,
                                |this, next, _cx| {
                                    this.selection.include_fallbacks = next;
                                },
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div().text_sm().font_medium().child("Резервные резолверы"),
                                    )
                                    .child(
                                        div().text_xs().text_color(rgb(SUBTLE)).child(
                                            "Используются, если выбранные серверы не ответили",
                                        ),
                                    ),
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
                                "dns-assign-loopback",
                                "Назначить 127.0.0.1",
                                ButtonVariant::Secondary,
                                manual_assign_enabled,
                                cx,
                                |this, cx| this.assign_loopback(cx),
                            ))
                            .child(button(
                                "dns-reset",
                                "Сбросить на DHCP",
                                ButtonVariant::Secondary,
                                manual_assign_enabled,
                                cx,
                                |this, cx| this.reset_dns(cx),
                            )),
                    ),
            );

        if self.protection_active() {
            network_panel = network_panel.child(divider()).child(
                div()
                    .px_4()
                    .py_2()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("Защита активна: системный DNS направлен в Trackbane (127.0.0.1). Ручное назначение DNS заблокировано, новый выбор upstream применится после перезапуска защиты."),
            );
        }

        let mut root = div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(page_header(
                "DNS",
                "Резолверы для локального фильтра и проверка их доступности",
            ))
            .child(network_panel);

        if let Some(message) = &self.dns_message {
            root = root.child(
                div()
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded(px(5.))
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .text_xs()
                    .text_color(rgb(TEXT))
                    .child(message.clone()),
            );
        }

        let mut resolver_rows: Vec<AnyElement> = Vec::new();
        for entry in self.catalog.all() {
            resolver_rows.push(self.resolver_row(entry, cx));
        }

        root = root.child(
            panel()
                .w_full()
                .overflow_hidden()
                .child(
                    panel_header("Резолверы").child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(280.))
                                    .child(
                                        Input::new(&self.custom_dns_input).cleanable(true),
                                    ),
                            )
                            .child(
                                button(
                                    "dns-add-custom",
                                    "Добавить свой DNS",
                                    ButtonVariant::Secondary,
                                    !self.dns_busy,
                                    cx,
                                    |this, cx| {
                                        let value = this
                                            .custom_dns_input
                                            .read(cx)
                                            .value()
                                            .to_string();
                                        let message = match this.add_custom(&value) {
                                            Ok(message) => message,
                                            Err(message) => message,
                                        };
                                        this.dns_message = Some(message);
                                    },
                                ),
                            ),
                    ),
                )
                .child(
                    div()
                        .px_4()
                        .py_2()
                        .bg(rgb(SIDEBAR))
                        .border_b_1()
                        .border_color(rgb(BORDER))
                        .text_xs()
                        .text_color(rgb(MUTED))
                        .child("Отметьте серверы для цепочки upstream. «Назначить» прописывает сервер в системный DNS Windows напрямую."),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .w_full()
                        .children(resolver_rows),
                ),
        );

        root.into_any_element()
    }

    fn resolver_row(&self, entry: &ResolverEntry, cx: &mut Context<Self>) -> AnyElement {
        let selected = self
            .selection
            .selected_ids
            .iter()
            .any(|item| item == &entry.id);
        let probe = self.probe_summary(&entry.id);
        let kind_label = match entry.kind {
            ResolverKind::System => "система",
            ResolverKind::Builtin => "встроенный",
            ResolverKind::Custom => "свой",
        };
        let addresses = if entry.addresses.is_empty() {
            "—".to_owned()
        } else {
            entry
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };

        let toggle_id = entry.id.clone();
        let probe_id = entry.id.clone();
        let assign_id = entry.id.clone();
        let remove_id = entry.id.clone();

        let mut actions: Vec<AnyElement> = Vec::new();
        actions.push(button(
            SharedString::from(format!("probe-{}", entry.id)),
            "Проверить",
            ButtonVariant::Secondary,
            !self.dns_busy,
            cx,
            move |this, cx| this.start_probe(cx, Some(vec![probe_id.clone()])),
        ));
        actions.push(button(
            SharedString::from(format!("assign-{}", entry.id)),
            "Назначить",
            ButtonVariant::Secondary,
            !self.dns_busy && !self.protection_active() && !entry.addresses.is_empty(),
            cx,
            move |this, cx| this.assign_direct(&assign_id, cx),
        ));
        if entry.kind == ResolverKind::Custom {
            actions.push(button(
                SharedString::from(format!("remove-{}", entry.id)),
                "Удалить",
                ButtonVariant::Ghost,
                true,
                cx,
                move |this, _cx| this.remove_custom(&remove_id),
            ));
        }

        let (detail_line, detail_color) = match probe {
            Some(summary) => (summary.details, if summary.ok { ALLOW } else { BLOCK }),
            None => (entry.note.clone(), SUBTLE),
        };

        div()
            .id(SharedString::from(format!("resolver-{}", entry.id)))
            .w_full()
            .px_4()
            .py_3()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .hover(|style| style.bg(rgb(PANEL_HOVER)))
            .child(
                div()
                    .id(SharedString::from(format!("toggle-{}", entry.id)))
                    .size(px(28.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        this.toggle_resolver(&toggle_id);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .size(px(17.))
                            .rounded(px(4.))
                            .border_1()
                            .border_color(rgb(if selected { PRIMARY } else { BORDER_STRONG }))
                            .bg(rgb(if selected { PRIMARY } else { SIDEBAR }))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .when(selected, |el| el.child("✓")),
                    ),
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
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .flex_none()
                                    .child(entry.name.clone()),
                            )
                            .child(div().text_xs().text_color(rgb(SUBTLE)).child(kind_label))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT))
                                    .truncate()
                                    .child(addresses),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(dot(detail_color))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .truncate()
                                    .child(detail_line),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .flex_none()
                    .children(actions),
            )
            .into_any_element()
    }
}

fn network_field(label: &str, value: String) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xs()
                .text_color(rgb(SUBTLE))
                .child(label.to_owned()),
        )
        .child(
            div()
                .text_sm()
                .text_color(rgb(TEXT))
                .truncate()
                .child(value),
        )
}
