use super::super::*;

impl AppView {
    pub(in crate::app) fn view_stats(&self, cx: &mut Context<Self>) -> AnyElement {
        let today = local_today_days();
        let summary = self.stats.summary(self.stats_period, today);
        let timeline = self.stats.daily_counts(today, 14);
        let max_day_count = timeline
            .iter()
            .map(|(_, count)| *count)
            .max()
            .unwrap_or(0)
            .max(1);

        let period_switcher = segment_group()
            .child(segment_item(
                "stats-period-day",
                "День",
                self.stats_period == StatsPeriod::Day,
                true,
                cx,
                |this, _| this.stats_period = StatsPeriod::Day,
            ))
            .child(segment_item(
                "stats-period-week",
                "Неделя",
                self.stats_period == StatsPeriod::Week,
                true,
                cx,
                |this, _| this.stats_period = StatsPeriod::Week,
            ))
            .child(segment_item(
                "stats-period-month",
                "Месяц",
                self.stats_period == StatsPeriod::Month,
                true,
                cx,
                |this, _| this.stats_period = StatsPeriod::Month,
            ));

        let mut bars = Vec::new();
        let mut date_labels = Vec::new();
        for (date, count) in &timeline {
            let bar_height = if *count == 0 {
                2.0
            } else {
                ((*count as f32 / max_day_count as f32) * 94.0).max(4.0)
            };
            bars.push(
                div()
                    .flex_1()
                    .min_w_0()
                    .h(px(118.))
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_end()
                    .gap_1()
                    .child(
                        div()
                            .h(px(16.))
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(if *count > 0 {
                                count.to_string()
                            } else {
                                String::new()
                            }),
                    )
                    .child(
                        div()
                            .w_full()
                            .max_w(px(30.))
                            .h(px(bar_height))
                            .rounded(px(2.))
                            .bg(rgb(if *count > 0 { PRIMARY } else { BORDER })),
                    )
                    .into_any_element(),
            );
            let short_date = date.get(5..).unwrap_or(date.as_str()).to_owned();
            date_labels.push(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_center()
                    .text_xs()
                    .text_color(rgb(SUBTLE))
                    .child(short_date)
                    .into_any_element(),
            );
        }

        let max_host_count = summary
            .hosts
            .first()
            .map(|item| item.count)
            .unwrap_or(0)
            .max(1);
        let mut host_rows: Vec<AnyElement> = Vec::new();
        for (index, host) in summary.hosts.iter().take(50).enumerate() {
            let fraction = (host.count as f32 / max_host_count as f32).clamp(0.01, 1.0);
            host_rows.push(
                div()
                    .w_full()
                    .px_4()
                    .h(px(44.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .hover(|style| style.bg(rgb(PANEL_HOVER)))
                    .when(index > 0, |row| row.border_t_1().border_color(rgb(BORDER)))
                    .child(
                        div()
                            .w(px(26.))
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(SUBTLE))
                            .child(format!("{:02}", index + 1)),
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
                                    .font_medium()
                                    .truncate()
                                    .child(host.host.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .truncate()
                                    .child(describe_tracker(host.tracker.as_ref())),
                            ),
                    )
                    .child(
                        div()
                            .w(px(150.))
                            .h(px(4.))
                            .flex_none()
                            .rounded(px(2.))
                            .bg(rgb(PANEL_ALT))
                            .child(
                                div()
                                    .w(relative(fraction))
                                    .h_full()
                                    .rounded(px(2.))
                                    .bg(rgb(PRIMARY)),
                            ),
                    )
                    .child(
                        div()
                            .w(px(58.))
                            .flex_none()
                            .text_right()
                            .text_sm()
                            .font_semibold()
                            .child(host.count.to_string()),
                    )
                    .into_any_element(),
            );
        }

        let profile_fields: Vec<(&'static str, String)> = vec![
            ("Компьютер", self.profile.computer_name.clone()),
            ("ОС", self.profile.os_name.clone()),
            (
                "Процессор",
                format!(
                    "{} · {} потоков",
                    self.profile.cpu, self.profile.cpu_logical_cores
                ),
            ),
            ("Память", format_ram(self.profile.ram_total_mb)),
            ("Архитектура", self.profile.architecture.clone()),
            (
                "Первый запуск",
                format_datetime_utc_ms(self.profile.first_seen_ms),
            ),
            ("ID профиля", self.profile.profile_id.clone()),
            (
                "Файл профиля",
                profile_file_path()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "недоступен".to_owned()),
            ),
        ];
        let mut profile_panel =
            panel()
                .flex_1()
                .min_w_0()
                .child(panel_header("Профиль устройства").child(button(
                    "stats-profile-toggle",
                    if self.stats_profile_open {
                        "Скрыть"
                    } else {
                        "Показать"
                    },
                    ButtonVariant::Ghost,
                    true,
                    cx,
                    |this, _| this.stats_profile_open = !this.stats_profile_open,
                )));
        if self.stats_profile_open {
            let mut rows = div().p_4().flex().flex_col().w_full();
            for (label, value) in profile_fields {
                rows = rows.child(
                    div()
                        .w_full()
                        .py_1()
                        .flex()
                        .flex_row()
                        .items_start()
                        .gap_3()
                        .child(
                            div()
                                .w(px(100.))
                                .flex_none()
                                .text_xs()
                                .text_color(rgb(SUBTLE))
                                .child(label),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(rgb(TEXT))
                                .truncate()
                                .child(value),
                        ),
                );
            }
            profile_panel = profile_panel.child(rows);
        } else {
            profile_panel =
                profile_panel.child(div().px_4().py_3().text_xs().text_color(rgb(MUTED)).child(
                    format!(
                        "{} · {} · локально, без отправки на сервер",
                        self.profile.computer_name, self.profile.os_name
                    ),
                ));
        }

        let export_dir_text = exports_dir()
            .map(|dir| dir.display().to_string())
            .unwrap_or_else(|| "недоступна".to_owned());
        let mut export_panel = panel()
            .flex_1()
            .min_w_0()
            .child(panel_header("Экспорт и перенос"))
            .child(
                div()
                    .p_4()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Экспорт сохраняет JSON с профилем и статистикой. При импорте дневные и доменные счётчики суммируются."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                button(
                                    "stats-export",
                                    "Экспортировать JSON",
                                    ButtonVariant::Secondary,
                                    true,
                                    cx,
                                    |this, cx| this.export_stats(cx),
                                ),
                            )
                            .child(
                                button(
                                    "stats-open-exports",
                                    "Открыть папку",
                                    ButtonVariant::Ghost,
                                    true,
                                    cx,
                                    |_this, _cx| {
                                        if let Some(dir) = exports_dir() {
                                            let _ = std::fs::create_dir_all(&dir);
                                            open_in_explorer(&dir);
                                        }
                                    },
                                ),
                            ),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        Input::new(&self.stats_import_input).cleanable(true),
                                    ),
                            )
                            .child(
                                button(
                                    "stats-import",
                                    "Импорт",
                                    ButtonVariant::Secondary,
                                    true,
                                    cx,
                                    |this, cx| this.import_stats(cx),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(SUBTLE))
                            .truncate()
                            .child(format!("Папка: {export_dir_text}")),
                    ),
            );
        if let Some(message) = &self.stats_message {
            export_panel = export_panel.child(divider()).child(
                div()
                    .px_4()
                    .py_3()
                    .text_xs()
                    .text_color(rgb(WARN))
                    .child(message.clone()),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(
                page_header_row(
                    "Статистика",
                    &format!(
                        "{} · {} · активных дней: {}",
                        self.stats_period.label(),
                        self.stats_period.description(),
                        summary.active_days
                    ),
                )
                .child(period_switcher),
            )
            .child(metrics_strip(vec![
                (
                    "Заблокировано за период",
                    summary.total_blocked.to_string(),
                    if summary.total_blocked > 0 {
                        BLOCK
                    } else {
                        TEXT
                    },
                ),
                (
                    "Уникальных трекеров",
                    summary.unique_hosts.to_string(),
                    TEXT,
                ),
                ("Активных дней", summary.active_days.to_string(), TEXT),
                ("За всё время", self.stats.total_blocked.to_string(), TEXT),
            ]))
            .child(
                panel()
                    .w_full()
                    .child(panel_header("Заблокировано по дням · последние 14 дней"))
                    .child(
                        div()
                            .px_4()
                            .pt_4()
                            .pb_3()
                            .flex()
                            .flex_col()
                            .w_full()
                            .gap_2()
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .items_end()
                                    .gap_2()
                                    .children(bars),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .gap_2()
                                    .children(date_labels),
                            ),
                    ),
            )
            .child(
                panel()
                    .w_full()
                    .overflow_hidden()
                    .child(panel_header(format!(
                        "Топ трекеров и доменов · {}",
                        self.stats_period.label()
                    )))
                    .child(if host_rows.is_empty() {
                        div()
                            .w_full()
                            .child(empty_state(
                                IconName::ChartColumn,
                                "За этот период блокировок нет",
                                "Выберите другой период или включите защиту.",
                            ))
                            .into_any_element()
                    } else {
                        div()
                            .flex()
                            .flex_col()
                            .w_full()
                            .children(host_rows)
                            .into_any_element()
                    }),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap_4()
                    .child(profile_panel)
                    .child(export_panel),
            )
            .into_any_element()
    }
}
