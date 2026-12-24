use super::super::*;

impl AppView {
    pub(in crate::app) fn view_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let windows_on = self.policy.blocks_windows_telemetry();
        let ru_on = self.policy.blocks_russian_trackers();
        let enabled_categories = self
            .db
            .categories
            .iter()
            .filter(|category| self.policy.is_category_blocked(&category.key))
            .count();

        let mut category_rows: Vec<AnyElement> = Vec::new();
        if self.db.categories.is_empty() {
            category_rows.push(
                panel()
                    .w_full()
                    .child(empty_state(
                        IconName::Database,
                        "База trackerdb не загружена",
                        "Категории станут доступны после загрузки файла базы.",
                    ))
                    .into_any_element(),
            );
        } else {
            for index in (0..self.db.categories.len()).step_by(2) {
                let left = self.category_tile(&self.db.categories[index], cx);
                let right = self
                    .db
                    .categories
                    .get(index + 1)
                    .map(|category| self.category_tile(category, cx))
                    .unwrap_or_else(|| div().flex_1().min_w_0().into_any_element());
                category_rows.push(
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .items_stretch()
                        .gap_3()
                        .child(left)
                        .child(right)
                        .into_any_element(),
                );
            }
        }

        let log_path = logging::log_file_path()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "недоступен".to_owned());

        let mut system_panel = panel()
            .w_full()
            .overflow_hidden()
            .child(panel_header("Система и диагностика"))
            .child(
                div()
                    .px_4()
                    .py_3()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_4()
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
                                    .child("Сворачивать в трей при закрытии"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .child("При выходе через меню значка в трее DNS и маршруты восстанавливаются"),
                            ),
                    )
                    .child(switch(
                        "toggle-minimize-to-tray",
                        "Сворачивать в системный трей",
                        self.minimize_to_tray.get(),
                        true,
                        cx,
                        |this, next, cx| {
                            if this.minimize_to_tray.get() != next {
                                this.toggle_minimize_to_tray(cx);
                            }
                        },
                    )),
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
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_sm().font_medium().child("Лог приложения"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .truncate()
                                    .child(log_path),
                            ),
                    )
                    .child(
                        button(
                            "open-log-file",
                            "Открыть файл",
                            ButtonVariant::Secondary,
                            true,
                            cx,
                            |_this, _cx| {
                                if let Some(path) = logging::log_file_path() {
                                    open_in_explorer(&path);
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "open-log-dir",
                            "Открыть папку",
                            ButtonVariant::Ghost,
                            true,
                            cx,
                            |_this, _cx| {
                                if let Some(dir) = logging::log_dir() {
                                    open_in_explorer(&dir);
                                }
                            },
                        ),
                    ),
            );
        if let Some(message) = &self.settings_message {
            system_panel = system_panel.child(divider()).child(
                div()
                    .px_4()
                    .py_2()
                    .text_xs()
                    .text_color(rgb(WARN))
                    .child(message.clone()),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_5()
            .w_full()
            .child(page_header(
                "Настройки",
                "Политика фильтрации, источники списков и поведение приложения",
            ))
            .child(
                panel()
                    .w_full()
                    .child(
                        panel_header("Профиль политики").child(
                            tag(
                                format!("Сейчас: {}", policy_profile_name(&self.policy)),
                                ACCENT_TEXT,
                            ),
                        ),
                    )
                    .child(
                        div()
                            .p_4()
                            .w_full()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .items_stretch()
                                    .gap_3()
                                    .child(profile_option(
                                        "profile-balanced",
                                        "Баланс",
                                        "Оставляет корневые домены крупных сервисов доступными, чтобы не ломать сайты.",
                                        self.policy == Policy::balanced(),
                                        cx,
                                        |this, cx| {
                                            if this.policy != Policy::balanced() {
                                                this.policy = Policy::balanced();
                                                this.rebuild_after_policy(cx);
                                            }
                                        },
                                    ))
                                    .child(profile_option(
                                        "profile-strict",
                                        "Строгий",
                                        "Блокирует все домены из trackerdb без исключений. Выше вероятность поломки сервисов.",
                                        self.policy == Policy::strict(),
                                        cx,
                                        |this, cx| {
                                            if this.policy != Policy::strict() {
                                                this.policy = Policy::strict();
                                                this.rebuild_after_policy(cx);
                                            }
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .child("При активной защите смена профиля перезапускает фильтр с новой политикой."),
                            ),
                    ),
            )
            .child(
                panel()
                    .w_full()
                    .overflow_hidden()
                    .child(panel_header("Встроенные списки блокировки"))
                    .child(source_switch_row(
                        "toggle-windows-telemetry",
                        "Телеметрия Windows и Office",
                        format!(
                            "{} правил · не затрагивает Центр обновления, активацию и вход в учётную запись",
                            WINDOWS_TELEMETRY_RULES.len()
                        ),
                        windows_on,
                        cx,
                        |this, next, cx| {
                            this.policy.set_windows_telemetry_blocking(next);
                            this.rebuild_after_policy(cx);
                        },
                    ))
                    .child(divider())
                    .child(source_switch_row(
                        "toggle-ru-trackers",
                        "Российские трекеры и счётчики",
                        format!(
                            "{} правил · Яндекс Метрика, Mail.ru, VK Ads и другие без блокировки самих порталов",
                            RU_TRACKER_RULES.len()
                        ),
                        ru_on,
                        cx,
                        |this, next, cx| {
                            this.policy.set_russian_trackers_blocking(next);
                            this.rebuild_after_policy(cx);
                        },
                    )),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .w_full()
                            .px_1()
                            .flex()
                            .flex_row()
                            .items_end()
                            .justify_between()
                            .gap_4()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .child("Категории базы Ghostery"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MUTED))
                                            .child("Изменение категории переводит политику в режим «Свой профиль»."),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(SUBTLE))
                                    .child(format!(
                                        "Блокируется {enabled_categories} из {} категорий",
                                        self.db.categories.len()
                                    )),
                            ),
                    )
                    .child(div().flex().flex_col().gap_3().children(category_rows)),
            )
            .child(system_panel)
            .child(
                div()
                    .px_1()
                    .text_xs()
                    .text_color(rgb(SUBTLE))
                    .child("Trackbane · база Ghostery Tracker Database (CC-BY-NC-SA-4.0) · DNS восстанавливается при штатном завершении"),
            )
            .into_any_element()
    }

    fn category_tile(&self, category: &tb_data::Category, cx: &mut Context<Self>) -> AnyElement {
        let key = category.key.clone();
        let enabled = self.policy.is_category_blocked(&key);
        let handler_key = key.clone();
        let title = category_title_ru(&key, &category.name);
        div()
            .flex_1()
            .min_w_0()
            .p_3()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .rounded(px(6.))
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(BORDER))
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
                            .child(dot(if enabled { ALLOW } else { SUBTLE }))
                            .child(div().text_sm().font_medium().truncate().child(title)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(SUBTLE))
                            .truncate()
                            .child(category_description_ru(&key, &category.description)),
                    ),
            )
            .child(switch(
                SharedString::from(format!("cat-{key}")),
                "Блокировать категорию",
                enabled,
                true,
                cx,
                move |this, next, cx| {
                    if next {
                        this.policy.block_category(&handler_key);
                    } else {
                        this.policy.allow_category(&handler_key);
                    }
                    this.rebuild_after_policy(cx);
                },
            ))
            .into_any_element()
    }
}

fn profile_option(
    id: &'static str,
    title: &str,
    description: &str,
    selected: bool,
    cx: &mut Context<AppView>,
    handler: impl Fn(&mut AppView, &mut Context<AppView>) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .flex_1()
        .min_w_0()
        .p_3()
        .rounded(px(6.))
        .border_1()
        .border_color(rgb(if selected { PRIMARY } else { BORDER }))
        .bg(rgb(if selected { PRIMARY_SOFT } else { PANEL_ALT }))
        .cursor_pointer()
        .hover(|style| style.border_color(rgb(PRIMARY)))
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            handler(this, cx);
            cx.notify();
        }))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(div().text_sm().font_semibold().child(title.to_owned()))
                .when(selected, |el| el.child(status_label("Выбран", ACCENT_TEXT))),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(MUTED))
                .child(description.to_owned()),
        )
        .into_any_element()
}

fn source_switch_row(
    id: &'static str,
    title: &str,
    subtitle: String,
    checked: bool,
    cx: &mut Context<AppView>,
    handler: impl Fn(&mut AppView, bool, &mut Context<AppView>) + 'static,
) -> AnyElement {
    div()
        .px_4()
        .py_3()
        .w_full()
        .flex()
        .flex_row()
        .items_center()
        .gap_4()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_sm().font_medium().child(title.to_owned()))
                .child(div().text_xs().text_color(rgb(MUTED)).child(subtitle)),
        )
        .child(switch(id, title, checked, true, cx, handler))
        .into_any_element()
}
