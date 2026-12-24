//! Trackbane desktop UI (GPUI + gpui-kit).
//!
//! Screens: Overview, Processes, Activity, Rules, Statistics, DNS and Settings.
//!
//! The "Включить защиту" button starts real protection: the DNS filtering proxy on
//! 127.0.0.1:53 with the system DNS switched to it, plus TUN/SNI filtering when Wintun and
//! Administrator rights allow it. Live events from both proxies are recorded into the
//! in-memory activity store and shown on the Dashboard / Processes / Activity screens.

mod format;
mod shell;
mod theme;
mod views;
mod widgets;

use format::*;
use theme::*;
use widgets::*;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::AnyWindowHandle;
use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt as _;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable as _, Icon, Sizable as _, Size};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use tb_activity::{ActivityStore, AddressSummary, ProcessSummary, RequestEvent, RequestRecord};
use tb_data::Database;
use tb_engine::{
    Action, CustomRules, Engine, Policy, RU_TRACKER_RULES, WINDOWS_TELEMETRY_RULES, assess_request,
    rule_matches_host,
};
use tb_net::upstreams::{
    DnsSelection, ResolverCatalog, ResolverEntry, ResolverKind, ResolverProbe,
    make_custom_resolver, probe_catalog,
};
use tb_net::windows::{
    NetworkAdapter, assign_system_dns, discover_adapters, discover_system_dns, primary_adapter,
    reset_system_dns,
};
use tokio::sync::mpsc;

use crate::logging;
use crate::profile::{HardwareProfile, load_or_refresh_profile, profile_file_path};
use crate::protection::{Protection, StartParams, recover_stale_dns, start_protection};
use crate::rules::{load_rules, rules_file_path, save_rules};
use crate::settings::{UiSettings, load_settings, save_settings};
use crate::stats::{
    StatsPeriod, TrackerStats, decode_export, exports_dir, latest_export_path, load_stats,
    local_today_days, save_stats, today_key, unix_ms_now, write_export,
};
use crate::tray::{
    TrayCommand, TrayHandle, hide_window, post_close, show_window, start_tray, window_hwnd,
};

const HISTORY_CAPACITY: usize = 2000;
/// Maximum number of activity rows rendered per frame (the store keeps more).
const ACTIVITY_ROWS_LIMIT: usize = 200;
/// Maximum number of suspicious host candidates kept in memory.
const SUSPICIOUS_CAPACITY: usize = 300;
/// Maximum number of suspicious host rows rendered per frame.
const ANALYTICS_ROWS_LIMIT: usize = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum Section {
    Dashboard,
    Processes,
    Activity,
    Rules,
    Stats,
    Dns,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum ActivityFilter {
    All,
    Blocked,
    Allowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app) enum RulesTab {
    Queue,
    Custom,
}

struct ProbeSummary {
    ok: bool,
    details: String,
}

/// An unknown, allowed host that matched the analytics heuristics and is awaiting a user
/// decision (block → persistent user rule, or allow → persistent allow rule).
#[derive(Debug, Clone)]
struct SuspiciousHost {
    host: String,
    score: u8,
    signals: Vec<String>,
    count: u64,
    last_seen_ms: u64,
    processes: BTreeSet<String>,
}

pub struct AppView {
    db: Arc<Database>,
    policy: Policy,
    engine: Arc<Engine>,
    runtime: tokio::runtime::Handle,
    store: ActivityStore,
    section: Section,
    selected_process: Option<(String, u32)>,
    activity_filter: ActivityFilter,
    activity_search_input: Entity<InputState>,

    // Real-time analytics candidates and user rules ("user database")
    suspicious: BTreeMap<String, SuspiciousHost>,
    custom_rules: CustomRules,
    rules_message: Option<String>,
    rule_input: Entity<InputState>,
    rules_tab: RulesTab,

    // System tray / UI settings
    ui_settings: UiSettings,
    settings_message: Option<String>,
    minimize_to_tray: Rc<Cell<bool>>,
    allow_close: Rc<Cell<bool>>,
    main_hwnd: isize,
    window_handle: AnyWindowHandle,
    tray: Option<TrayHandle>,

    // Local device profile and blocked-tracker statistics
    profile: HardwareProfile,
    stats: TrackerStats,
    stats_period: StatsPeriod,
    stats_dirty: bool,
    last_stats_save: Option<Instant>,
    stats_message: Option<String>,
    stats_import_input: Entity<InputState>,
    stats_profile_open: bool,

    // Protection
    protection: Option<Protection>,
    protection_busy: bool,
    status_message: Option<String>,
    dns_message: Option<String>,
    wintun_dll: Option<PathBuf>,
    allow_tun: bool,

    // DNS screen
    system_dns: Vec<IpAddr>,
    adapters: Vec<NetworkAdapter>,
    primary_adapter: Option<NetworkAdapter>,
    selection: DnsSelection,
    catalog: ResolverCatalog,
    probes: Vec<ResolverProbe>,
    dns_busy: bool,
    custom_dns_input: Entity<InputState>,
    process_search_input: Entity<InputState>,

    db_status: String,
}

impl AppView {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        db: Arc<Database>,
        db_status: String,
        runtime: tokio::runtime::Handle,
        wintun_dll: Option<PathBuf>,
        allow_tun: bool,
    ) -> Self {
        let policy = Policy::balanced();
        let (custom_rules, rules_message) = load_rules();
        let engine = Arc::new(Engine::with_rules(
            Arc::clone(&db),
            policy.clone(),
            custom_rules.clone(),
        ));

        // If a previous run crashed while DNS pointed to 127.0.0.1, restore it first.
        let status_message = recover_stale_dns();

        let system_dns = discover_system_dns();
        let adapters = discover_adapters();
        let primary_adapter = primary_adapter();
        let selection = DnsSelection::default();
        let catalog = selection.catalog(&system_dns);
        let process_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Имя процесса или PID"));
        let activity_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Домен или процесс"));
        let custom_dns_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("IP-адрес, например 94.140.14.140"));
        let rule_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Домен: analytics.example.com"));
        let stats_import_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Путь к файлу экспорта (пусто — последний экспорт)")
        });

        let (profile, profile_message) = load_or_refresh_profile();
        let (stats, stats_load_message) = load_stats();
        let stats_message = profile_message.or(stats_load_message);

        let (ui_settings, settings_message) = load_settings();
        let (tray, tray_rx) = start_tray();
        let minimize_to_tray = Rc::new(Cell::new(ui_settings.minimize_to_tray_on_close));
        let allow_close = Rc::new(Cell::new(false));
        let main_hwnd = window_hwnd(window).unwrap_or(0);
        let window_handle = window.window_handle();

        // Closing the main window hides it to the tray while protection stays active. A real
        // exit (tray → «Выход») sets `allow_close` and posts WM_CLOSE again.
        {
            let minimize_flag = Rc::clone(&minimize_to_tray);
            let allow_flag = Rc::clone(&allow_close);
            window.on_window_should_close(&*cx, move |window, _app| {
                if allow_flag.get() {
                    return true;
                }
                if minimize_flag.get() {
                    if let Some(hwnd) = window_hwnd(window) {
                        logging::info(
                            "window close requested: hiding to tray (protection keeps running)",
                        );
                        hide_window(hwnd);
                        return false;
                    }
                }
                true
            });
        }
        if let Some(mut tray_rx) = tray_rx {
            cx.spawn(async move |this, cx| {
                while let Some(command) = tray_rx.recv().await {
                    if this
                        .update(cx, |view, cx| view.handle_tray_command(command, cx))
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .detach();
        }

        Self {
            db,
            policy,
            engine,
            runtime,
            store: ActivityStore::new(HISTORY_CAPACITY),
            section: Section::Dashboard,
            selected_process: None,
            activity_filter: ActivityFilter::All,
            activity_search_input,
            suspicious: BTreeMap::new(),
            custom_rules,
            rules_message,
            rule_input,
            rules_tab: RulesTab::Queue,
            ui_settings,
            settings_message,
            minimize_to_tray,
            allow_close,
            main_hwnd,
            window_handle,
            tray,
            profile,
            stats,
            stats_period: StatsPeriod::Week,
            stats_dirty: false,
            last_stats_save: None,
            stats_message,
            stats_import_input,
            stats_profile_open: false,
            protection: None,
            protection_busy: false,
            status_message,
            dns_message: None,
            wintun_dll,
            allow_tun,
            system_dns,
            adapters,
            primary_adapter,
            selection,
            catalog,
            probes: Vec::new(),
            dns_busy: false,
            custom_dns_input,
            process_search_input,
            db_status,
        }
    }

    fn refresh_system_network(&mut self) {
        self.system_dns = discover_system_dns();
        self.adapters = discover_adapters();
        self.primary_adapter = primary_adapter();
        self.catalog = self.selection.catalog(&self.system_dns);
    }

    fn protection_active(&self) -> bool {
        self.protection.is_some()
    }

    fn rebuild_after_policy(&mut self, cx: &mut Context<Self>) {
        logging::info(format!(
            "policy changed: blocked categories = {:?}, windows_telemetry = {}, ru_trackers = {}",
            self.policy.blocked_categories().collect::<Vec<_>>(),
            self.policy.blocks_windows_telemetry(),
            self.policy.blocks_russian_trackers()
        ));
        self.rebuild_engine(cx);
    }

    /// Rebuild the decision engine from the current policy and user rules. If protection is
    /// active it is restarted so both proxies pick up the new engine.
    fn rebuild_engine(&mut self, cx: &mut Context<Self>) {
        self.engine = Arc::new(Engine::with_rules(
            Arc::clone(&self.db),
            self.policy.clone(),
            self.custom_rules.clone(),
        ));
        if self.protection.is_some() {
            self.stop_protection(cx, true);
        }
    }

    /// Feed a live event into the analytics review queue: unknown, allowed hosts matching the
    /// heuristics are collected; hosts that become known/blocked/user-allowed are removed.
    fn observe_event(&mut self, event: &RequestEvent) {
        if event.action == Action::Block {
            let day = today_key();
            self.stats.record_blocked(
                &day,
                event.timestamp_ms,
                &event.host,
                event.tracker.as_ref(),
            );
            self.stats_dirty = true;
        }
        if event.action == Action::Block || event.tracker.is_some() {
            self.suspicious.remove(&event.host);
            return;
        }
        if event.skip_reason.is_some() {
            return;
        }
        let Some(assessment) = assess_request(&event.host, event.url.as_deref()) else {
            return;
        };
        let process_label = if event.process.pid == 0 {
            event.process.name.clone()
        } else {
            format!("{} ({})", event.process.name, event.process.pid)
        };
        if let Some(entry) = self.suspicious.get_mut(&event.host) {
            entry.count += 1;
            entry.last_seen_ms = entry.last_seen_ms.max(event.timestamp_ms);
            entry.score = entry.score.max(assessment.score);
            for signal in assessment.signals {
                if !entry.signals.contains(&signal) {
                    entry.signals.push(signal);
                }
            }
            entry.processes.insert(process_label);
        } else if self.suspicious.len() < SUSPICIOUS_CAPACITY {
            let mut processes = BTreeSet::new();
            processes.insert(process_label);
            self.suspicious.insert(
                event.host.clone(),
                SuspiciousHost {
                    host: event.host.clone(),
                    score: assessment.score,
                    signals: assessment.signals,
                    count: 1,
                    last_seen_ms: event.timestamp_ms,
                    processes,
                },
            );
        }
    }

    fn prune_suspicious_matching(&mut self, rule: &str) {
        self.suspicious
            .retain(|host, _| !rule_matches_host(host, rule));
    }

    fn rules_changed(&mut self, cx: &mut Context<Self>, message: String) {
        match save_rules(&self.custom_rules) {
            Ok(()) => {
                self.rules_message = Some(message.clone());
                logging::info(format!(
                    "user rules changed: blocked={} allowed={} ({message})",
                    self.custom_rules.blocked.len(),
                    self.custom_rules.allowed.len()
                ));
            }
            Err(err) => {
                logging::error(format!("rules save failed: {err}"));
                self.rules_message =
                    Some(format!("{message}, но сохранить правила не удалось: {err}"));
            }
        }
        self.rebuild_engine(cx);
        cx.notify();
    }

    fn block_host(&mut self, host: &str, cx: &mut Context<Self>) {
        match self.custom_rules.add_blocked(host) {
            Ok(normalized) => {
                self.prune_suspicious_matching(&normalized);
                self.rules_changed(
                    cx,
                    format!("Домен {normalized} добавлен в пользовательскую базу блокировки"),
                );
            }
            Err(err) => {
                self.rules_message = Some(err);
                cx.notify();
            }
        }
    }

    fn allow_host(&mut self, host: &str, cx: &mut Context<Self>) {
        match self.custom_rules.add_allowed(host) {
            Ok(normalized) => {
                self.prune_suspicious_matching(&normalized);
                self.rules_changed(
                    cx,
                    format!("Домен {normalized} добавлен в разрешённые (исключён из блокировки)"),
                );
            }
            Err(err) => {
                self.rules_message = Some(err);
                cx.notify();
            }
        }
    }

    fn remove_rule(&mut self, host: &str, blocked: bool, cx: &mut Context<Self>) {
        let removed = if blocked {
            self.custom_rules.remove_blocked(host)
        } else {
            self.custom_rules.remove_allowed(host)
        };
        if removed {
            let message = if blocked {
                format!("Правило блокировки {host} удалено")
            } else {
                format!("Правило разрешения {host} удалено")
            };
            self.rules_changed(cx, message);
        }
    }

    fn add_rule_from_input(&mut self, block: bool, cx: &mut Context<Self>) {
        let value = self.rule_input.read(cx).value().to_string();
        if block {
            self.block_host(&value, cx);
        } else {
            self.allow_host(&value, cx);
        }
    }

    fn clear_suspicious(&mut self, cx: &mut Context<Self>) {
        self.suspicious.clear();
        self.rules_message = Some("Список подозрительных запросов очищен".to_owned());
        cx.notify();
    }

    fn clear_history(&mut self, cx: &mut Context<Self>) {
        self.store = ActivityStore::new(HISTORY_CAPACITY);
        self.selected_process = None;
        cx.notify();
    }

    // ------------------------------------------------------------------ System tray

    fn handle_tray_command(&mut self, command: TrayCommand, cx: &mut Context<Self>) {
        match command {
            TrayCommand::ShowWindow => self.show_main_window(cx),
            TrayCommand::ToggleProtection => {
                logging::info("tray: toggle protection requested");
                self.toggle_protection(cx);
                cx.notify();
            }
            TrayCommand::Exit => self.exit_from_tray(cx),
        }
    }

    fn show_main_window(&mut self, cx: &mut Context<Self>) {
        logging::info("tray: showing main window");
        if self.main_hwnd != 0 {
            show_window(self.main_hwnd);
        }
        let handle = self.window_handle;
        cx.spawn(async move |_this, cx| {
            let _ = handle.update(cx, |_, window, _| {
                window.activate_window();
                window.refresh();
            });
        })
        .detach();
        cx.notify();
    }

    fn exit_from_tray(&mut self, cx: &mut Context<Self>) {
        logging::info("tray: exit requested");
        self.allow_close.set(true);
        if self.main_hwnd != 0 {
            post_close(self.main_hwnd);
        } else {
            cx.quit();
        }
    }

    fn toggle_minimize_to_tray(&mut self, cx: &mut Context<Self>) {
        let next = !self.minimize_to_tray.get();
        self.minimize_to_tray.set(next);
        self.ui_settings.minimize_to_tray_on_close = next;
        match save_settings(&self.ui_settings) {
            Ok(()) => {
                self.settings_message = Some(if next {
                    "Закрытие окна сворачивает Trackbane в трей".to_owned()
                } else {
                    "Закрытие окна завершает Trackbane".to_owned()
                });
                logging::info(format!("ui setting minimize_to_tray_on_close={next}"));
            }
            Err(err) => {
                logging::error(format!("settings save failed: {err}"));
                self.settings_message = Some(format!("Не удалось сохранить настройки: {err}"));
            }
        }
        cx.notify();
    }

    // ------------------------------------------------------------------ Statistics

    fn flush_stats(&mut self) {
        if !self.stats_dirty {
            return;
        }
        self.last_stats_save = Some(Instant::now());
        match save_stats(&self.stats) {
            Ok(()) => {
                self.stats_dirty = false;
            }
            Err(err) => {
                logging::error(format!("stats save failed: {err}"));
            }
        }
    }

    fn maybe_save_stats(&mut self) {
        if !self.stats_dirty {
            return;
        }
        let due = self
            .last_stats_save
            .map(|last| last.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if due {
            self.flush_stats();
        }
    }

    fn export_stats(&mut self, cx: &mut Context<Self>) {
        let now = unix_ms_now();
        match write_export(&self.profile, &self.stats, now) {
            Ok(path) => {
                logging::info(format!("stats exported: {}", path.display()));
                self.stats_message = Some(format!(
                    "Статистика экспортирована: {} (дней: {}, событий: {})",
                    path.display(),
                    self.stats.days.len(),
                    self.stats.total_blocked
                ));
            }
            Err(err) => {
                logging::error(format!("stats export failed: {err}"));
                self.stats_message = Some(format!("Не удалось экспортировать статистику: {err}"));
            }
        }
        cx.notify();
    }

    fn import_stats(&mut self, cx: &mut Context<Self>) {
        let typed = self
            .stats_import_input
            .read(cx)
            .value()
            .trim()
            .trim_matches('"')
            .to_owned();
        let path = if typed.is_empty() {
            match latest_export_path() {
                Some(path) => path,
                None => {
                    self.stats_message = Some(format!(
                        "Файл экспорта не найден в {}",
                        exports_dir()
                            .map(|dir| dir.display().to_string())
                            .unwrap_or_else(|| "папке exports".to_owned())
                    ));
                    cx.notify();
                    return;
                }
            }
        } else {
            PathBuf::from(typed)
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) => {
                self.stats_message =
                    Some(format!("Не удалось прочитать {}: {err}", path.display()));
                cx.notify();
                return;
            }
        };
        let export = match decode_export(&text) {
            Ok(export) => export,
            Err(err) => {
                self.stats_message = Some(format!(
                    "Не удалось импортировать {}: {err}",
                    path.display()
                ));
                cx.notify();
                return;
            }
        };
        let imported_days = export.stats.days.len();
        let imported_events = export.stats.total_blocked;
        self.stats.merge_from(&export.stats);
        self.stats_dirty = true;
        self.flush_stats();
        logging::info(format!(
            "stats imported from {} (source computer: {}, days: {}, events: {}); local total: {}",
            path.display(),
            export.profile.computer_name,
            imported_days,
            imported_events,
            self.stats.total_blocked
        ));
        self.stats_message = Some(format!(
            "Импортировано из {} (ПК «{}»): дней — {}, событий — {}; всего в локальной базе: {}",
            path.display(),
            export.profile.computer_name,
            imported_days,
            imported_events,
            self.stats.total_blocked
        ));
        cx.notify();
    }

    // ------------------------------------------------------------------ Protection

    fn toggle_protection(&mut self, cx: &mut Context<Self>) {
        if self.protection_busy {
            return;
        }
        if self.protection.is_some() {
            self.stop_protection(cx, false);
        } else {
            self.start_protection(cx);
        }
    }

    fn start_protection(&mut self, cx: &mut Context<Self>) {
        if self.protection_busy || self.protection.is_some() {
            return;
        }
        self.refresh_system_network();
        let upstreams = self.selection.upstreams(&self.system_dns);
        if upstreams.is_empty() {
            self.status_message = Some(
                "Не выбрано ни одного DNS-резолвера: включите резолвер или fallback на вкладке DNS"
                    .to_owned(),
            );
            cx.notify();
            return;
        }
        let Some(adapter) = self.primary_adapter.clone() else {
            self.status_message = Some("Не найден активный сетевой адаптер".to_owned());
            cx.notify();
            return;
        };
        if adapter.dns_servers.iter().any(|ip| ip.is_loopback()) {
            self.status_message = Some(
                "DNS адаптера уже указывает на loopback (127.0.0.1). Сбросьте DNS на DHCP на вкладке DNS и повторите."
                    .to_owned(),
            );
            cx.notify();
            return;
        }

        self.protection_busy = true;
        self.status_message = None;
        cx.notify();

        let (events_tx, mut events_rx) = mpsc::unbounded_channel::<RequestEvent>();

        // Live events listener: batches events and stores them into the activity store.
        cx.spawn(async move |this, cx| {
            let mut last_rate_warning: Option<std::time::Instant> = None;
            loop {
                let Some(first) = events_rx.recv().await else {
                    break;
                };
                let mut batch = vec![first];
                cx.background_executor()
                    .timer(Duration::from_millis(80))
                    .await;
                while batch.len() < 1000 {
                    match events_rx.try_recv() {
                        Ok(event) => batch.push(event),
                        Err(_) => break,
                    }
                }
                if batch.len() >= 100 {
                    let now = std::time::Instant::now();
                    let should_warn = last_rate_warning
                        .map(|last| now.duration_since(last) >= Duration::from_secs(5))
                        .unwrap_or(true);
                    if should_warn {
                        last_rate_warning = Some(now);
                        logging::warn(format!(
                            "high event rate: {} events in one UI batch (sample host: {})",
                            batch.len(),
                            batch
                                .last()
                                .map(|event| event.host.clone())
                                .unwrap_or_default()
                        ));
                    }
                }
                if this
                    .update(cx, |view, cx| {
                        for event in batch {
                            view.observe_event(&event);
                            view.store.record(event);
                        }
                        view.maybe_save_stats();
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        let runtime = self.runtime.clone();
        let engine = Arc::clone(&self.engine);
        let wintun_dll = self.wintun_dll.clone();
        let allow_tun = self.allow_tun;

        cx.spawn(async move |this, cx| {
            let params = StartParams {
                engine,
                upstreams,
                adapter,
                events: events_tx,
                wintun_dll,
                allow_tun,
                block_quic: true,
            };
            let result = runtime
                .spawn(async move { start_protection(params).await })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.protection_busy = false;
                match result {
                    Ok(Ok(protection)) => {
                        logging::info("protection enabled from UI");
                        view.protection = Some(protection);
                        view.status_message = None;
                        view.refresh_system_network();
                    }
                    Ok(Err(err)) => {
                        logging::error(format!("protection start failed: {err}"));
                        view.status_message = Some(err);
                        view.refresh_system_network();
                    }
                    Err(err) => {
                        logging::error(format!("protection start task failed: {err}"));
                        view.status_message = Some(format!("Ошибка фоновой задачи: {err}"));
                        view.refresh_system_network();
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn stop_protection(&mut self, cx: &mut Context<Self>, restart: bool) {
        let Some(protection) = self.protection.take() else {
            return;
        };
        self.protection_busy = true;
        cx.notify();
        let runtime = self.runtime.clone();
        cx.spawn(async move |this, cx| {
            let _ = runtime.spawn_blocking(move || drop(protection)).await;
            let _ = this.update(cx, |view, cx| {
                view.protection_busy = false;
                view.refresh_system_network();
                view.status_message = Some("Защита выключена, DNS восстановлен".to_owned());
                logging::info(if restart {
                    "protection stopped for restart"
                } else {
                    "protection disabled from UI"
                });
                if restart {
                    view.start_protection(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ------------------------------------------------------------------ DNS actions

    fn toggle_resolver(&mut self, id: &str) {
        if let Some(pos) = self
            .selection
            .selected_ids
            .iter()
            .position(|item| item == id)
        {
            self.selection.selected_ids.remove(pos);
        } else {
            self.selection.selected_ids.push(id.to_owned());
        }
    }

    fn remove_custom(&mut self, id: &str) {
        self.selection.custom.retain(|entry| entry.id != id);
        self.selection.selected_ids.retain(|item| item != id);
        self.probes.retain(|probe| probe.resolver_id != id);
        self.catalog = self.selection.catalog(&self.system_dns);
    }

    fn add_custom(&mut self, value: &str) -> Result<String, String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err("Введите IP-адрес DNS-сервера".to_owned());
        }
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("Некорректный IP-адрес: {trimmed}"))?;
        if self
            .selection
            .custom
            .iter()
            .any(|entry| entry.addresses.contains(&ip))
        {
            return Err("Такой DNS уже добавлен".to_owned());
        }
        let entry = make_custom_resolver(format!("Свой DNS ({ip})"), vec![ip]);
        self.selection.custom.push(entry);
        self.catalog = self.selection.catalog(&self.system_dns);
        Ok(format!("Добавлен свой DNS {ip}"))
    }

    fn start_probe(&mut self, cx: &mut Context<Self>, only_ids: Option<Vec<String>>) {
        if self.dns_busy {
            return;
        }
        self.dns_busy = true;
        self.dns_message = None;
        cx.notify();

        let runtime = self.runtime.clone();
        let catalog = self.catalog.clone();
        cx.spawn(async move |this, cx| {
            let ids = only_ids.clone();
            let result = runtime
                .spawn(async move {
                    probe_catalog(
                        &catalog,
                        "example.com",
                        Duration::from_millis(2500),
                        ids.as_deref(),
                    )
                    .await
                })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.dns_busy = false;
                match result {
                    Ok(probes) => {
                        if let Some(ids) = &only_ids {
                            view.probes
                                .retain(|probe| !ids.iter().any(|id| id == &probe.resolver_id));
                        } else {
                            view.probes.clear();
                        }
                        view.dns_message = Some(format!(
                            "Проверка завершена: адресов проверено — {}",
                            probes.len()
                        ));
                        view.probes.extend(probes);
                    }
                    Err(err) => {
                        view.dns_message = Some(format!("Ошибка проверки: {err}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn assign_direct(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.protection_active() {
            self.dns_message =
                Some("Защита активна: сначала выключите её, чтобы вручную менять DNS".to_owned());
            cx.notify();
            return;
        }
        let Some(entry) = self.catalog.find(id).cloned() else {
            self.dns_message = Some("Резолвер не найден".to_owned());
            cx.notify();
            return;
        };
        if entry.addresses.is_empty() {
            self.dns_message = Some(format!("У резолвера «{}» нет адресов", entry.name));
            cx.notify();
            return;
        }
        let Some(adapter) = self.primary_adapter.clone() else {
            self.dns_message = Some("Не найден активный сетевой адаптер".to_owned());
            cx.notify();
            return;
        };
        self.run_dns_change(
            cx,
            adapter.if_index,
            entry.addresses.clone(),
            format!("Назначен DNS «{}»", entry.name),
            false,
            adapter.name.clone(),
        );
    }

    fn assign_loopback(&mut self, cx: &mut Context<Self>) {
        if self.protection_active() {
            return;
        }
        let Some(adapter) = self.primary_adapter.clone() else {
            self.dns_message = Some("Не найден активный сетевой адаптер".to_owned());
            cx.notify();
            return;
        };
        self.run_dns_change(
            cx,
            adapter.if_index,
            vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            "Назначен DNS Trackbane (127.0.0.1)".to_owned(),
            false,
            adapter.name.clone(),
        );
    }

    fn reset_dns(&mut self, cx: &mut Context<Self>) {
        if self.protection_active() {
            return;
        }
        let Some(adapter) = self.primary_adapter.clone() else {
            self.dns_message = Some("Не найден активный сетевой адаптер".to_owned());
            cx.notify();
            return;
        };
        self.run_dns_change(
            cx,
            adapter.if_index,
            Vec::new(),
            "DNS сброшен на автоматический (DHCP)".to_owned(),
            true,
            adapter.name.clone(),
        );
    }

    fn run_dns_change(
        &mut self,
        cx: &mut Context<Self>,
        if_index: u32,
        servers: Vec<IpAddr>,
        label: String,
        reset: bool,
        adapter_name: String,
    ) {
        if self.dns_busy {
            return;
        }
        self.dns_busy = true;
        self.dns_message = None;
        cx.notify();
        let runtime = self.runtime.clone();
        cx.spawn(async move |this, cx| {
            let result = runtime
                .spawn_blocking(move || {
                    if reset {
                        reset_system_dns(if_index)
                    } else {
                        assign_system_dns(if_index, &servers)
                    }
                })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.dns_busy = false;
                match result {
                    Ok(Ok(())) => {
                        logging::info(format!("DNS changed: {label} (adapter {adapter_name})"));
                        view.dns_message = Some(format!("{label} · адаптер «{adapter_name}»"));
                        view.refresh_system_network();
                    }
                    Ok(Err(err)) => {
                        logging::error(format!("DNS change failed: {err}"));
                        view.dns_message = Some(format!(
                            "Не удалось изменить DNS (нужны права администратора): {err}"
                        ));
                    }
                    Err(err) => {
                        logging::error(format!("DNS change task failed: {err}"));
                        view.dns_message = Some(format!("Ошибка фоновой задачи: {err}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn probe_summary(&self, resolver_id: &str) -> Option<ProbeSummary> {
        let mut probes = self
            .probes
            .iter()
            .filter(|probe| probe.resolver_id == resolver_id);
        let first = probes.next()?;
        let mut any_ok = first.ok;
        let mut best: Option<f64> = if first.ok { first.latency_ms } else { None };
        let mut errors: Vec<String> = Vec::new();
        if !first.ok {
            errors.push(first.detail.clone());
        }
        for probe in probes {
            if probe.ok {
                any_ok = true;
                let latency = probe.latency_ms.unwrap_or(f64::MAX);
                best = Some(match best {
                    Some(current) => current.min(latency),
                    None => latency,
                });
            } else {
                errors.push(probe.detail.clone());
            }
        }
        let details = if any_ok {
            match best {
                Some(ms) => format!("A-запрос example.com: OK · {ms:.0} мс"),
                None => "A-запрос example.com: OK".to_owned(),
            }
        } else {
            errors.join("; ")
        };
        Some(ProbeSummary {
            ok: any_ok,
            details,
        })
    }
}

pub(crate) fn init_theme(cx: &mut App) {
    apply_theme(cx);
}

impl Drop for AppView {
    fn drop(&mut self) {
        // Explicit line so the log distinguishes a normal shutdown (window closed, installer
        // Restart Manager, OS session end) from a crash: a hard crash or panic never reaches it.
        logging::info(
            "application shutting down (window closed, installer Restart Manager, or OS session end)",
        );
        self.flush_stats();
        if let Some(mut tray) = self.tray.take() {
            tray.shutdown();
        }
        // Protection's Drop restores DNS, removes TUN routes and stops the Wintun session.
        self.protection.take();
    }
}
