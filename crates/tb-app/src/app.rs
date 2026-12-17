//! Trackbane desktop UI (GPUI + gpui-kit).
//!
//! Screens: Dashboard, Processes (per-process blocked/allowed counters + address details),
//! Activity (live events), DNS (select / probe / assign resolvers), Settings (policy).
//!
//! The "Включить защиту" button starts real protection: the DNS filtering proxy on
//! 127.0.0.1:53 with the system DNS switched to it, plus TUN/SNI filtering when Wintun and
//! Administrator rights allow it. Live events from both proxies are recorded into the
//! in-memory activity store and shown on the Dashboard / Processes / Activity screens.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::AnyWindowHandle;
use gpui_kit::base::StyledExt as _;
use gpui_kit::component::TitleBar;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use tb_activity::{ActivityStore, AddressSummary, ProcessSummary, RequestEvent, RequestRecord};
use tb_data::Database;
use tb_engine::{
    Action, CustomRules, Engine, MatchReason, Policy, RU_TRACKER_RULES, SkipReason, TrackerInfo,
    WINDOWS_TELEMETRY_RULES, assess_request, rule_matches_host,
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

const BG: u32 = 0x0f1522;
const BG_SIDEBAR: u32 = 0x0b101b;
const PANEL: u32 = 0x151d2c;
const PANEL_2: u32 = 0x1c273a;
const BORDER: u32 = 0x27344b;
const TEXT: u32 = 0xe8eef8;
const MUTED: u32 = 0x8fa0b8;
const ACCENT: u32 = 0x5b9bff;
const BLOCK: u32 = 0xff6b7a;
const ALLOW: u32 = 0x3ecf8e;
const WARN: u32 = 0xf5b942;
const HISTORY_CAPACITY: usize = 2000;
/// Maximum number of activity rows rendered per frame (the store keeps more).
const ACTIVITY_ROWS_LIMIT: usize = 200;
/// Maximum number of suspicious host candidates kept in memory.
const SUSPICIOUS_CAPACITY: usize = 300;
/// Maximum number of suspicious host rows rendered per frame.
const ANALYTICS_ROWS_LIMIT: usize = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Dashboard,
    Processes,
    Activity,
    Analytics,
    Stats,
    Dns,
    Settings,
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
    activity_only_blocked: bool,

    // Real-time analytics candidates and user rules ("user database")
    suspicious: BTreeMap<String, SuspiciousHost>,
    custom_rules: CustomRules,
    rules_message: Option<String>,
    rule_input: Entity<InputState>,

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

    // Protection
    protection: Option<Protection>,
    protection_busy: bool,
    status_message: Option<String>,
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
        let custom_dns_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("Свой DNS, например 94.140.14.140"));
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
            activity_only_blocked: false,
            suspicious: BTreeMap::new(),
            custom_rules,
            rules_message,
            rule_input,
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
            protection: None,
            protection_busy: false,
            status_message,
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

    fn protection_button(&self, cx: &mut Context<Self>) -> AnyElement {
        let (label, bg, border, text_color) = if self.protection_busy {
            ("Выполняется...", PANEL_2, BORDER, MUTED)
        } else if self.protection.is_some() {
            ("Выключить защиту", 0x4a1f28, BLOCK, TEXT)
        } else {
            ("Включить защиту", 0x1e3a66, ACCENT, TEXT)
        };
        let enabled = !self.protection_busy;
        div()
            .id("protection-toggle")
            .px_4()
            .py_2()
            .rounded(px(8.))
            .border_1()
            .border_color(rgb(border))
            .bg(rgb(bg))
            .text_color(rgb(text_color))
            .text_sm()
            .font_semibold()
            .flex_none()
            .when(enabled, |el| {
                el.cursor_pointer()
                    .hover(|style| style.bg(rgb(0x2a3a58)))
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.toggle_protection(cx);
                        cx.notify();
                    }))
            })
            .child(label)
            .into_any_element()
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
        self.status_message = None;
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
                        view.status_message = Some(format!(
                            "Проверка завершена: адресов проверено — {}",
                            probes.len()
                        ));
                        view.probes.extend(probes);
                    }
                    Err(err) => {
                        view.status_message = Some(format!("Ошибка проверки: {err}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn assign_direct(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.protection_active() {
            self.status_message =
                Some("Защита активна: сначала выключите её, чтобы вручную менять DNS".to_owned());
            cx.notify();
            return;
        }
        let Some(entry) = self.catalog.find(id).cloned() else {
            self.status_message = Some("Резолвер не найден".to_owned());
            cx.notify();
            return;
        };
        if entry.addresses.is_empty() {
            self.status_message = Some(format!("У резолвера «{}» нет адресов", entry.name));
            cx.notify();
            return;
        }
        let Some(adapter) = self.primary_adapter.clone() else {
            self.status_message = Some("Не найден активный сетевой адаптер".to_owned());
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
            self.status_message = Some("Не найден активный сетевой адаптер".to_owned());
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
            self.status_message = Some("Не найден активный сетевой адаптер".to_owned());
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
        self.status_message = None;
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
                        view.status_message = Some(format!("{label} · адаптер «{adapter_name}»"));
                        view.refresh_system_network();
                    }
                    Ok(Err(err)) => {
                        logging::error(format!("DNS change failed: {err}"));
                        view.status_message = Some(format!(
                            "Не удалось изменить DNS (нужны права администратора): {err}"
                        ));
                    }
                    Err(err) => {
                        logging::error(format!("DNS change task failed: {err}"));
                        view.status_message = Some(format!("Ошибка фоновой задачи: {err}"));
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

    // ------------------------------------------------------------------ chrome

    fn nav_item(
        &self,
        section: Section,
        label: &'static str,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let active = self.section == section;
        div()
            .id(SharedString::from(format!("nav-{label}")))
            .w_full()
            .px_3()
            .py_2()
            .rounded(px(8.))
            .cursor_pointer()
            .bg(rgb(if active { PANEL_2 } else { BG_SIDEBAR }))
            .text_color(rgb(if active { TEXT } else { MUTED }))
            .text_sm()
            .when(active, |el| el.font_semibold())
            .hover(|style| style.bg(rgb(PANEL_2)).text_color(rgb(TEXT)))
            .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.section = section;
                cx.notify();
            }))
            .child(label)
            .into_any_element()
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> AnyElement {
        let process_count = self.store.processes().len();
        let (status_label, status_color) = if self.protection_busy {
            ("Выполняется...", WARN)
        } else if self.protection.is_some() {
            ("Активна", ALLOW)
        } else {
            ("Выключена", MUTED)
        };
        let mode_text = self
            .protection
            .as_ref()
            .map(|protection| protection.mode().label().to_owned());
        let note_text = self
            .protection
            .as_ref()
            .and_then(|protection| protection.note().map(str::to_owned));

        let mut protection_card = div()
            .flex()
            .flex_col()
            .gap_1()
            .p_3()
            .rounded(px(8.))
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(BORDER))
            .child(div().text_xs().text_color(rgb(MUTED)).child("Защита"))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(badge(status_label, status_color))
                    .when(mode_text.is_some(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgb(MUTED))
                                .child(mode_text.clone().unwrap_or_default()),
                        )
                    }),
            );
        if let Some(note) = note_text {
            protection_card =
                protection_card.child(div().text_xs().text_color(rgb(WARN)).child(note));
        }
        if !self.protection_active() && !self.protection_busy {
            protection_card = protection_card.child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("Кнопка «Включить защиту» — на вкладке «Обзор»"),
            );
        }
        protection_card = protection_card
            .child(div().text_xs().text_color(rgb(MUTED)).child(format!(
                "Заблокировано: {} · разрешено: {}",
                self.store.total_blocked(),
                self.store.total_allowed()
            )))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(format!("Процессов: {process_count}")),
            );

        div()
            .flex()
            .flex_col()
            .w(px(224.))
            .h_full()
            .flex_none()
            .bg(rgb(BG_SIDEBAR))
            .border_r_1()
            .border_color(rgb(BORDER))
            .p_3()
            .gap_1()
            .child(
                div()
                    .px_2()
                    .py_2()
                    .child(div().text_lg().font_semibold().child("Trackbane"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("блокировка трекеров и телеметрии"),
                    ),
            )
            .child(self.nav_item(Section::Dashboard, "Обзор", cx))
            .child(self.nav_item(Section::Processes, "Процессы", cx))
            .child(self.nav_item(Section::Activity, "Активность", cx))
            .child(self.nav_item(Section::Analytics, "Аналитика", cx))
            .child(self.nav_item(Section::Stats, "Статистика", cx))
            .child(self.nav_item(Section::Dns, "DNS", cx))
            .child(self.nav_item(Section::Settings, "Настройки", cx))
            .child(div().flex_1())
            .child(protection_card)
            .into_any_element()
    }

    fn main_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let content = match self.section {
            Section::Dashboard => self.view_dashboard(cx),
            Section::Processes => self.view_processes(cx),
            Section::Activity => self.view_activity(cx),
            Section::Analytics => self.view_analytics(cx),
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
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .p_6()
                    .w_full()
                    .child(content),
            )
            .into_any_element()
    }

    // ------------------------------------------------------------------ Dashboard

    fn protection_status_card(&self) -> AnyElement {
        let (badge_label, badge_color, text) = if self.protection_busy {
            (
                "Выполняется...",
                WARN,
                "Запуск или остановка защиты, подождите...".to_owned(),
            )
        } else if let Some(protection) = &self.protection {
            let note = protection
                .note()
                .map(|note| format!(" {note}"))
                .unwrap_or_default();
            (
                "Защита активна",
                ALLOW,
                format!(
                    "Режим: {}. Системный DNS переключён на 127.0.0.1 (Trackbane DNS-прокси), события поступают в реальном времени.{note}",
                    protection.mode().label()
                ),
            )
        } else {
            (
                "Защита выключена",
                MUTED,
                "Нажмите «Включить защиту»: запустится DNS-фильтр (и TUN/SNI, если доступны wintun.dll и права администратора), системный DNS переключится на 127.0.0.1, а запросы начнут появляться в «Процессах» и «Активности».".to_owned(),
            )
        };

        card()
            .w_full()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap_3()
                    .w_full()
                    .child(badge(badge_label, badge_color))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(TEXT))
                            .flex_1()
                            .min_w_0()
                            .child(text),
                    ),
            )
            .when(self.status_message.is_some(), |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(rgb(WARN))
                        .child(self.status_message.clone().unwrap_or_default()),
                )
            })
            .into_any_element()
    }

    fn view_dashboard(&self, cx: &mut Context<Self>) -> AnyElement {
        let processes = self.store.processes();
        let recent = self.store.recent(8);
        let stats = div()
            .flex()
            .flex_row()
            .gap_4()
            .w_full()
            .child(stat_card(
                "Заблокировано запросов",
                self.store.total_blocked().to_string(),
                BLOCK,
            ))
            .child(stat_card(
                "Разрешено запросов",
                self.store.total_allowed().to_string(),
                ALLOW,
            ))
            .child(stat_card(
                "Процессов под наблюдением",
                processes.len().to_string(),
                ACCENT,
            ));

        let mut top_rows: Vec<AnyElement> = Vec::new();
        if processes.is_empty() {
            top_rows.push(muted(
                "Пока нет данных. Включите защиту, чтобы увидеть реальные запросы.",
            ));
        }
        for (index, process) in processes.iter().take(6).enumerate() {
            top_rows.push(process_row(process, index, false, cx));
        }

        let mut event_rows: Vec<AnyElement> = Vec::new();
        if recent.is_empty() {
            event_rows.push(muted("Событий пока нет."));
        }
        for record in &recent {
            event_rows.push(event_row(record));
        }

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .w_full()
                    .child(section_header(
                        "Обзор",
                        "Сводка по заблокированным запросам и процессам",
                    ))
                    .child(self.protection_button(cx)),
            )
            .child(self.protection_status_card())
            .child(stats)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .w_full()
                    .items_start()
                    .child(
                        card()
                            .flex_1()
                            .min_w_0()
                            .gap_2()
                            .child(div().text_sm().font_semibold().child("Топ процессов"))
                            .child(div().flex().flex_col().gap_2().w_full().children(top_rows)),
                    )
                    .child(
                        card()
                            .flex_1()
                            .min_w_0()
                            .gap_2()
                            .child(div().text_sm().font_semibold().child("Последние события"))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .w_full()
                                    .children(event_rows),
                            ),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(self.db_status.clone()),
            )
            .into_any_element()
    }

    // ------------------------------------------------------------------ Processes

    fn view_processes(&self, cx: &mut Context<Self>) -> AnyElement {
        let processes = self.store.processes();

        let mut left_rows: Vec<AnyElement> = Vec::new();
        if processes.is_empty() {
            left_rows.push(muted(
                "Пока нет данных. Включите защиту на вкладке «Обзор».",
            ));
        }
        for (index, process) in processes.iter().enumerate() {
            let selected = self
                .selected_process
                .as_ref()
                .is_some_and(|(name, pid)| *name == process.name && *pid == process.pid);
            left_rows.push(process_row(process, index, selected, cx));
        }

        let details = match &self.selected_process {
            None => card().flex_1().min_w_0().child(muted(
                "Выберите процесс слева (или включите защиту, если список пуст)",
            )),
            Some((name, pid)) => {
                let summary = processes
                    .iter()
                    .find(|process| process.name == *name && process.pid == *pid);
                let addresses = self.store.addresses(name, *pid);
                let mut panel = card().flex_1().min_w_0().gap_3();
                panel = panel
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .child(div().text_lg().font_semibold().child(name.clone()))
                            .child(badge(format!("PID {pid}"), ACCENT)),
                    )
                    .child(
                        div().text_xs().text_color(rgb(MUTED)).child(
                            summary
                                .and_then(|process| process.exe_path.clone())
                                .unwrap_or_else(|| {
                                    if *pid == 0 {
                                        "системный DNS-резолвер: процесс не определяется".to_owned()
                                    } else {
                                        "путь к исполняемому файлу неизвестен".to_owned()
                                    }
                                }),
                        ),
                    );
                if let Some(summary) = summary {
                    panel = panel.child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!(
                                "Заблокировано: {} · разрешено: {} · уникальных адресов: {} · последняя активность: {}",
                                summary.blocked,
                                summary.allowed,
                                summary.unique_hosts,
                                format_time_ms(summary.last_seen_ms)
                            )),
                    );
                }
                panel = panel.child(div().h(px(1.)).w_full().bg(rgb(BORDER)));
                if addresses.is_empty() {
                    panel = panel.child(muted("У процесса пока нет адресов"));
                }
                for address in &addresses {
                    panel = panel.child(address_row(address));
                }
                panel
            }
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(section_header(
                "Процессы",
                "Какой процесс, сколько запросов сделал и по каким адресам",
            ))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_4()
                    .items_start()
                    .w_full()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .w(px(400.))
                            .flex_none()
                            .children(left_rows),
                    )
                    .child(details),
            )
            .into_any_element()
    }

    // ------------------------------------------------------------------ Activity

    fn view_activity(&self, cx: &mut Context<Self>) -> AnyElement {
        let records = self.store.recent(ACTIVITY_ROWS_LIMIT);
        let filter_label = if self.activity_only_blocked {
            "Фильтр: только заблокированные"
        } else {
            "Фильтр: все запросы"
        };
        let mut rows: Vec<AnyElement> = Vec::new();
        for record in &records {
            if self.activity_only_blocked && record.event.action != Action::Block {
                continue;
            }
            rows.push(event_row(record));
        }
        if rows.is_empty() {
            rows.push(muted(
                "Событий пока нет. Включите защиту на вкладке «Обзор».",
            ));
        }
        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .w_full()
                    .child(section_header(
                        "Активность",
                        "Последние перехваченные запросы (новые сверху)",
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(action_button(
                                "activity-filter",
                                filter_label,
                                self.activity_only_blocked,
                                true,
                                cx,
                                |this, _cx| {
                                    this.activity_only_blocked = !this.activity_only_blocked;
                                },
                            ))
                            .child(action_button(
                                "activity-clear",
                                "Очистить историю",
                                false,
                                true,
                                cx,
                                |this, cx| this.clear_history(cx),
                            )),
                    ),
            )
            .child(div().flex().flex_col().gap_2().w_full().children(rows))
            .into_any_element()
    }

    // ------------------------------------------------------------------ Analytics

    fn builtin_lists_card(&self, cx: &mut Context<Self>) -> AnyElement {
        let windows_on = self.policy.blocks_windows_telemetry();
        let ru_on = self.policy.blocks_russian_trackers();
        card()
            .w_full()
            .gap_2()
            .child(div().text_sm().font_semibold().child("Встроенные списки блокировки"))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("Дополняют базу Ghostery и работают в DNS- и TUN/SNI-режимах. Не затрагивают Центр обновления Windows, активацию, вход в учётную запись, порталы yandex.ru / vk.com / mail.ru и их CDN."),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .w_full()
                    .child(action_button(
                        "toggle-windows-telemetry",
                        if windows_on {
                            "Телеметрия Windows и Office: блокируется"
                        } else {
                            "Телеметрия Windows и Office: разрешена"
                        },
                        windows_on,
                        true,
                        cx,
                        |this, cx| {
                            let next = !this.policy.blocks_windows_telemetry();
                            this.policy.set_windows_telemetry_blocking(next);
                            this.rebuild_after_policy(cx);
                        },
                    ))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!("Правил: {}", WINDOWS_TELEMETRY_RULES.len())),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .w_full()
                    .child(action_button(
                        "toggle-ru-trackers",
                        if ru_on {
                            "Российские трекеры и счётчики: блокируются"
                        } else {
                            "Российские трекеры и счётчики: разрешены"
                        },
                        ru_on,
                        true,
                        cx,
                        |this, cx| {
                            let next = !this.policy.blocks_russian_trackers();
                            this.policy.set_russian_trackers_blocking(next);
                            this.rebuild_after_policy(cx);
                        },
                    ))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!("Правил: {}", RU_TRACKER_RULES.len())),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("Пути на общих порталах (vk.com/rtrg, yandex.ru/clck/..., mail.ru/pixel/...) на уровне DNS/SNI не блокируются без поломки самих сайтов — для них нужен MITM-режим или пользовательские правила."),
            )
            .into_any_element()
    }

    fn rule_row(&self, host: &str, blocked: bool, cx: &mut Context<Self>) -> AnyElement {
        let host_owned = host.to_owned();
        let id = SharedString::from(format!(
            "rule-{}-{}",
            if blocked { "block" } else { "allow" },
            host
        ));
        let button_id = SharedString::from(format!(
            "rule-remove-{}-{}",
            if blocked { "block" } else { "allow" },
            host
        ));
        div()
            .id(id)
            .w_full()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(8.))
            .bg(rgb(PANEL_2))
            .border_1()
            .border_color(rgb(BORDER))
            .child(badge(
                if blocked {
                    "блокируется"
                } else {
                    "разрешается"
                },
                if blocked { BLOCK } else { ALLOW },
            ))
            .child(
                div()
                    .text_sm()
                    .font_semibold()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(host.to_owned()),
            )
            .child(action_button(
                button_id,
                "Удалить",
                false,
                true,
                cx,
                move |this, cx| {
                    this.remove_rule(&host_owned, blocked, cx);
                },
            ))
            .into_any_element()
    }

    fn view_analytics(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut suspicious: Vec<&SuspiciousHost> = self.suspicious.values().collect();
        suspicious.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| a.host.cmp(&b.host))
        });

        let mut suspicious_rows: Vec<AnyElement> = Vec::new();
        if suspicious.is_empty() {
            suspicious_rows.push(muted(
                "Подозрительных неизвестных запросов пока нет. Включите защиту и пользуйтесь обычными приложениями — кандидаты появятся здесь в реальном времени.",
            ));
        }
        for item in suspicious.iter().take(ANALYTICS_ROWS_LIMIT) {
            let block_host = item.host.clone();
            let allow_host = item.host.clone();
            let score_color = if item.score >= 70 { BLOCK } else { WARN };
            let processes = if item.processes.is_empty() {
                "—".to_owned()
            } else {
                item.processes
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            suspicious_rows.push(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded(px(8.))
                    .bg(rgb(PANEL_2))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .w_full()
                            .child(badge(format!("риск {}", item.score), score_color))
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .child(item.host.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .child(format!("{} запр.", item.count)),
                            )
                            .child(action_button(
                                SharedString::from(format!("insight-block-{}", item.host)),
                                "Блокировать",
                                true,
                                true,
                                cx,
                                move |this, cx| this.block_host(&block_host, cx),
                            ))
                            .child(action_button(
                                SharedString::from(format!("insight-allow-{}", item.host)),
                                "Разрешить",
                                false,
                                true,
                                cx,
                                move |this, cx| this.allow_host(&allow_host, cx),
                            )),
                    )
                    .child(div().text_xs().text_color(rgb(MUTED)).child(format!(
                        "Признаки: {} · процессы: {} · последний раз: {}",
                        item.signals.join(", "),
                        processes,
                        format_time_ms(item.last_seen_ms)
                    )))
                    .into_any_element(),
            );
        }

        let total_rules = self.custom_rules.blocked.len() + self.custom_rules.allowed.len();
        let stats = div()
            .flex()
            .flex_row()
            .gap_4()
            .w_full()
            .child(stat_card(
                "Кандидатов на проверке",
                suspicious.len().to_string(),
                WARN,
            ))
            .child(stat_card(
                "Пользовательских правил",
                total_rules.to_string(),
                ACCENT,
            ))
            .child(stat_card(
                "Заблокировано запросов",
                self.store.total_blocked().to_string(),
                BLOCK,
            ));

        let rule_input_line: AnyElement = div()
            .w(px(320.))
            .child(Input::new(&self.rule_input).cleanable(false))
            .into_any_element();

        let rules_path_text = rules_file_path()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "недоступен".to_owned());

        let mut rule_rows: Vec<AnyElement> = Vec::new();
        for host in &self.custom_rules.blocked {
            rule_rows.push(self.rule_row(host, true, cx));
        }
        for host in &self.custom_rules.allowed {
            rule_rows.push(self.rule_row(host, false, cx));
        }
        if rule_rows.is_empty() {
            rule_rows.push(muted(
                "Пользовательских правил пока нет. Заблокируйте подозрительный домен выше или добавьте правило вручную.",
            ));
        }

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(section_header(
                "Аналитика",
                "Подозрительные запросы в реальном времени и пополнение пользовательской базы",
            ))
            .child(self.builtin_lists_card(cx))
            .child(stats)
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .w_full()
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .child("Подозрительные неизвестные запросы"),
                            )
                            .child(action_button(
                                "suspicious-clear",
                                "Очистить список",
                                false,
                                true,
                                cx,
                                |this, cx| this.clear_suspicious(cx),
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Сюда попадают разрешённые запросы к неизвестным базе доменам с признаками аналитики и слежения в имени или URL (analytics, telemetry, track, metrics, collect, pixel, metrika, счётчики, рекламные сети и т.п.). «Блокировать» добавляет домен в пользовательскую базу и применяет правило (защита перезапускается), «Разрешить» больше не показывает домен."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .w_full()
                            .children(suspicious_rows),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Пополнить базу вручную"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Домен или URL: правило блокировки действует на домен и все поддомены, разрешение исключает домен из всех автоматических блокировок. Правила сохраняются в rules.json и применяются сразу."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(rule_input_line)
                            .child(action_button(
                                "rule-add-block",
                                "Заблокировать",
                                true,
                                true,
                                cx,
                                |this, cx| this.add_rule_from_input(true, cx),
                            ))
                            .child(action_button(
                                "rule-add-allow",
                                "Разрешить",
                                false,
                                true,
                                cx,
                                |this, cx| this.add_rule_from_input(false, cx),
                            )),
                    )
                    .when(self.rules_message.is_some(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgb(WARN))
                                .child(self.rules_message.clone().unwrap_or_default()),
                        )
                    })
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!("Файл правил: {rules_path_text}")),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Пользовательская база правил"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Пользовательские правила имеют приоритет над встроенными списками и базой Ghostery; при совпадении побеждает более специфичный суффикс."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .w_full()
                            .children(rule_rows),
                    ),
            )
            .into_any_element()
    }

    // ------------------------------------------------------------------ Statistics

    fn view_stats(&self, cx: &mut Context<Self>) -> AnyElement {
        let today = local_today_days();
        let summary = self.stats.summary(self.stats_period, today);
        let timeline = self.stats.daily_counts(today, 14);

        let profile_rows = vec![
            profile_line("Компьютер", self.profile.computer_name.clone()),
            profile_line("Операционная система", self.profile.os_name.clone()),
            profile_line("Архитектура", self.profile.architecture.clone()),
            profile_line(
                "Процессор",
                format!(
                    "{} · логических потоков: {}",
                    self.profile.cpu, self.profile.cpu_logical_cores
                ),
            ),
            profile_line(
                "Оперативная память",
                if self.profile.ram_total_mb > 0 {
                    format!("{} МБ", self.profile.ram_total_mb)
                } else {
                    "—".to_owned()
                },
            ),
            profile_line("ID профиля", self.profile.profile_id.clone()),
            profile_line(
                "Первый запуск",
                format_datetime_utc_ms(self.profile.first_seen_ms),
            ),
            profile_line(
                "Файл профиля",
                profile_file_path()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "недоступен".to_owned()),
            ),
        ];

        let period_buttons = div()
            .flex()
            .flex_row()
            .gap_2()
            .child(action_button(
                "stats-period-day",
                "День",
                self.stats_period == StatsPeriod::Day,
                true,
                cx,
                |this, _cx| {
                    this.stats_period = StatsPeriod::Day;
                },
            ))
            .child(action_button(
                "stats-period-week",
                "Неделя",
                self.stats_period == StatsPeriod::Week,
                true,
                cx,
                |this, _cx| {
                    this.stats_period = StatsPeriod::Week;
                },
            ))
            .child(action_button(
                "stats-period-month",
                "Месяц",
                self.stats_period == StatsPeriod::Month,
                true,
                cx,
                |this, _cx| {
                    this.stats_period = StatsPeriod::Month;
                },
            ));

        let max_host_count = summary
            .hosts
            .first()
            .map(|item| item.count)
            .unwrap_or(0)
            .max(1);
        let mut host_rows: Vec<AnyElement> = Vec::new();
        if summary.hosts.is_empty() {
            host_rows.push(muted("За выбранный период заблокированных запросов нет."));
        }
        for (index, host) in summary.hosts.iter().take(150).enumerate() {
            let bar_width = ((host.count as f32 / max_host_count as f32) * 260.0).max(2.0);
            let tracker_text = host
                .tracker
                .as_ref()
                .map(|tracker| describe_tracker(Some(tracker)))
                .unwrap_or_else(|| "трекер не определён".to_owned());
            host_rows.push(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .rounded(px(8.))
                    .bg(rgb(PANEL_2))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .w_full()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .w(px(26.))
                                    .child(format!("{}", index + 1)),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .child(host.host.clone()),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .text_color(rgb(BLOCK))
                                    .child(host.count.to_string()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .w_full()
                            .child(
                                div()
                                    .h(px(6.))
                                    .w(px(bar_width))
                                    .flex_none()
                                    .rounded(px(3.))
                                    .bg(rgb(BLOCK)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .child(tracker_text),
                            ),
                    )
                    .into_any_element(),
            );
        }

        let max_day_count = timeline
            .iter()
            .map(|(_, count)| *count)
            .max()
            .unwrap_or(0)
            .max(1);
        let mut timeline_rows: Vec<AnyElement> = Vec::new();
        for (date, count) in &timeline {
            let bar_width = if *count == 0 {
                2.0
            } else {
                ((*count as f32 / max_day_count as f32) * 360.0).max(2.0)
            };
            timeline_rows.push(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .w(px(92.))
                            .child(date.clone()),
                    )
                    .child(
                        div()
                            .h(px(8.))
                            .w(px(bar_width))
                            .flex_none()
                            .rounded(px(4.))
                            .bg(rgb(if *count == 0 { BORDER } else { ACCENT })),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .child(count.to_string()),
                    )
                    .into_any_element(),
            );
        }

        let summary_text = format!(
            "Период: {} ({}). Уникальных трекеров за период: {}, дней с блокировками: {}.",
            self.stats_period.label(),
            self.stats_period.description(),
            summary.unique_hosts,
            summary.active_days
        );

        let import_line: AnyElement = div()
            .w(px(430.))
            .child(Input::new(&self.stats_import_input).cleanable(false))
            .into_any_element();
        let data_path_text = exports_dir()
            .map(|dir| dir.display().to_string())
            .unwrap_or_else(|| "недоступна".to_owned());

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(section_header(
                "Статистика",
                "Локальный профиль компьютера и дашборд заблокированных трекеров",
            ))
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .child("Профиль устройства (хранится только локально)"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Имя компьютера, ОС и характеристики железа определяются локально и сохраняются в profile.json. Данные никуда не отправляются."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .w_full()
                            .children(profile_rows),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .w_full()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .child("Заблокированные трекеры"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(MUTED))
                                            .child(summary_text),
                                    ),
                            )
                            .child(period_buttons),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_4()
                            .w_full()
                            .child(stat_card(
                                "Заблокировано за период",
                                summary.total_blocked.to_string(),
                                BLOCK,
                            ))
                            .child(stat_card(
                                "Уникальных трекеров",
                                summary.unique_hosts.to_string(),
                                WARN,
                            ))
                            .child(stat_card(
                                "Всего за всё время",
                                self.stats.total_blocked.to_string(),
                                ACCENT,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .w_full()
                            .children(host_rows),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .child("Заблокировано по дням (последние 14 дней)"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .w_full()
                            .children(timeline_rows),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Экспорт и импорт статистики"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Экспорт сохраняет JSON с локальным профилем и всей статистикой по дням и хостам в папку exports. Импорт объединяет данные (счётчики по дням и хостам суммируются). Файлы в %LOCALAPPDATA%\\Trackbane не удаляются при удалении или переустановке Trackbane."),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!("Папка экспорта: {data_path_text}")),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(action_button(
                                "stats-export",
                                "Экспортировать статистику",
                                true,
                                true,
                                cx,
                                |this, cx| this.export_stats(cx),
                            ))
                            .child(action_button(
                                "stats-open-exports",
                                "Открыть папку экспорта",
                                false,
                                true,
                                cx,
                                |_this, _cx| {
                                    if let Some(dir) = exports_dir() {
                                        let _ = std::fs::create_dir_all(&dir);
                                        open_in_explorer(&dir);
                                    }
                                },
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(import_line)
                            .child(action_button(
                                "stats-import",
                                "Импортировать",
                                false,
                                true,
                                cx,
                                |this, cx| this.import_stats(cx),
                            )),
                    )
                    .when(self.stats_message.is_some(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgb(WARN))
                                .child(self.stats_message.clone().unwrap_or_default()),
                        )
                    }),
            )
            .into_any_element()
    }

    // ------------------------------------------------------------------ DNS

    fn view_dns(&self, cx: &mut Context<Self>) -> AnyElement {
        let adapter_line = match &self.primary_adapter {
            Some(adapter) => format!(
                "Адаптер: {} (ifIndex {}) · DNS в системе: {}",
                adapter.name,
                adapter.if_index,
                if adapter.dns_servers.is_empty() {
                    "—".to_owned()
                } else {
                    adapter
                        .dns_servers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ),
            None => "Активный сетевой адаптер не найден".to_owned(),
        };
        let upstreams = self.selection.upstreams(&self.system_dns);
        let upstream_text = if upstreams.is_empty() {
            "не выбрано (включите резолверы или fallback)".to_owned()
        } else {
            upstreams
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" → ")
        };

        let mut rows: Vec<AnyElement> = Vec::new();
        for entry in self.catalog.all() {
            rows.push(self.resolver_row(entry, cx));
        }

        let manual_assign_enabled = !self.dns_busy && !self.protection_active();
        let custom_input_line: AnyElement = div()
            .w(px(280.))
            .child(Input::new(&self.custom_dns_input).cleanable(false))
            .into_any_element();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(section_header(
                "DNS",
                "Выбор, проверка и назначение DNS-резолверов",
            ))
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Сеть"))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(adapter_line))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!("Найдено адаптеров: {}", self.adapters.len())),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .child(format!(
                                "Upstream-порядок Trackbane DNS: {upstream_text}"
                            )),
                    )
                    .when(self.protection_active(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgb(ACCENT))
                                .child("Защита активна: системный DNS управляется Trackbane (127.0.0.1), прямые операции с DNS недоступны. Изменение выбора upstream применится после перезапуска защиты."),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .items_center()
                            .child(action_button(
                                "dns-probe-all",
                                "Проверить все",
                                true,
                                !self.dns_busy,
                                cx,
                                |this, cx| this.start_probe(cx, None),
                            ))
                            .child(action_button(
                                "dns-assign-loopback",
                                "Назначить Trackbane DNS (127.0.0.1)",
                                false,
                                manual_assign_enabled,
                                cx,
                                |this, cx| this.assign_loopback(cx),
                            ))
                            .child(action_button(
                                "dns-reset",
                                "Сбросить на DHCP",
                                false,
                                manual_assign_enabled,
                                cx,
                                |this, cx| this.reset_dns(cx),
                            ))
                            .when(self.dns_busy, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(ACCENT))
                                        .child("выполняется..."),
                                )
                            }),
                    )
                    .when(self.status_message.is_some(), |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(rgb(TEXT))
                                .child(self.status_message.clone().unwrap_or_default()),
                        )
                    }),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .child("Резолверы: выбор для upstream и проверка"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Отметьте «Использовать», чтобы включить резолвер в цепочку upstream-ов DNS-прокси Trackbane. Кнопка «Назначить» прописывает DNS напрямую в системе (нужны права администратора)."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(action_button(
                                "dns-fallbacks",
                                if self.selection.include_fallbacks {
                                    "Fallback-резолверы: включены"
                                } else {
                                    "Fallback-резолверы: выключены"
                                },
                                self.selection.include_fallbacks,
                                true,
                                cx,
                                |this, _cx| {
                                    this.selection.include_fallbacks =
                                        !this.selection.include_fallbacks;
                                },
                            )),
                    )
                    .child(div().flex().flex_col().gap_2().w_full().children(rows)),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Добавить свой DNS"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Укажите IP-адрес сервера (IPv4 или IPv6). Он появится в списке выше, его можно выбрать, проверить и назначить."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(custom_input_line)
                            .child(action_button(
                                "dns-add-custom",
                                "Добавить",
                                true,
                                !self.dns_busy,
                                cx,
                                |this, cx| {
                                    let value = this.custom_dns_input.read(cx).value().to_string();
                                    let message = match this.add_custom(&value) {
                                        Ok(message) => message,
                                        Err(message) => message,
                                    };
                                    this.status_message = Some(message);
                                    cx.notify();
                                },
                            )),
                    ),
            )
            .into_any_element()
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
        actions.push(action_button(
            SharedString::from(format!("probe-{}", entry.id)),
            "Проверить",
            false,
            !self.dns_busy,
            cx,
            move |this, cx| this.start_probe(cx, Some(vec![probe_id.clone()])),
        ));
        actions.push(action_button(
            SharedString::from(format!("assign-{}", entry.id)),
            "Назначить",
            false,
            !self.dns_busy && !self.protection_active() && !entry.addresses.is_empty(),
            cx,
            move |this, cx| this.assign_direct(&assign_id, cx),
        ));
        if entry.kind == ResolverKind::Custom {
            actions.push(action_button(
                SharedString::from(format!("remove-{}", entry.id)),
                "Удалить",
                false,
                true,
                cx,
                move |this, _cx| this.remove_custom(&remove_id),
            ));
        }

        let probe_line: AnyElement = match probe {
            Some(summary) => {
                let color = if summary.ok { ALLOW } else { BLOCK };
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(badge(if summary.ok { "OK" } else { "FAIL" }, color))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(summary.details),
                    )
                    .into_any_element()
            }
            None => div()
                .text_xs()
                .text_color(rgb(MUTED))
                .child("не проверялся")
                .into_any_element(),
        };

        div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .p_3()
            .rounded(px(8.))
            .bg(rgb(PANEL_2))
            .border_1()
            .border_color(rgb(if selected { ACCENT } else { BORDER }))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .w_full()
                    .child(
                        div()
                            .id(SharedString::from(format!("toggle-{}", entry.id)))
                            .w(px(18.))
                            .h(px(18.))
                            .flex()
                            .flex_none()
                            .items_center()
                            .justify_center()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(if selected { ACCENT } else { BORDER }))
                            .bg(rgb(if selected { ACCENT } else { BG_SIDEBAR }))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                                this.toggle_resolver(&toggle_id);
                                cx.notify();
                            }))
                            .when(selected, |el| {
                                el.child(div().text_xs().text_color(rgb(BG)).child("✓"))
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div().text_sm().font_semibold().child(entry.name.clone()),
                                    )
                                    .child(badge(kind_label, MUTED))
                                    .child(div().text_xs().text_color(rgb(TEXT)).child(addresses)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .child(entry.note.clone()),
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
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(probe_line),
            )
            .into_any_element()
    }

    // ------------------------------------------------------------------ Settings

    fn view_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut category_rows: Vec<AnyElement> = Vec::new();
        if self.db.categories.is_empty() {
            category_rows.push(muted("База trackerdb не загружена — категории недоступны"));
        }
        for category in &self.db.categories {
            let key = category.key.clone();
            let enabled = self.policy.is_category_blocked(&category.key);
            let handler_key = category.key.clone();
            let title = category_title_ru(&category.key, &category.name);
            category_rows.push(
                div()
                    .id(SharedString::from(format!("cat-{}", category.key)))
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded(px(8.))
                    .bg(rgb(PANEL_2))
                    .border_1()
                    .border_color(rgb(if enabled { BLOCK } else { BORDER }))
                    .cursor_pointer()
                    .hover(|style| style.bg(rgb(0x243149)))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                        if this.policy.is_category_blocked(&handler_key) {
                            this.policy.allow_category(&handler_key);
                        } else {
                            this.policy.block_category(&handler_key);
                        }
                        this.rebuild_after_policy(cx);
                        cx.notify();
                    }))
                    .child(badge(
                        if enabled {
                            "блокируется"
                        } else {
                            "разрешена"
                        },
                        if enabled { BLOCK } else { ALLOW },
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .child(div().text_sm().font_semibold().child(title))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .child(format!("{} · {}", key, category.description)),
                            ),
                    )
                    .into_any_element(),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .child(section_header(
                "Настройки",
                "Профиль политики и категории блокировки",
            ))
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Профиль политики"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Balanced защищает корневые домены крупных сервисов (google.com, yandex.ru и др.), strict блокирует все домены из trackerdb."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(action_button(
                                "profile-balanced",
                                "Balanced",
                                true,
                                true,
                                cx,
                                |this, cx| {
                                    this.policy = Policy::balanced();
                                    this.rebuild_after_policy(cx);
                                },
                            ))
                            .child(action_button(
                                "profile-strict",
                                "Strict",
                                false,
                                true,
                                cx,
                                |this, cx| {
                                    this.policy = Policy::strict();
                                    this.rebuild_after_policy(cx);
                                },
                            )),
                    ),
            )
            .child(self.builtin_lists_card(cx))
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Категории трекеров Ghostery"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Клик по строке включает или выключает блокировку категории. Изменения применяются к движку сразу; если защита активна, она перезапускается с новой политикой."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .w_full()
                            .children(category_rows),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Системный трей"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("При закрытии окна (X) Trackbane скрывается в системный трей и продолжает работать: защита, DNS-прокси и TUN/SNI остаются активными. Значок в трее: левый клик — открыть окно, правый клик — меню («Открыть Trackbane», «Включить / выключить защиту», «Выход»)."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .w_full()
                            .child(action_button(
                                "toggle-minimize-to-tray",
                                if self.minimize_to_tray.get() {
                                    "При закрытии окна сворачивать в трей: включено"
                                } else {
                                    "При закрытии окна сворачивать в трей: выключено"
                                },
                                self.minimize_to_tray.get(),
                                true,
                                cx,
                                |this, cx| this.toggle_minimize_to_tray(cx),
                            ))
                            .when(self.settings_message.is_some(), |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(WARN))
                                        .child(self.settings_message.clone().unwrap_or_default()),
                                )
                            }),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("Логи"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!(
                                "Файл лога: {}",
                                logging::log_file_path()
                                    .map(|path| path.display().to_string())
                                    .unwrap_or_else(|| "недоступен".to_owned())
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(action_button(
                                "open-log-file",
                                "Открыть файл лога",
                                false,
                                true,
                                cx,
                                |_this, _cx| {
                                    if let Some(path) = logging::log_file_path() {
                                        open_in_explorer(&path);
                                    }
                                },
                            ))
                            .child(action_button(
                                "open-log-dir",
                                "Открыть папку логов",
                                false,
                                true,
                                cx,
                                |_this, _cx| {
                                    if let Some(dir) = logging::log_dir() {
                                        open_in_explorer(&dir);
                                    }
                                },
                            )),
                    ),
            )
            .child(
                card()
                    .w_full()
                    .gap_2()
                    .child(div().text_sm().font_semibold().child("О приложении"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("Trackbane MVP: данные — Ghostery Tracker Database (CC-BY-NC-SA-4.0). Защита: DNS-фильтрующий прокси на 127.0.0.1:53 и (при наличии wintun.dll и прав администратора) TUN/SNI-прокси с атрибуцией процессов. При выходе или аварийном завершении DNS восстанавливается автоматически."),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(self.db_status.clone()),
                    ),
            )
            .into_any_element()
    }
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

impl Render for AppView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .w_full()
            .h_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .child(
                TitleBar::new().child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .px_3()
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(rgb(TEXT))
                                .child("Trackbane"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(MUTED))
                                .child("блокировка трекеров и телеметрии"),
                        ),
                ),
            )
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
    }
}

// ---------------------------------------------------------------------- UI helpers

fn open_in_explorer(path: &std::path::Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

fn category_title_ru(key: &str, fallback: &str) -> String {
    match key {
        "advertising" => "Реклама".to_owned(),
        "audio_video_player" => "Аудио/видео плееры".to_owned(),
        "consent" => "Cookie-согласия".to_owned(),
        "customer_interaction" => "Виджеты и поддержка".to_owned(),
        "extensions" => "Расширения".to_owned(),
        "hosting" => "Хостинг и CDN".to_owned(),
        "misc" => "Прочее".to_owned(),
        "pornvertising" => "Adult-реклама".to_owned(),
        "site_analytics" => "Аналитика сайтов".to_owned(),
        "social_media" => "Соцсети".to_owned(),
        "utilities" => "Утилиты".to_owned(),
        "windows_telemetry" => "Телеметрия Windows".to_owned(),
        "ru_trackers" => "Российские трекеры".to_owned(),
        "user_rules" => "Пользовательские правила".to_owned(),
        _ => fallback.to_owned(),
    }
}

fn card() -> Div {
    div()
        .flex()
        .flex_col()
        .bg(rgb(PANEL))
        .border_1()
        .border_color(rgb(BORDER))
        .rounded(px(12.))
        .p_4()
}

fn muted(text: impl Into<SharedString>) -> AnyElement {
    let text: SharedString = text.into();
    div()
        .text_sm()
        .text_color(rgb(MUTED))
        .child(text)
        .into_any_element()
}

fn badge(label: impl Into<SharedString>, color: u32) -> AnyElement {
    let label: SharedString = label.into();
    div()
        .px_2()
        .py_1()
        .rounded(px(8.))
        .border_1()
        .border_color(rgb(color))
        .text_color(rgb(color))
        .text_xs()
        .font_semibold()
        .flex_none()
        .child(label)
        .into_any_element()
}

fn section_header(title: &'static str, subtitle: &'static str) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_xl().font_semibold().child(title))
        .child(div().text_sm().text_color(rgb(MUTED)).child(subtitle))
        .into_any_element()
}

fn stat_card(label: &'static str, value: String, color: u32) -> AnyElement {
    card()
        .flex_1()
        .min_w_0()
        .gap_1()
        .child(div().text_xs().text_color(rgb(MUTED)).child(label))
        .child(
            div()
                .text_2xl()
                .font_semibold()
                .text_color(rgb(color))
                .child(value),
        )
        .into_any_element()
}

fn action_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    accent: bool,
    enabled: bool,
    cx: &mut Context<AppView>,
    handler: impl Fn(&mut AppView, &mut Context<AppView>) + 'static,
) -> AnyElement {
    let label: SharedString = label.into();
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded(px(8.))
        .border_1()
        .border_color(rgb(if accent { ACCENT } else { BORDER }))
        .bg(rgb(if accent { 0x1e3a66 } else { PANEL_2 }))
        .text_color(rgb(if enabled { TEXT } else { MUTED }))
        .text_sm()
        .flex_none()
        .when(enabled, |el| {
            el.cursor_pointer()
                .hover(|style| style.bg(rgb(0x2a3a58)))
                .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                    handler(this, cx);
                    cx.notify();
                }))
        })
        .child(label)
        .into_any_element()
}

/// One selectable process row (used on Dashboard and Processes screens).
fn process_row(
    process: &ProcessSummary,
    index: usize,
    selected: bool,
    cx: &mut Context<AppView>,
) -> AnyElement {
    let name = process.name.clone();
    let pid = process.pid;
    div()
        .id(SharedString::from(format!("process-{index}-{pid}")))
        .w_full()
        .flex()
        .flex_row()
        .items_center()
        .gap_3()
        .px_3()
        .py_2()
        .rounded(px(8.))
        .bg(rgb(if selected { PANEL_2 } else { PANEL }))
        .border_1()
        .border_color(rgb(if selected { ACCENT } else { BORDER }))
        .cursor_pointer()
        .hover(|style| style.bg(rgb(PANEL_2)))
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            this.selected_process = Some((name.clone(), pid));
            this.section = Section::Processes;
            cx.notify();
        }))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap_1()
                .child(
                    div()
                        .text_sm()
                        .font_semibold()
                        .truncate()
                        .child(process.name.clone()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MUTED))
                        .truncate()
                        .child(format!(
                            "PID {} · адресов: {} · {}",
                            process.pid,
                            process.unique_hosts,
                            format_time_ms(process.last_seen_ms)
                        )),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .flex_none()
                .child(badge(format!("{} блок", process.blocked), BLOCK))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MUTED))
                        .child(format!("{} разреш.", process.allowed)),
                ),
        )
        .into_any_element()
}

fn address_row(address: &AddressSummary) -> AnyElement {
    let last_action = address.last_action.map(Action::as_str).unwrap_or("-");
    let last_color = match address.last_action {
        Some(Action::Block) => BLOCK,
        Some(Action::Allow) => ALLOW,
        None => MUTED,
    };
    let mut details: Vec<String> = Vec::new();
    if let Some(matched) = &address.matched {
        let label = match address.match_reason {
            Some(MatchReason::Domain) => "домен",
            Some(MatchReason::UrlFilter) => "фильтр",
            None => "совпадение",
        };
        details.push(format!("{label}: {matched}"));
    }
    if let Some(skip) = address.skip_reason {
        details.push(describe_skip(skip).to_owned());
    }
    if !address.ports.is_empty() {
        let ports: Vec<String> = address.ports.iter().map(u16::to_string).collect();
        details.push(format!("порты: {}", ports.join(", ")));
    }
    if !address.remote_ips.is_empty() {
        details.push(format!("IP: {}", address.remote_ips.join(", ")));
    }
    if !address.sources.is_empty() {
        let sources: Vec<&str> = address
            .sources
            .iter()
            .map(|source| source.as_str())
            .collect();
        details.push(format!("источник: {}", sources.join("+")));
    }
    if let Some(url) = &address.last_url {
        details.push(format!("URL: {url}"));
    }

    div()
        .w_full()
        .flex()
        .flex_col()
        .gap_1()
        .p_3()
        .rounded(px(8.))
        .bg(rgb(PANEL_2))
        .border_1()
        .border_color(rgb(BORDER))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .w_full()
                .child(badge(last_action, last_color))
                .child(
                    div()
                        .text_sm()
                        .font_semibold()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(address.host.clone()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(BLOCK))
                        .child(format!("{} блок", address.blocked)),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MUTED))
                        .child(format!("{} разреш.", address.allowed)),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(TEXT))
                .child(describe_tracker(address.tracker.as_ref())),
        )
        .when(!details.is_empty(), |el| {
            el.child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(details.join(" · ")),
            )
        })
        .into_any_element()
}

fn event_row(record: &RequestRecord) -> AnyElement {
    let event = &record.event;
    let action_color = match event.action {
        Action::Block => BLOCK,
        Action::Allow => ALLOW,
    };
    let mut details: Vec<String> = Vec::new();
    details.push(describe_tracker(event.tracker.as_ref()));
    if let Some(matched) = &event.matched {
        let label = match event.match_reason {
            Some(MatchReason::Domain) => "домен",
            Some(MatchReason::UrlFilter) => "фильтр",
            None => "совпадение",
        };
        details.push(format!("{label}: {matched}"));
    }
    if let Some(skip) = event.skip_reason {
        details.push(describe_skip(skip).to_owned());
    }
    let mut detail_text = details.join(" · ");
    if let Some(url) = &event.url {
        detail_text.push_str(&format!(" · {url}"));
    } else if let Some(port) = event.port {
        detail_text.push_str(&format!(" · порт {port}"));
    }
    let target = match event.port {
        Some(port) => format!("{}:{port}", event.host),
        None => event.host.clone(),
    };
    let process_label = if event.process.pid == 0 {
        event.process.name.clone()
    } else {
        format!("{} (pid {})", event.process.name, event.process.pid)
    };

    div()
        .id(SharedString::from(format!("event-{}", record.id)))
        .w_full()
        .flex()
        .flex_col()
        .gap_1()
        .px_3()
        .py_2()
        .rounded(px(8.))
        .bg(rgb(PANEL))
        .border_1()
        .border_color(rgb(BORDER))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .w_full()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(MUTED))
                        .child(format_time_ms(event.timestamp_ms)),
                )
                .child(badge(event.action.as_str(), action_color))
                .child(div().text_sm().font_semibold().child(process_label))
                .child(div().text_xs().text_color(rgb(MUTED)).child("→"))
                .child(div().text_sm().flex_1().min_w_0().truncate().child(target))
                .child(badge(event.source.as_str(), ACCENT)),
        )
        .child(div().text_xs().text_color(rgb(MUTED)).child(detail_text))
        .into_any_element()
}

fn describe_tracker(tracker: Option<&TrackerInfo>) -> String {
    match tracker {
        None => "трекер не определён".to_owned(),
        Some(tracker) => match &tracker.organization {
            Some(organization) => format!(
                "{} [{}] — {}",
                tracker.pattern_name, tracker.category_key, organization
            ),
            None => format!("{} [{}]", tracker.pattern_name, tracker.category_key),
        },
    }
}

fn describe_skip(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::CategoryNotBlocked => "разрешено: категория не блокируется",
        SkipReason::DomainExcluded => "разрешено: домен исключён профилем",
        SkipReason::UserAllowed => "разрешено: пользовательское правило",
    }
}

fn format_time_ms(timestamp_ms: u64) -> String {
    let ms = timestamp_ms % 86_400_000;
    let hours = ms / 3_600_000;
    let minutes = (ms / 60_000) % 60;
    let seconds = (ms / 1_000) % 60;
    let millis = ms % 1_000;
    format!("{hours:02}:{minutes:02}:{seconds:02}.{millis:03}")
}

fn format_datetime_utc_ms(timestamp_ms: u64) -> String {
    let total_seconds = timestamp_ms / 1_000;
    let days = (total_seconds / 86_400) as i64;
    let time_of_day = total_seconds % 86_400;
    let (year, month, day) = crate::stats::civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        time_of_day / 3_600,
        (time_of_day % 3_600) / 60,
        time_of_day % 60
    )
}

fn profile_line(label: &'static str, value: String) -> AnyElement {
    div()
        .w_full()
        .flex()
        .flex_row()
        .items_start()
        .gap_3()
        .px_3()
        .py_1()
        .rounded(px(6.))
        .bg(rgb(PANEL_2))
        .child(
            div()
                .text_xs()
                .text_color(rgb(MUTED))
                .w(px(170.))
                .flex_none()
                .child(label),
        )
        .child(
            div()
                .text_xs()
                .text_color(rgb(TEXT))
                .flex_1()
                .min_w_0()
                .child(value),
        )
        .into_any_element()
}
