#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod db;
mod protection;

use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::component::TitleBar;
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::*;

use crate::app::AppView;

fn main() {
    let mut db_path: Option<PathBuf> = None;
    let mut wintun_dll: Option<PathBuf> = None;
    let mut allow_tun = true;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--db" => {
                db_path = args.next().map(PathBuf::from);
            }
            "--wintun-dll" => {
                wintun_dll = args.next().map(PathBuf::from);
            }
            "--no-tun" => {
                allow_tun = false;
            }
            "--help" | "-h" => {
                println!(
                    "trackbane-ui [--db <trackerdb.bin|trackerdb.json>] [--wintun-dll <path>] [--no-tun]"
                );
                return;
            }
            _ => {}
        }
    }

    let (db, db_status) = db::load_database(db_path.as_deref());
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("failed to start tokio runtime: {err}");
            return;
        }
    };
    let runtime_handle = runtime.handle().clone();

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            // Trackbane uses one fixed dark palette matching the app's custom colors.
            Theme::change(ThemeMode::Dark, None, cx);

            let db_for_view = Arc::clone(&db);
            let status_for_view = db_status.clone();
            let handle_for_view = runtime_handle.clone();

            let mut options = TitleBar::window_options();
            options.window_bounds =
                Some(WindowBounds::centered(None, size(px(1220.), px(780.)), cx));
            // The window cannot be resized below this minimum.
            options.window_min_size = Some(size(px(1040.), px(680.)));
            options.window_decorations = Some(WindowDecorations::Client);
            options.app_id = Some("trackbane".into());
            if let Some(titlebar) = options.titlebar.as_mut() {
                titlebar.title = Some("Trackbane".into());
            }

            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(move |cx| {
                    AppView::new(
                        window,
                        cx,
                        db_for_view,
                        status_for_view,
                        handle_for_view,
                        wintun_dll,
                        allow_tun,
                    )
                })
            })
            .detach_and_log_err(cx);
        });

    drop(runtime);
}
