#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod assets;
mod db;
mod logging;
mod profile;
mod protection;
mod rules;
mod settings;
mod stats;
mod tray;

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
    let mut elevated_flag = false;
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
            "--elevated" => {
                elevated_flag = true;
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

    std::panic::set_hook(Box::new(|info| {
        logging::error(format!("panic: {info}"));
    }));

    logging::info(format!(
        "Trackbane {} starting (elevated: {}, allow_tun: {}, wintun_dll: {}, --db: {})",
        env!("CARGO_PKG_VERSION"),
        is_elevated(),
        allow_tun,
        wintun_dll
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "auto".to_owned()),
        db_path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "auto".to_owned()),
    ));

    // Administrator rights are required for switching system DNS and creating the TUN adapter.
    // The app runs without a requireAdministrator manifest (to keep the default Windows manifest);
    // instead it re-launches itself elevated via UAC when started without elevation.
    if !elevated_flag && !is_elevated() {
        if relaunch_elevated() {
            logging::info("re-launched with UAC elevation; exiting original process");
            return;
        }
        logging::warn("running without Administrator rights (UAC cancelled or unavailable)");
    }

    let (db, db_status) = db::load_database(db_path.as_deref());
    logging::info(&db_status);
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
        .with_assets(assets::AppAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            // Trackbane uses one fixed dark palette matching the app's custom colors.
            Theme::change(ThemeMode::Dark, None, cx);
            app::init_theme(cx);

            let db_for_view = Arc::clone(&db);
            let status_for_view = db_status.clone();
            let handle_for_view = runtime_handle.clone();

            let mut options = TitleBar::window_options();
            options.window_bounds =
                Some(WindowBounds::centered(None, size(px(1280.), px(820.)), cx));
            // The window cannot be resized below this minimum.
            options.window_min_size = Some(size(px(1080.), px(680.)));
            options.window_decorations = Some(if cfg!(target_os = "windows") {
                WindowDecorations::Client
            } else {
                WindowDecorations::Server
            });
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

/// True when the current process already runs with an elevated token.
#[cfg(windows)]
fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
fn is_elevated() -> bool {
    true
}

/// Re-launch the current executable elevated (UAC prompt). Returns true when the elevated
/// instance was started and this process should exit.
#[cfg(windows)]
fn relaunch_elevated() -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let mut params: Vec<String> = std::env::args().skip(1).collect();
    params.push("--elevated".to_owned());
    let params_line = params
        .iter()
        .map(|arg| {
            if arg.contains(' ') {
                format!("\"{arg}\"")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(std::iter::once(0)).collect() };
    let verb = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let parameters = wide(&params_line);
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (result as isize) > 32
}

#[cfg(not(windows))]
fn relaunch_elevated() -> bool {
    false
}
