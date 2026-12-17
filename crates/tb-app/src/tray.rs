//! System tray icon for Trackbane (`trackbane-ui`).
//!
//! The main window can be closed (X / Alt+F4) while the application keeps running in the
//! tray: protection, the DNS proxy and TUN/SNI stay active. The tray icon has a context menu
//! (open window, toggle protection, exit) and left click restores the window.
//!
//! Implementation: a dedicated thread owns a hidden top-level window and a classic message
//! loop (`Shell_NotifyIconW` + `TrackPopupMenuEx`). Menu/icon commands are forwarded to the
//! GPUI thread through a Tokio unbounded channel. The main window is a normal GPUI window;
//! close requests are intercepted in `AppView` via `Window::on_window_should_close`.

use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering};

/// Command sent from the tray thread to the GPUI application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    /// Show, restore and focus the main window.
    ShowWindow,
    /// Toggle protection on/off (same action as the button on the Dashboard).
    ToggleProtection,
    /// Actually exit the application (restores DNS, removes TUN routes, quits GPUI).
    Exit,
}

/// Handle to the running tray icon thread. Dropping it asks the tray thread to remove the
/// icon and quit its message loop.
pub struct TrayHandle {
    hwnd: Arc<AtomicIsize>,
}

impl TrayHandle {
    pub fn shutdown(&mut self) {
        let hwnd = self.hwnd.swap(0, Ordering::SeqCst);
        if hwnd != 0 {
            #[cfg(windows)]
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                    hwnd as windows_sys::Win32::Foundation::HWND,
                    windows_sys::Win32::UI::WindowsAndMessaging::WM_CLOSE,
                    0,
                    0,
                );
            }
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Raw Win32 HWND of a GPUI window (Windows only).
#[cfg(windows)]
pub fn window_hwnd(window: &gpui_kit::Window) -> Option<isize> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let handle = HasWindowHandle::window_handle(window).ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

#[cfg(not(windows))]
pub fn window_hwnd(_window: &gpui_kit::Window) -> Option<isize> {
    None
}

/// Hide the main window (non-blocking, safe to call from a `WM_CLOSE` handler).
pub fn hide_window(hwnd: isize) {
    #[cfg(windows)]
    if hwnd != 0 {
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::ShowWindowAsync(
                hwnd as windows_sys::Win32::Foundation::HWND,
                windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE,
            );
        }
    }
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// Show/restore the main window and bring it to the foreground.
pub fn show_window(hwnd: isize) {
    #[cfg(windows)]
    if hwnd != 0 {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            IsIconic, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindowAsync,
        };
        unsafe {
            let hwnd = hwnd as HWND;
            let cmd = if IsIconic(hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            };
            ShowWindowAsync(hwnd, cmd);
            SetForegroundWindow(hwnd);
        }
    }
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// Ask the main window to close; `AppView`'s close handler decides whether this is a real exit
/// (`allow_close` flag) or hiding to tray.
pub fn post_close(hwnd: isize) {
    #[cfg(windows)]
    if hwnd != 0 {
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                hwnd as windows_sys::Win32::Foundation::HWND,
                windows_sys::Win32::UI::WindowsAndMessaging::WM_CLOSE,
                0,
                0,
            );
        }
    }
    #[cfg(not(windows))]
    let _ = hwnd;
}

/// Start the tray icon thread. Returns the handle (to shut it down) and the command receiver
/// to be pumped by the GPUI application.
#[cfg(windows)]
pub fn start_tray() -> (
    Option<TrayHandle>,
    Option<tokio::sync::mpsc::UnboundedReceiver<TrayCommand>>,
) {
    imp::start()
}

#[cfg(not(windows))]
pub fn start_tray() -> (
    Option<TrayHandle>,
    Option<tokio::sync::mpsc::UnboundedReceiver<TrayCommand>>,
) {
    (None, None)
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, mpsc};
    use std::time::Duration;

    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CHANGEFILTERSTRUCT, ChangeWindowMessageFilterEx, CreatePopupMenu,
        CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW,
        GetCursorPos, GetMessageW, IDI_APPLICATION, LoadIconW, MF_SEPARATOR, MF_STRING, MSG,
        MSGFLT_ALLOW, PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW,
        SetForegroundWindow, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenuEx,
        TranslateMessage, UnregisterClassW, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSEXW, WS_EX_TOOLWINDOW,
        WS_OVERLAPPED,
    };

    use super::{TrayCommand, TrayHandle};

    const WM_TRAYICON: u32 = WM_APP + 1;
    const TRAY_ICON_ID: u32 = 1;
    const CMD_SHOW: usize = 1001;
    const CMD_TOGGLE: usize = 1002;
    const CMD_EXIT: usize = 1003;
    const WINDOW_CLASS: &str = "TrackbaneTrayWindow";
    const TRAY_TITLE: &str = "Trackbane";

    struct TrayState {
        commands: UnboundedSender<TrayCommand>,
        hicon: isize,
        taskbar_created: u32,
    }

    static TRAY_STATE: OnceLock<Mutex<Option<TrayState>>> = OnceLock::new();

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn state_mutex() -> &'static Mutex<Option<TrayState>> {
        TRAY_STATE.get_or_init(|| Mutex::new(None))
    }

    fn with_state<R>(f: impl FnOnce(&TrayState) -> R) -> Option<R> {
        let guard = state_mutex().lock().ok()?;
        guard.as_ref().map(f)
    }

    fn send_command(command: TrayCommand) {
        let sender = with_state(|state| state.commands.clone());
        if let Some(sender) = sender {
            let _ = sender.send(command);
        }
    }

    fn fill_tip(nid: &mut NOTIFYICONDATAW, text: &str) {
        let encoded: Vec<u16> = text.encode_utf16().take(127).collect();
        for (slot, unit) in nid.szTip.iter_mut().zip(encoded) {
            *slot = unit;
        }
    }

    fn add_notify_icon(hwnd: HWND, hicon: isize) {
        unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_ICON_ID;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAYICON;
            nid.hIcon = hicon as _;
            fill_tip(&mut nid, "Trackbane — блокировка трекеров и телеметрии");
            if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
                crate::logging::warn("tray: Shell_NotifyIconW(NIM_ADD) failed");
            }
        }
    }

    fn remove_notify_icon(hwnd: HWND) {
        unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = TRAY_ICON_ID;
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn show_tray_menu(hwnd: HWND) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let open = wide("Открыть Trackbane");
            let toggle = wide("Включить / выключить защиту");
            let exit = wide("Выход");
            AppendMenuW(menu, MF_STRING, CMD_SHOW, open.as_ptr());
            AppendMenuW(menu, MF_STRING, CMD_TOGGLE, toggle.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, CMD_EXIT, exit.as_ptr());

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            // Required so the popup menu closes correctly when clicking elsewhere.
            let _ = SetForegroundWindow(hwnd);
            let selected = TrackPopupMenuEx(
                menu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x,
                pt.y,
                hwnd,
                std::ptr::null(),
            );
            let _ = DestroyMenu(menu);
            let _ = PostMessageW(hwnd, WM_NULL, 0, 0);

            match selected as usize {
                CMD_SHOW => send_command(TrayCommand::ShowWindow),
                CMD_TOGGLE => send_command(TrayCommand::ToggleProtection),
                CMD_EXIT => send_command(TrayCommand::Exit),
                _ => {}
            }
        }
    }

    unsafe extern "system" fn tray_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAYICON => {
                // Legacy (version 0) tray callback: lParam is the mouse message.
                let event = (lparam as u32) & 0xFFFF;
                match event {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => send_command(TrayCommand::ShowWindow),
                    WM_RBUTTONUP | WM_CONTEXTMENU => show_tray_menu(hwnd),
                    _ => {}
                }
                0
            }
            WM_CLOSE => {
                remove_notify_icon(hwnd);
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => {
                let is_taskbar_created =
                    with_state(|state| state.taskbar_created != 0 && state.taskbar_created == msg)
                        .unwrap_or(false);
                if is_taskbar_created {
                    // Explorer restarted: re-add the icon.
                    if let Some(hicon) = with_state(|state| state.hicon) {
                        add_notify_icon(hwnd, hicon);
                    }
                    return 0;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
        }
    }

    fn run_tray_thread(commands: UnboundedSender<TrayCommand>, ready: mpsc::Sender<isize>) {
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let class_name = wide(WINDOW_CLASS);
            let window_title = wide(TRAY_TITLE);
            let wc = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(tray_wndproc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: std::ptr::null_mut(),
            };
            if RegisterClassExW(&wc) == 0 {
                crate::logging::error("tray: RegisterClassExW failed");
                let _ = ready.send(0);
                return;
            }
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class_name.as_ptr(),
                window_title.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                crate::logging::error("tray: CreateWindowExW failed");
                let _ = ready.send(0);
                return;
            }

            let icon = LoadIconW(hinst, 1usize as *const u16);
            let hicon = if icon.is_null() {
                LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
            } else {
                icon
            };
            let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());

            // Trackbane runs elevated (high integrity), while Explorer is medium integrity.
            // UIPI would drop tray callback messages unless they are explicitly allowed.
            let _ = ChangeWindowMessageFilterEx(
                hwnd,
                WM_TRAYICON,
                MSGFLT_ALLOW,
                std::ptr::null_mut::<CHANGEFILTERSTRUCT>(),
            );
            if taskbar_created != 0 {
                let _ = ChangeWindowMessageFilterEx(
                    hwnd,
                    taskbar_created,
                    MSGFLT_ALLOW,
                    std::ptr::null_mut::<CHANGEFILTERSTRUCT>(),
                );
            }

            *state_mutex().lock().unwrap() = Some(TrayState {
                commands,
                hicon: hicon as isize,
                taskbar_created,
            });
            add_notify_icon(hwnd, hicon as isize);
            let _ = ready.send(hwnd as isize);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if let Ok(mut guard) = state_mutex().lock() {
                *guard = None;
            }
            let _ = UnregisterClassW(class_name.as_ptr(), hinst);
        }
    }

    pub(super) fn start() -> (Option<TrayHandle>, Option<UnboundedReceiver<TrayCommand>>) {
        let (tx, rx) = unbounded_channel::<TrayCommand>();
        let (ready_tx, ready_rx) = mpsc::channel::<isize>();
        let spawned = std::thread::Builder::new()
            .name("trackbane-tray".to_owned())
            .spawn(move || run_tray_thread(tx, ready_tx));
        match spawned {
            Ok(_) => match ready_rx.recv_timeout(Duration::from_millis(1500)) {
                Ok(hwnd) if hwnd != 0 => {
                    crate::logging::info("tray icon started (window close will hide to tray)");
                    (
                        Some(TrayHandle {
                            hwnd: Arc::new(AtomicIsize::new(hwnd)),
                        }),
                        Some(rx),
                    )
                }
                Ok(_) => {
                    crate::logging::error("tray: failed to initialize tray window");
                    (None, Some(rx))
                }
                Err(err) => {
                    crate::logging::error(format!("tray: initialization timed out: {err}"));
                    (None, Some(rx))
                }
            },
            Err(err) => {
                crate::logging::error(format!("tray: failed to spawn tray thread: {err}"));
                (None, None)
            }
        }
    }
}
