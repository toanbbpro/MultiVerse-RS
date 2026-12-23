//! Native Windows System Tray icon (`Shell_NotifyIconW`) for Multi Verse RS.
//!
//! Runs a lightweight dedicated Win32 message-only window thread so the tray icon
//! stays responsive even when the main `eframe`/`winit` window is completely hidden
//! (`SW_HIDE`, where Windows stops delivering `WM_PAINT`).

use crate::i18n::Lang;
use eframe::egui;
use std::sync::atomic::{AtomicIsize, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    Show,
    Hide,
    Quit,
}

pub struct SystemTray {
    rx: Receiver<TrayEvent>,
    lang_code: Arc<AtomicU8>,
    #[cfg(windows)]
    main_hwnd: Arc<AtomicIsize>,
    #[cfg(windows)]
    tray_hwnd: Arc<AtomicIsize>,
    #[cfg(windows)]
    thread_handle: Option<std::thread::JoinHandle<()>>,
}

impl SystemTray {
    pub fn spawn(
        egui_ctx: egui::Context,
        initial_lang: Lang,
        window_title: String,
        icon_rgba: Option<(u32, u32, Vec<u8>)>,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let lang_code = Arc::new(AtomicU8::new(Self::encode_lang(initial_lang)));

        #[cfg(windows)]
        {
            let main_hwnd = Arc::new(AtomicIsize::new(0));
            let tray_hwnd = Arc::new(AtomicIsize::new(0));

            let main_hwnd_bg = Arc::clone(&main_hwnd);
            let tray_hwnd_bg = Arc::clone(&tray_hwnd);
            let lang_bg = Arc::clone(&lang_code);

            let handle = std::thread::Builder::new()
                .name("multiverse-tray".into())
                .spawn(move || {
                    win_tray::run_tray_loop(
                        tx,
                        egui_ctx,
                        lang_bg,
                        window_title,
                        icon_rgba,
                        main_hwnd_bg,
                        tray_hwnd_bg,
                    );
                })
                .ok();

            Self {
                rx,
                lang_code,
                main_hwnd,
                tray_hwnd,
                thread_handle: handle,
            }
        }

        #[cfg(not(windows))]
        {
            let _ = (tx, egui_ctx, window_title, icon_rgba);
            Self { rx, lang_code }
        }
    }

    fn encode_lang(lang: Lang) -> u8 {
        match lang {
            Lang::Vi => 0,
            Lang::En => 1,
        }
    }

    pub fn set_lang(&self, lang: Lang) {
        self.lang_code
            .store(Self::encode_lang(lang), Ordering::Relaxed);
    }

    pub fn try_recv(&self) -> Option<TrayEvent> {
        self.rx.try_recv().ok()
    }

    /// Hide the main window completely (off screen and off taskbar).
    pub fn hide_main_window(&self, title: &str) -> bool {
        #[cfg(windows)]
        {
            if let Some(hwnd) = win_tray::resolve_main_hwnd(&self.main_hwnd, title) {
                win_tray::native_hide_window(hwnd);
                return true;
            }
            false
        }
        #[cfg(not(windows))]
        {
            let _ = title;
            false
        }
    }

    /// Returns true if the native main window is currently visible (`IsWindowVisible`).
    pub fn is_main_window_visible(&self, title: &str) -> Option<bool> {
        #[cfg(windows)]
        {
            let hwnd = win_tray::resolve_main_hwnd(&self.main_hwnd, title)?;
            Some(win_tray::native_is_window_visible(hwnd))
        }
        #[cfg(not(windows))]
        {
            let _ = title;
            None
        }
    }
}

impl Drop for SystemTray {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let raw = self.tray_hwnd.load(Ordering::Acquire);
            if raw != 0 {
                win_tray::request_tray_exit(raw);
            }
            if let Some(h) = self.thread_handle.take() {
                let _ = h.join();
            }
        }
    }
}

#[cfg(windows)]
mod win_tray {
    use super::*;
    use std::cell::RefCell;
    use windows::core::{w, HSTRING, PCWSTR};
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject, HBITMAP};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, EnumWindows, GetCursorPos,
        GetMessageW, GetWindowTextW, GetWindowThreadProcessId, ICONINFO, IDI_APPLICATION,
        IsIconic, IsWindow, IsWindowVisible, LoadIconW, MF_SEPARATOR, MF_STRING, PostMessageW,
        PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
        SetMenuDefaultItem, ShowWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON,
        TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_COMMAND,
        WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
        MSG, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNOACTIVATE, WM_CLOSE,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_SHUTDOWN: u32 = WM_APP + 2;

    const MENU_ID_SHOW: usize = 1001;
    const MENU_ID_HIDE: usize = 1002;
    const MENU_ID_QUIT: usize = 1003;

    const TRAY_ICON_UID: u32 = 1;

    struct TrayContext {
        tx: Sender<TrayEvent>,
        egui_ctx: egui::Context,
        lang_code: Arc<AtomicU8>,
        window_title: String,
        main_hwnd: Arc<AtomicIsize>,
        hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
        taskbar_created_msg: u32,
    }

    thread_local! {
        static TRAY_CTX: RefCell<Option<TrayContext>> = const { RefCell::new(None) };
    }

    pub fn request_tray_exit(raw_hwnd: isize) {
        unsafe {
            let hwnd = HWND(raw_hwnd as *mut core::ffi::c_void);
            let _ = PostMessageW(hwnd, WM_TRAY_SHUTDOWN, WPARAM(0), LPARAM(0));
        }
    }

    pub fn native_hide_window(hwnd: HWND) {
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
    }

    pub fn native_show_window(hwnd: HWND) {
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }

    pub fn native_is_window_visible(hwnd: HWND) -> bool {
        unsafe { IsWindowVisible(hwnd).as_bool() }
    }

    pub fn resolve_main_hwnd(cache: &AtomicIsize, title_prefix: &str) -> Option<HWND> {
        let cached = cache.load(Ordering::Acquire);
        if cached != 0 {
            let hwnd = HWND(cached as *mut core::ffi::c_void);
            if unsafe { IsWindow(hwnd).as_bool() } {
                return Some(hwnd);
            }
            cache.store(0, Ordering::Release);
        }

        struct FindCtx<'a> {
            pid: u32,
            prefix: &'a str,
            found: HWND,
        }

        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &mut *(lparam.0 as *mut FindCtx<'_>);
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid == ctx.pid {
                let mut buf = [0u16; 256];
                let len = GetWindowTextW(hwnd, &mut buf);
                if len > 0 {
                    let title = String::from_utf16_lossy(&buf[..len as usize]);
                    if title.starts_with(ctx.prefix) || title == ctx.prefix {
                        ctx.found = hwnd;
                        return BOOL(0);
                    }
                }
            }
            BOOL(1)
        }

        let mut fctx = FindCtx {
            pid: unsafe { GetCurrentProcessId() },
            prefix: title_prefix,
            found: HWND(std::ptr::null_mut()),
        };
        unsafe {
            let _ = EnumWindows(Some(enum_proc), LPARAM(&mut fctx as *mut _ as isize));
        }
        if !fctx.found.0.is_null() {
            cache.store(fctx.found.0 as isize, Ordering::Release);
            Some(fctx.found)
        } else {
            None
        }
    }

    fn create_hicon_from_rgba(
        rgba: Option<(u32, u32, Vec<u8>)>,
    ) -> (windows::Win32::UI::WindowsAndMessaging::HICON, bool) {
        if let Some((w, h, pixels)) = rgba {
            if w > 0 && h > 0 && pixels.len() == (w as usize * h as usize * 4) {
                // Convert RGBA -> BGRA for Windows GDI 32-bit bitmap
                let mut bgra = pixels;
                for px in bgra.chunks_exact_mut(4) {
                    px.swap(0, 2);
                }
                let mask_len = ((w as usize + 7) / 8) * (h as usize);
                let mask = vec![0u8; mask_len];
                unsafe {
                    let color_bmp: HBITMAP = CreateBitmap(
                        w as i32,
                        h as i32,
                        1,
                        32,
                        Some(bgra.as_ptr().cast()),
                    );
                    let mask_bmp: HBITMAP = CreateBitmap(
                        w as i32,
                        h as i32,
                        1,
                        1,
                        Some(mask.as_ptr().cast()),
                    );
                    if !color_bmp.0.is_null() && !mask_bmp.0.is_null() {
                        let info = ICONINFO {
                            fIcon: BOOL(1),
                            xHotspot: 0,
                            yHotspot: 0,
                            hbmMask: mask_bmp,
                            hbmColor: color_bmp,
                        };
                        let icon = CreateIconIndirect(&info);
                        let _ = DeleteObject(color_bmp);
                        let _ = DeleteObject(mask_bmp);
                        if let Ok(hicon) = icon {
                            return (hicon, true);
                        }
                    } else {
                        if !color_bmp.0.is_null() {
                            let _ = DeleteObject(color_bmp);
                        }
                        if !mask_bmp.0.is_null() {
                            let _ = DeleteObject(mask_bmp);
                        }
                    }
                }
            }
        }
        let fallback = unsafe { LoadIconW(None, IDI_APPLICATION).unwrap_or_default() };
        (fallback, false)
    }

    fn build_nid(
        hwnd: HWND,
        hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
        tooltip: &str,
    ) -> NOTIFYICONDATAW {
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_UID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: hicon,
            ..Default::default()
        };
        let utf16: Vec<u16> = tooltip.encode_utf16().take(127).collect();
        for (i, ch) in utf16.into_iter().enumerate() {
            nid.szTip[i] = ch;
        }
        nid
    }

    fn add_tray_icon(
        hwnd: HWND,
        hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
        tooltip: &str,
    ) {
        let nid = build_nid(hwnd, hicon, tooltip);
        unsafe {
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        }
    }

    fn remove_tray_icon(hwnd: HWND) {
        let nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_UID,
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn trigger_show(ctx: &TrayContext) {
        if let Some(hwnd) = resolve_main_hwnd(&ctx.main_hwnd, &ctx.window_title) {
            native_show_window(hwnd);
        }
        let _ = ctx.tx.send(TrayEvent::Show);
        ctx.egui_ctx.request_repaint();
    }

    fn trigger_hide(ctx: &TrayContext) {
        if let Some(hwnd) = resolve_main_hwnd(&ctx.main_hwnd, &ctx.window_title) {
            native_hide_window(hwnd);
        }
        let _ = ctx.tx.send(TrayEvent::Hide);
        ctx.egui_ctx.request_repaint();
    }

    fn trigger_toggle(ctx: &TrayContext) {
        if let Some(hwnd) = resolve_main_hwnd(&ctx.main_hwnd, &ctx.window_title) {
            let visible = native_is_window_visible(hwnd);
            let iconic = unsafe { IsIconic(hwnd).as_bool() };
            if visible && !iconic {
                trigger_hide(ctx);
            } else {
                trigger_show(ctx);
            }
        } else {
            trigger_show(ctx);
        }
    }

    fn trigger_quit(ctx: &TrayContext) {
        let _ = ctx.tx.send(TrayEvent::Quit);
        if let Some(hwnd) = resolve_main_hwnd(&ctx.main_hwnd, &ctx.window_title) {
            unsafe {
                // Wake a hidden eframe window so winit/eframe runs its close pass cleanly.
                if !IsWindowVisible(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                }
                let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        ctx.egui_ctx.request_repaint();
    }

    fn show_context_menu(tray_hwnd: HWND, ctx: &TrayContext) {
        let is_vi = ctx.lang_code.load(Ordering::Relaxed) == 0;
        let lbl_show = if is_vi {
            "Mở Multi Verse RS"
        } else {
            "Open Multi Verse RS"
        };
        let lbl_hide = if is_vi {
            "Ẩn xuống khay hệ thống"
        } else {
            "Hide to System Tray"
        };
        let lbl_quit = if is_vi { "Thoát" } else { "Quit" };

        unsafe {
            let Ok(hmenu) = CreatePopupMenu() else {
                return;
            };
            let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_SHOW, &HSTRING::from(lbl_show));
            let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_HIDE, &HSTRING::from(lbl_hide));
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(hmenu, MF_STRING, MENU_ID_QUIT, &HSTRING::from(lbl_quit));
            let _ = SetMenuDefaultItem(hmenu, MENU_ID_SHOW as u32, 0);

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(tray_hwnd);
            let _ = TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                pt.x,
                pt.y,
                0,
                tray_hwnd,
                None,
            );
            let _ = DestroyMenu(hmenu);
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_TRAY_CALLBACK {
            let event = (lparam.0 & 0xFFFF) as u32;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    TRAY_CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow().as_ref() {
                            trigger_toggle(ctx);
                        }
                    });
                    return LRESULT(0);
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    TRAY_CTX.with(|cell| {
                        if let Some(ctx) = cell.borrow().as_ref() {
                            show_context_menu(hwnd, ctx);
                        }
                    });
                    return LRESULT(0);
                }
                _ => return LRESULT(0),
            }
        }

        if msg == WM_COMMAND {
            let cmd = (wparam.0 & 0xFFFF) as usize;
            TRAY_CTX.with(|cell| {
                if let Some(ctx) = cell.borrow().as_ref() {
                    match cmd {
                        MENU_ID_SHOW => trigger_show(ctx),
                        MENU_ID_HIDE => trigger_hide(ctx),
                        MENU_ID_QUIT => trigger_quit(ctx),
                        _ => {}
                    }
                }
            });
            return LRESULT(0);
        }

        if msg == WM_TRAY_SHUTDOWN {
            remove_tray_icon(hwnd);
            let _ = DestroyWindow(hwnd);
            return LRESULT(0);
        }

        if msg == WM_DESTROY {
            remove_tray_icon(hwnd);
            PostQuitMessage(0);
            return LRESULT(0);
        }

        // Re-add tray icon if Windows Explorer restarts
        let mut handled_taskbar = false;
        TRAY_CTX.with(|cell| {
            if let Some(ctx) = cell.borrow().as_ref() {
                if ctx.taskbar_created_msg != 0 && msg == ctx.taskbar_created_msg {
                    add_tray_icon(hwnd, ctx.hicon, &ctx.window_title);
                    handled_taskbar = true;
                }
            }
        });
        if handled_taskbar {
            return LRESULT(0);
        }

        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn run_tray_loop(
        tx: Sender<TrayEvent>,
        egui_ctx: egui::Context,
        lang_code: Arc<AtomicU8>,
        window_title: String,
        icon_rgba: Option<(u32, u32, Vec<u8>)>,
        main_hwnd: Arc<AtomicIsize>,
        tray_hwnd_out: Arc<AtomicIsize>,
    ) {
        let (hicon, owns_icon) = create_hicon_from_rgba(icon_rgba);
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };

        unsafe {
            let hinstance = GetModuleHandleW(None).unwrap_or_default();
            let class_name = w!("MultiVerseRSTrayClass");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: hinstance.into(),
                lpszClassName: class_name,
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);

            let Ok(hwnd) = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                w!("Multi Verse RS Tray"),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                None,
                None,
                hinstance,
                None,
            ) else {
                if owns_icon {
                    let _ = DestroyIcon(hicon);
                }
                return;
            };

            tray_hwnd_out.store(hwnd.0 as isize, Ordering::Release);

            TRAY_CTX.with(|cell| {
                *cell.borrow_mut() = Some(TrayContext {
                    tx,
                    egui_ctx,
                    lang_code,
                    window_title: window_title.clone(),
                    main_hwnd,
                    hicon,
                    taskbar_created_msg,
                });
            });

            add_tray_icon(hwnd, hicon, &window_title);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            remove_tray_icon(hwnd);
            tray_hwnd_out.store(0, Ordering::Release);
            TRAY_CTX.with(|cell| {
                *cell.borrow_mut() = None;
            });
            if owns_icon {
                let _ = DestroyIcon(hicon);
            }
        }
    }
}
