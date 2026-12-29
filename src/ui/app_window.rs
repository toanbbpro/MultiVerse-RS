use crate::auth::{AppLockMode, WindowsHelloAuthenticator, WindowsHelloStatus};
use crate::controller::SecureVaultController;
use crate::i18n::Lang;
use crate::ui::dialogs::{
    show_centered_modal, AlertDialogState, ChangePinState, CloneLockDialogState, ForgotPinState,
    InAppUnlockState, OnboardingGuideState, RemoveAppConfirmState, RenameAppState,
};
use crate::ui::icons::IconCache;
use crate::ui::theme::{apply_egui_visuals, ThemeMode, ThemePalette};
use crate::ui::tray::{SystemTray, TrayEvent};
use crate::updater::{self, UpdateInfo};
use crate::vault::exe_scanner::InstalledAppInfo;
use crate::vault::sandbox::VaultAppView;
use crate::{APP_NAME, APP_VERSION};
use eframe::egui;
use egui::{
    Align, Button, Color32, ComboBox, CornerRadius, Frame, Layout, Margin, Rect, RichText,
    ScrollArea, Sense, Stroke, TextEdit, Vec2,
};
use std::collections::BTreeMap;
use std::fs;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainTab {
    Apps,
    Security,
    Settings,
}

fn app_mode_label(key: &str, l: Lang) -> &'static str {
    match key {
        "installer" => l.t("Chạy bộ cài vào Vault", "Run installer into Vault"),
        "portable_copy" => l.t("Chép bản Portable vào Vault", "Copy Portable into Vault"),
        "app" => l.t("Gắn .exe hồ sơ riêng", "Bind .exe (isolated profile)"),
        _ => l.t("Tự nhận diện", "Auto detect"),
    }
}

pub struct MultiVerseApp {
    controller: Arc<SecureVaultController>,
    theme: ThemeMode,
    lang: Lang,
    icons: IconCache,
    active_tab: MainTab,

    // Lock screen
    pin_input: String,
    lock_msg: String,
    lock_focus_done: bool,
    hello_unlocking: bool,
    hello_unlock_rx: Option<Receiver<crate::auth::WindowsHelloVerifyResult>>,

    // Add app form
    app_path_input: String,
    app_name_input: String,
    app_mode: String,
    silent_install: bool,
    show_advanced_add: bool,

    // Installed apps scan
    installed_apps: Vec<InstalledAppInfo>,
    scanning_installed: bool,
    scan_rx: Option<Receiver<Vec<InstalledAppInfo>>>,

    // Added clone apps
    vault_apps: Vec<VaultAppView>,
    custom_icons: BTreeMap<String, String>,

    // Security & settings state
    hello_status: WindowsHelloStatus,
    win_startup_enabled: bool,
    start_hidden_enabled: bool,
    // 0 = inactive, 1 = wait for eframe first-frame post_rendering set_visible(true),
    // 2 = hide completely to system tray, 3 = verify/retry once after OS processes it.
    start_minimized_stage: u8,
    window_title: String,
    tray: SystemTray,
    _zalo_watchdog_stop: Option<mpsc::Sender<()>>,
    win_startup_status: String,
    backup_include_auth: bool,
    status_toast: Option<(String, std::time::Instant)>,

    // Auto-updater state
    update_available: Option<UpdateInfo>,
    update_checking: bool,
    update_check_rx: Option<Receiver<(bool, Result<Option<UpdateInfo>, String>)>>,
    update_downloading: bool,
    update_download_rx: Option<Receiver<Result<std::path::PathBuf, String>>>,
    update_status_msg: String,
    update_modal_open: bool,

    // Modals
    change_pin: ChangePinState,
    forgot_pin: ForgotPinState,
    rename_modal: RenameAppState,
    clone_lock_modal: CloneLockDialogState,
    in_app_unlock: InAppUnlockState,
    remove_confirm: RemoveAppConfirmState,
    onboarding: OnboardingGuideState,
    alert: AlertDialogState,
}

impl MultiVerseApp {
    pub fn new(
        controller: Arc<SecureVaultController>,
        ctx: &egui::Context,
        window_title: String,
        tray_icon_rgba: Option<(u32, u32, Vec<u8>)>,
        start_minimized: bool,
    ) -> Self {
        let saved_theme = ThemeMode::from_str_lossy(&controller.load_saved_theme());
        let saved_lang = controller.load_saved_lang();
        apply_egui_visuals(ctx, saved_theme);

        let tray = SystemTray::spawn(
            ctx.clone(),
            saved_lang,
            window_title.clone(),
            tray_icon_rgba,
        );

        let (wd_tx, wd_rx) = mpsc::channel::<()>();
        let wd_ctrl = Arc::clone(&controller);
        let _ = thread::Builder::new()
            .name("multiverse-zalo-watchdog".into())
            .spawn(move || {
                loop {
                    let _ = wd_ctrl.patch_zalo_shadow_stubs();
                    match wd_rx.recv_timeout(std::time::Duration::from_secs(15)) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            });

        let icons = IconCache::new(controller.bundle_dir.clone(), controller.runtime_dir.clone());
        let win_startup_enabled = controller.is_windows_startup_enabled();
        let start_hidden_enabled = controller.load_start_hidden();
        let win_startup_status = Self::default_startup_status(win_startup_enabled, saved_lang);
        let hello_status = controller.get_windows_hello_status(saved_lang);

        let mut app = Self {
            controller,
            theme: saved_theme,
            lang: saved_lang,
            icons,
            active_tab: MainTab::Apps,
            pin_input: String::new(),
            lock_msg: String::new(),
            lock_focus_done: false,
            hello_unlocking: false,
            hello_unlock_rx: None,
            app_path_input: String::new(),
            app_name_input: String::new(),
            app_mode: "auto".into(),
            silent_install: false,
            show_advanced_add: false,
            installed_apps: Vec::new(),
            scanning_installed: false,
            scan_rx: None,
            vault_apps: Vec::new(),
            custom_icons: BTreeMap::new(),
            hello_status,
            win_startup_enabled,
            start_hidden_enabled,
            start_minimized_stage: if start_minimized { 1 } else { 0 },
            window_title,
            tray,
            _zalo_watchdog_stop: Some(wd_tx),
            win_startup_status,
            backup_include_auth: false,
            status_toast: None,
            update_available: None,
            update_checking: false,
            update_check_rx: None,
            update_downloading: false,
            update_download_rx: None,
            update_status_msg: String::new(),
            update_modal_open: false,
            change_pin: ChangePinState::default(),
            forgot_pin: ForgotPinState::default(),
            rename_modal: RenameAppState::default(),
            clone_lock_modal: CloneLockDialogState::default(),
            in_app_unlock: InAppUnlockState::default(),
            remove_confirm: RemoveAppConfirmState::default(),
            onboarding: OnboardingGuideState::default(),
            alert: AlertDialogState::default(),
        };
        app.start_update_check(false);
        app
    }

    fn default_startup_status(enabled: bool, l: Lang) -> String {
        if enabled {
            l.t(
                "Đang bật — Multi Verse RS sẽ tự khởi động cùng Windows.",
                "Enabled — Multi Verse RS starts automatically with Windows.",
            )
            .into()
        } else {
            l.t(
                "Đang tắt — Multi Verse RS chưa nằm trong danh sách khởi động cùng Windows.",
                "Disabled — Multi Verse RS is not set to start with Windows.",
            )
            .into()
        }
    }

    fn set_lang(&mut self, lang: Lang) {
        if self.lang != lang {
            self.lang = lang;
            self.tray.set_lang(lang);
            self.controller.save_lang(lang);
            self.hello_status = self.controller.get_windows_hello_status(lang);
            self.win_startup_status = Self::default_startup_status(self.win_startup_enabled, lang);
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), std::time::Instant::now()));
    }

    fn refresh_vault_apps(&mut self) {
        if let Ok(list) = self.controller.list_vault_apps() {
            self.vault_apps = list;
        }
        self.custom_icons = self.controller.load_custom_icons_map();
    }

    fn start_installed_apps_scan(&mut self, force_refresh: bool) {
        if self.scanning_installed {
            return;
        }
        self.scanning_installed = true;
        let ctrl = Arc::clone(&self.controller);
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        thread::spawn(move || {
            let apps = ctrl
                .scan_installed_apps("", false, false, !force_refresh)
                .unwrap_or_default();
            let _ = tx.send(apps);
        });
    }

    fn start_lock_screen_windows_hello(&mut self) {
        if self.hello_unlocking {
            return;
        }
        self.hello_unlocking = true;
        self.lock_msg.clear();
        let l = self.lang;
        let prompt = format!(
            "{} {}",
            l.t("Xác thực để mở khóa", "Authenticate to unlock"),
            APP_NAME
        );
        let (tx, rx) = mpsc::channel();
        self.hello_unlock_rx = Some(rx);
        thread::spawn(move || {
            let res = WindowsHelloAuthenticator::request_windows_hello_verification(&prompt, l);
            let _ = tx.send(res);
        });
    }

    fn start_update_check(&mut self, manual: bool) {
        if self.update_checking {
            return;
        }
        self.update_checking = true;
        if manual {
            self.update_status_msg = self
                .lang
                .t("Đang kiểm tra bản cập nhật...", "Checking for updates...")
                .into();
        }
        let (tx, rx) = mpsc::channel();
        self.update_check_rx = Some(rx);
        thread::spawn(move || {
            let res = updater::check_for_update(APP_VERSION);
            let _ = tx.send((manual, res));
        });
    }

    fn start_update_download(&mut self, info: UpdateInfo) {
        if self.update_downloading {
            return;
        }
        self.update_downloading = true;
        self.update_status_msg = self
            .lang
            .t("Đang tải bộ cài .msi...", "Downloading .msi installer...")
            .into();
        let (tx, rx) = mpsc::channel();
        self.update_download_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(updater::download_and_launch_msi(&info));
        });
    }

    fn poll_background_tasks(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.hello_unlock_rx {
            if let Ok(res) = rx.try_recv() {
                self.hello_unlocking = false;
                self.hello_unlock_rx = None;
                if res.verified {
                    self.controller.unlock_after_external_auth();
                    self.on_unlocked_success();
                } else if !res.canceled {
                    self.lock_msg = res.message;
                }
            }
        }
        if let Some(rx) = &self.scan_rx {
            if let Ok(apps) = rx.try_recv() {
                self.installed_apps = apps;
                self.scanning_installed = false;
                self.scan_rx = None;
            }
        }
        if let Some(rx) = &self.update_check_rx {
            if let Ok((manual, res)) = rx.try_recv() {
                self.update_checking = false;
                self.update_check_rx = None;
                let l = self.lang;
                match res {
                    Ok(Some(info)) => {
                        self.update_status_msg = format!(
                            "{}: {} ({:.2} MB)",
                            l.t("Có bản mới", "Update available"),
                            info.tag,
                            info.size_bytes as f64 / (1024.0 * 1024.0)
                        );
                        self.update_available = Some(info);
                        if manual {
                            self.update_modal_open = true;
                        }
                    }
                    Ok(None) => {
                        self.update_available = None;
                        if manual {
                            self.update_status_msg = l
                                .t(
                                    "Bạn đang dùng phiên bản mới nhất.",
                                    "You are on the latest version.",
                                )
                                .into();
                        }
                    }
                    Err(e) => {
                        if manual {
                            self.update_status_msg = format!(
                                "{}: {}",
                                l.t("Không kiểm tra được cập nhật", "Update check failed"),
                                e
                            );
                        }
                    }
                }
            }
        }
        if let Some(rx) = &self.update_download_rx {
            if let Ok(res) = rx.try_recv() {
                self.update_downloading = false;
                self.update_download_rx = None;
                let l = self.lang;
                match res {
                    Ok(_) => {
                        self.controller.lock_vault(true);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Err(e) => {
                        self.update_status_msg = format!(
                            "{}: {}",
                            l.t("Lỗi tải bản cập nhật", "Update download failed"),
                            e
                        );
                        self.alert
                            .show_error(l.t("Cập nhật phần mềm", "Software Update"), e);
                    }
                }
            }
        }
    }

    fn on_unlocked_success(&mut self) {
        self.pin_input.clear();
        self.lock_msg.clear();
        self.refresh_vault_apps();
        if self.installed_apps.is_empty() {
            self.start_installed_apps_scan(false);
        }
        if !self.controller.load_onboarding_seen() {
            self.onboarding.start();
            self.active_tab = MainTab::Apps;
        }
    }

    fn sync_tab_for_onboarding_step(&mut self) {
        self.active_tab = match self.onboarding.step {
            0 | 1 => MainTab::Apps,
            2 => MainTab::Security,
            _ => MainTab::Settings,
        };
    }

    fn finish_onboarding(&mut self) {
        self.onboarding.open = false;
        self.controller.save_onboarding_seen(true);
    }

    fn attempt_launch_clone(&mut self, app: &VaultAppView) {
        let l = self.lang;
        let aid = app.record.app_id.clone();
        let name = app.record.name.clone();
        let lock = self.controller.get_app_lock_config(&aid);

        if lock.require_in_app && lock.mode != AppLockMode::None {
            match lock.mode {
                AppLockMode::WindowsHello => {
                    let res = WindowsHelloAuthenticator::request_windows_hello_verification(
                        &format!("{} {}", l.t("Xác thực để mở", "Authenticate to open"), name),
                        l,
                    );
                    if res.verified {
                        self.execute_launch_clone(&aid);
                    } else if res.canceled {
                        return;
                    } else {
                        self.in_app_unlock = InAppUnlockState {
                            open: true,
                            app_id: aid,
                            app_name: name,
                            pin_input: String::new(),
                            note: format!(
                                "{} {}",
                                res.message,
                                l.t("Nhập mã PIN để mở khóa.", "Enter PIN to unlock.")
                            ),
                            error: String::new(),
                            allow_retry_hello: true,
                        };
                    }
                    return;
                }
                AppLockMode::Pin => {
                    self.in_app_unlock = InAppUnlockState {
                        open: true,
                        app_id: aid,
                        app_name: name,
                        pin_input: String::new(),
                        note: l
                            .t(
                                "Ứng dụng này yêu cầu mã PIN khi khởi chạy.",
                                "This clone requires a PIN to launch.",
                            )
                            .into(),
                        error: String::new(),
                        allow_retry_hello: false,
                    };
                    return;
                }
                AppLockMode::None => {}
            }
        }

        self.execute_launch_clone(&aid);
    }

    fn execute_launch_clone(&mut self, app_id: &str) {
        let l = self.lang;
        match self.controller.launch_vault_app(app_id) {
            Ok(res) => {
                self.set_toast(format!(
                    "{} {} (PID {})",
                    l.t("Đã khởi chạy", "Launched"),
                    res.name,
                    res.pid
                ));
                self.refresh_vault_apps();
            }
            Err(e) => self
                .alert
                .show_error(l.t("Khởi chạy phần mềm", "Launch App"), e),
        }
    }

    fn render_custom_title_bar(&mut self, ctx: &egui::Context, p: ThemePalette) {
        let l = self.lang;
        let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        egui::TopBottomPanel::top("custom_title_bar")
            .exact_height(42.0)
            .frame(Frame::new().fill(Color32::TRANSPARENT).inner_margin(Margin {
                left: 14,
                right: 14,
                top: 7,
                bottom: 5,
            }))
            .show(ctx, |ui| {
                let right_controls_w = if self.update_available.is_some() {
                    302.0
                } else {
                    212.0
                };
                ui.horizontal(|ui| {
                    let drag_width = (ui.available_width() - right_controls_w).max(120.0);
                    let (drag_rect, drag_resp) = ui.allocate_exact_size(
                        Vec2::new(drag_width, 28.0),
                        Sense::click_and_drag(),
                    );
                    if drag_resp.double_clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                    } else if drag_resp.drag_started() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }

                    let mut title_x = drag_rect.left() + 2.0;
                    if let Some(brand) = self.icons.brand_icon(ctx) {
                        let ic_rect = Rect::from_min_size(
                            egui::pos2(title_x, drag_rect.center().y - 10.0),
                            Vec2::splat(20.0),
                        );
                        ui.painter().image(
                            brand.id(),
                            ic_rect,
                            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                        title_x += 28.0;
                    }
                    let brand_galley = ui.painter().text(
                        egui::pos2(title_x, drag_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        APP_NAME.to_uppercase(),
                        egui::FontId::proportional(14.5),
                        p.text_primary,
                    );
                    ui.painter().text(
                        egui::pos2(brand_galley.right() + 8.0, drag_rect.center().y + 0.5),
                        egui::Align2::LEFT_CENTER,
                        format!("v{}", APP_VERSION),
                        egui::FontId::proportional(11.5),
                        p.text_muted,
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let close_btn = ui
                            .add(
                                Button::new(
                                    RichText::new("✕").size(13.0).strong().color(p.text_primary),
                                )
                                .fill(p.btn_sec_bg)
                                .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(34.0, 28.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if close_btn.on_hover_text(l.t("Đóng", "Close")).clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }

                        let max_glyph = if is_maximized { "❐" } else { "□" };
                        let max_tip = if is_maximized {
                            l.t("Khôi phục kích thước", "Restore")
                        } else {
                            l.t("Phóng to", "Maximize")
                        };
                        let max_btn = ui
                            .add(
                                Button::new(
                                    RichText::new(max_glyph)
                                        .size(12.5)
                                        .strong()
                                        .color(p.text_primary),
                                )
                                .fill(p.btn_sec_bg)
                                .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(34.0, 28.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if max_btn.on_hover_text(max_tip).clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                        }

                        let min_btn = ui
                            .add(
                                Button::new(
                                    RichText::new("—").size(13.0).strong().color(p.text_primary),
                                )
                                .fill(p.btn_sec_bg)
                                .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(34.0, 28.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if min_btn.on_hover_text(l.t("Thu nhỏ", "Minimize")).clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }

                        // Quick VI / EN language toggle pill
                        let lang_btn = ui
                            .add(
                                Button::new(
                                    RichText::new(l.short_code())
                                        .size(11.5)
                                        .strong()
                                        .color(p.btn_accent_text),
                                )
                                .fill(p.btn_accent_bg)
                                .stroke(Stroke::new(1.0_f32, p.btn_accent_border))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(38.0, 28.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if lang_btn
                            .on_hover_text(l.t("Switch to English", "Chuyển sang Tiếng Việt"))
                            .clicked()
                        {
                            self.set_lang(l.toggled());
                        }

                        // Quick "?" button to open Onboarding Guide anytime when unlocked
                        if self.controller.is_unlocked() {
                            let help_btn = ui
                                .add(
                                    Button::new(
                                        RichText::new("?")
                                            .size(12.5)
                                            .strong()
                                            .color(p.text_primary),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                    .corner_radius(CornerRadius::same(7))
                                    .min_size(Vec2::new(30.0, 28.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            if help_btn
                                .on_hover_text(l.t(
                                    "Xem hướng dẫn sử dụng nhanh",
                                    "Open Quick Start Guide",
                                ))
                                .clicked()
                            {
                                self.onboarding.start();
                                self.sync_tab_for_onboarding_step();
                            }
                        }

                        // Subtle Update available badge in title bar (vector icon, no emoji)
                        if let Some(ref upd) = self.update_available {
                            let upd_hex = if self.theme == ThemeMode::Light {
                                "#15803d"
                            } else {
                                "#86efac"
                            };
                            let upd_tex = self.icons.svg_icon(ctx, "refresh", upd_hex, 12).cloned();
                            if ui
                                .add(
                                    make_icon_btn(
                                        upd_tex.as_ref(),
                                        12.0,
                                        RichText::new(&upd.tag)
                                            .size(11.5)
                                            .strong()
                                            .color(p.chip_ok_text),
                                    )
                                    .fill(p.chip_ok_bg)
                                    .stroke(Stroke::new(1.0_f32, p.chip_ok_border))
                                    .corner_radius(CornerRadius::same(7))
                                    .min_size(Vec2::new(76.0, 28.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(l.t(
                                    "Có bản cập nhật mới — bấm để tải và cài đặt",
                                    "New version available — click to download & install",
                                ))
                                .clicked()
                            {
                                self.update_modal_open = true;
                            }
                        }
                    });
                });

                let rect = ui.max_rect();
                ui.painter().hline(
                    (rect.left() - 14.0)..=(rect.right() + 14.0),
                    rect.bottom() + 4.0,
                    Stroke::new(1.0_f32, p.sidebar_border),
                );
            });
    }

    fn render_lock_screen(&mut self, ctx: &egui::Context, p: ThemePalette) {
        let l = self.lang;
        let st = self.controller.get_initial_state();
        egui::CentralPanel::default()
            .frame(Frame::new().fill(Color32::TRANSPARENT))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    let top_pad = ((ui.available_height() - 260.0) * 0.42).max(24.0);
                    ui.add_space(top_pad);

                    Frame::new()
                        .fill(p.card_bg)
                        .stroke(Stroke::new(1.0_f32, p.card_border))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(Margin::same(28))
                        .show(ui, |ui| {
                            ui.set_width(390.0);
                            ui.vertical_centered(|ui| {
                                if let Some(brand) = self.icons.brand_icon(ctx) {
                                    ui.add(
                                        egui::Image::new(brand)
                                            .fit_to_exact_size(Vec2::splat(52.0)),
                                    );
                                    ui.add_space(6.0);
                                }
                                ui.label(
                                    RichText::new(APP_NAME)
                                        .size(22.0)
                                        .strong()
                                        .color(p.text_primary),
                                );
                                ui.label(
                                    RichText::new(format!("v{}", APP_VERSION))
                                        .size(11.0)
                                        .color(p.text_muted),
                                );
                                ui.add_space(6.0);
                                let sub = if st.initialized {
                                    l.t(
                                        "Nhập mã PIN để mở khóa hoặc dùng mã dự phòng nếu quên PIN.",
                                        "Enter your PIN to unlock or use your recovery code if forgotten.",
                                    )
                                } else {
                                    l.t(
                                        "Thiết lập mã PIN mới (tối thiểu 4 ký tự) để bắt đầu.",
                                        "Create a new PIN (at least 4 characters) to get started.",
                                    )
                                };
                                ui.label(RichText::new(sub).size(12.5).color(p.text_muted));
                                ui.add_space(16.0);

                                let pin_edit = ui.add(
                                    TextEdit::singleline(&mut self.pin_input)
                                        .password(true)
                                        .hint_text(l.t(
                                            "Nhập mã PIN (tối thiểu 4 ký tự)",
                                            "Enter PIN (min 4 characters)",
                                        ))
                                        .desired_width((ui.available_width() - 26.0).max(160.0))
                                        .margin(Margin::symmetric(12, 9))
                                        .vertical_align(Align::Center),
                                );
                                if !self.lock_focus_done {
                                    pin_edit.request_focus();
                                    self.lock_focus_done = true;
                                }

                                let pressed_enter = pin_edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));

                                ui.add_space(12.0);
                                let mut trigger_setup = false;
                                let mut trigger_unlock = false;

                                ui.horizontal(|ui| {
                                    if !st.initialized {
                                        let w = ui.available_width();
                                        if ui
                                            .add(
                                                Button::new(
                                                    RichText::new(l.t(
                                                        "Tạo PIN & Mở",
                                                        "Create PIN & Unlock",
                                                    ))
                                                    .size(13.0)
                                                    .strong()
                                                    .color(Color32::WHITE),
                                                )
                                                .fill(p.primary_bg)
                                                .stroke(Stroke::new(1.0_f32, p.primary_border))
                                                .corner_radius(CornerRadius::same(10))
                                                .min_size(Vec2::new(w, 36.0)),
                                            )
                                            .clicked()
                                        {
                                            trigger_setup = true;
                                        }
                                    } else {
                                        let half = (ui.available_width() - 8.0) * 0.5;
                                        if ui
                                            .add(
                                                Button::new(
                                                    RichText::new(l.t("Mở khóa", "Unlock"))
                                                        .size(13.0)
                                                        .strong()
                                                        .color(Color32::WHITE),
                                                )
                                                .fill(p.success_bg)
                                                .stroke(Stroke::new(1.0_f32, p.success_border))
                                                .corner_radius(CornerRadius::same(10))
                                                .min_size(Vec2::new(half, 36.0)),
                                            )
                                            .clicked()
                                        {
                                            trigger_unlock = true;
                                        }
                                        if ui
                                            .add(
                                                Button::new(
                                                    RichText::new(l.t("Quên mã PIN", "Forgot PIN"))
                                                        .size(13.0)
                                                        .strong()
                                                        .color(Color32::WHITE),
                                                )
                                                .fill(Color32::from_rgb(217, 119, 6))
                                                .stroke(Stroke::new(
                                                    1.0_f32,
                                                    Color32::from_rgb(245, 158, 11),
                                                ))
                                                .corner_radius(CornerRadius::same(10))
                                                .min_size(Vec2::new(half, 36.0)),
                                            )
                                            .clicked()
                                        {
                                            self.forgot_pin = ForgotPinState {
                                                open: true,
                                                ..Default::default()
                                            };
                                        }
                                    }
                                });

                                // Windows Hello unlock button on main Lock Screen
                                if st.initialized {
                                    ui.add_space(8.0);
                                    let w = ui.available_width();
                                    let hello_ready = self.hello_status.available;
                                    let hello_lbl = if self.hello_unlocking {
                                        l.t(
                                            "Đang chờ xác thực Windows Hello...",
                                            "Waiting for Windows Hello...",
                                        )
                                    } else {
                                        l.t(
                                            "Mở khóa bằng Windows Hello",
                                            "Unlock with Windows Hello",
                                        )
                                    };
                                    let ic_hex = if hello_ready {
                                        if self.theme == ThemeMode::Light {
                                            "#1d4ed8"
                                        } else {
                                            "#93c5fd"
                                        }
                                    } else {
                                        "#64748b"
                                    };
                                    let hello_tex = self.icons.svg_icon(ctx, "unlock", ic_hex, 15).cloned();
                                    let resp = ui.add_enabled(
                                        hello_ready && !self.hello_unlocking,
                                        make_icon_btn(
                                            hello_tex.as_ref(),
                                            15.0,
                                            RichText::new(hello_lbl)
                                                .size(12.5)
                                                .strong()
                                                .color(if hello_ready {
                                                    p.btn_accent_text
                                                } else {
                                                    p.text_muted
                                                }),
                                        )
                                        .fill(if hello_ready {
                                            p.btn_accent_bg
                                        } else {
                                            p.btn_sec_bg
                                        })
                                        .stroke(Stroke::new(
                                            1.0_f32,
                                            if hello_ready {
                                                p.btn_accent_border
                                            } else {
                                                p.btn_sec_border
                                            },
                                        ))
                                        .corner_radius(CornerRadius::same(10))
                                        .min_size(Vec2::new(w, 35.0)),
                                    );
                                    let tip = if hello_ready {
                                        l.t(
                                            "Mở khóa nhanh bằng vân tay, khuôn mặt hoặc PIN Windows",
                                            "Unlock with fingerprint, face recognition, or Windows PIN",
                                        )
                                    } else {
                                        self.hello_status.reason.as_str()
                                    };
                                    if resp.on_hover_text(tip).on_disabled_hover_text(tip).clicked() {
                                        self.start_lock_screen_windows_hello();
                                    }
                                }

                                if pressed_enter {
                                    if st.initialized {
                                        trigger_unlock = true;
                                    } else {
                                        trigger_setup = true;
                                    }
                                }

                                if trigger_setup {
                                    match self.controller.setup_pin(&self.pin_input) {
                                        Ok(res) => {
                                            if !res.recovery_code.is_empty() {
                                                self.alert.show_info(
                                                    l.t(
                                                        "Mã dự phòng khi quên mã PIN",
                                                        "PIN Recovery Code",
                                                    ),
                                                    format!(
                                                        "{}\n\n{}",
                                                        l.t(
                                                            "Hãy lưu lại mã dự phòng sau để khôi phục khi quên PIN:",
                                                            "Save this recovery code safely to reset your PIN if forgotten:"
                                                        ),
                                                        res.recovery_code
                                                    ),
                                                );
                                            }
                                            self.on_unlocked_success();
                                        }
                                        Err(e) => self.lock_msg = e,
                                    }
                                } else if trigger_unlock {
                                    match self.controller.unlock_with_pin(&self.pin_input) {
                                        Ok(_) => self.on_unlocked_success(),
                                        Err(_) => {
                                            self.lock_msg = l
                                                .t("Mã PIN không chính xác.", "Incorrect PIN.")
                                                .into()
                                        }
                                    }
                                }

                                if !self.lock_msg.is_empty() {
                                    ui.add_space(10.0);
                                    ui.label(
                                        RichText::new(&self.lock_msg)
                                            .size(12.0)
                                            .color(p.btn_danger_text),
                                    );
                                }
                            });
                        });
                });
            });
    }

    fn render_sidebar(&mut self, ctx: &egui::Context, p: ThemePalette) {
        let l = self.lang;
        egui::SidePanel::left("side_nav")
            .exact_width(94.0)
            .resizable(false)
            .frame(Frame::new().fill(Color32::TRANSPARENT).inner_margin(Margin {
                left: 12,
                right: 4,
                top: 6,
                bottom: 12,
            }))
            .show(ctx, |ui| {
                Frame::new()
                    .fill(p.sidebar_bg)
                    .stroke(Stroke::new(1.0_f32, p.sidebar_border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(6))
                    .show(ui, |ui| {
                        ui.set_min_height(ui.available_height());
                        ui.vertical_centered(|ui| {
                            ui.add_space(4.0);
                            let nav_items = [
                                (MainTab::Apps, "app", l.t("Phần mềm", "Apps")),
                                (MainTab::Security, "pin", l.t("Bảo mật", "Security")),
                                (MainTab::Settings, "settings", l.t("Cài đặt", "Settings")),
                            ];

                            for (tab, icon_key, label) in nav_items {
                                let active = self.active_tab == tab;
                                let border = if active {
                                    Stroke::new(1.0_f32, p.nav_active_border)
                                } else {
                                    Stroke::NONE
                                };
                                let txt_col = if active {
                                    Color32::WHITE
                                } else {
                                    p.text_primary
                                };
                                let ic_hex = if active {
                                    "#ffffff"
                                } else if self.theme == ThemeMode::Light {
                                    "#1e293b"
                                } else {
                                    "#e2e8f0"
                                };

                                let (rect, resp) =
                                    ui.allocate_exact_size(Vec2::new(68.0, 58.0), Sense::click());
                                let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                                let fill = if active {
                                    p.nav_active_bg
                                } else if resp.hovered() {
                                    p.btn_sec_bg
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let hover_border = if active {
                                    border
                                } else if resp.hovered() {
                                    Stroke::new(1.0_f32, p.btn_sec_border)
                                } else {
                                    Stroke::NONE
                                };
                                ui.painter().rect(
                                    rect,
                                    CornerRadius::same(10),
                                    fill,
                                    hover_border,
                                    egui::StrokeKind::Inside,
                                );

                                if let Some(tex) = self.icons.svg_icon(ctx, icon_key, ic_hex, 21) {
                                    let ic_rect = Rect::from_center_size(
                                        egui::pos2(rect.center().x, rect.top() + 20.0),
                                        Vec2::splat(21.0),
                                    );
                                    ui.painter().image(
                                        tex.id(),
                                        ic_rect,
                                        Rect::from_min_max(
                                            egui::pos2(0.0, 0.0),
                                            egui::pos2(1.0, 1.0),
                                        ),
                                        Color32::WHITE,
                                    );
                                }
                                ui.painter().text(
                                    egui::pos2(rect.center().x, rect.bottom() - 13.0),
                                    egui::Align2::CENTER_CENTER,
                                    label,
                                    egui::FontId::proportional(11.5),
                                    txt_col,
                                );

                                if resp.clicked() {
                                    self.active_tab = tab;
                                    if tab == MainTab::Security {
                                        self.hello_status =
                                            self.controller.get_windows_hello_status(self.lang);
                                    } else if tab == MainTab::Settings {
                                        self.win_startup_enabled =
                                            self.controller.is_windows_startup_enabled();
                                    }
                                }
                                ui.add_space(6.0);
                            }

                            let spacer = (ui.available_height() - 62.0).max(8.0);
                            ui.add_space(spacer);

                            let (rect, resp) =
                                ui.allocate_exact_size(Vec2::new(68.0, 54.0), Sense::click());
                            let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                            let fill = if resp.hovered() {
                                Color32::from_rgba_unmultiplied(217, 119, 6, 115)
                            } else {
                                p.lock_btn_bg
                            };
                            ui.painter().rect(
                                rect,
                                CornerRadius::same(10),
                                fill,
                                Stroke::new(1.0_f32, p.lock_btn_border),
                                egui::StrokeKind::Inside,
                            );
                            let lock_hex = if self.theme == ThemeMode::Light {
                                "#b45309"
                            } else {
                                "#fbbf24"
                            };
                            if let Some(tex) = self.icons.svg_icon(ctx, "lock", lock_hex, 20) {
                                let ic_rect = Rect::from_center_size(
                                    egui::pos2(rect.center().x, rect.top() + 18.0),
                                    Vec2::splat(20.0),
                                );
                                ui.painter().image(
                                    tex.id(),
                                    ic_rect,
                                    Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                                    Color32::WHITE,
                                );
                            }
                            ui.painter().text(
                                egui::pos2(rect.center().x, rect.bottom() - 12.0),
                                egui::Align2::CENTER_CENTER,
                                l.t("Khóa", "Lock"),
                                egui::FontId::proportional(11.5),
                                p.lock_btn_text,
                            );
                            if resp
                                .on_hover_text(l.t(
                                    "Khóa Multi Verse RS và đóng các clone đang chạy",
                                    "Lock Multi Verse RS and terminate running clones",
                                ))
                                .clicked()
                            {
                                self.controller.lock_vault(true);
                                self.lock_focus_done = false;
                            }
                        });
                    });
            });
    }

    fn render_apps_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: ThemePalette) {
        let l = self.lang;
        let is_light = self.theme == ThemeMode::Light;
        let content_w = ui.available_width();
        let card_inner_w = (content_w - 30.0).max(240.0);

        // Unified compact Card: Add Clone + Quick Installed App Search
        Frame::new()
            .fill(p.card_bg)
            .stroke(Stroke::new(1.0_f32, p.card_border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(14, 11))
            .show(ui, |ui| {
                ui.set_width(card_inner_w);

                // Header: Title left, compact PC app count + Rescan right (no clutter path line)
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(l.t("Thêm phần mềm clone", "Add New Clone"))
                            .size(14.5)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let scan_hex = if is_light { "#1e293b" } else { "#e2e8f0" };
                        let scan_tex = self.icons.svg_icon(ctx, "scan", scan_hex, 12).cloned();
                        let scan_lbl = if self.scanning_installed {
                            l.t("Đang quét...", "Scanning...")
                        } else {
                            l.t("Quét lại", "Rescan")
                        };
                        if ui
                            .add_enabled(
                                !self.scanning_installed,
                                make_icon_btn(
                                    scan_tex.as_ref(),
                                    12.0,
                                    RichText::new(scan_lbl).size(11.5).color(p.btn_sec_text),
                                )
                                .fill(p.btn_sec_bg)
                                .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(82.0, 24.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(l.t(
                                "Quét lại danh sách ứng dụng cài sẵn trên máy",
                                "Rescan installed Windows applications",
                            ))
                            .clicked()
                        {
                            self.start_installed_apps_scan(true);
                        }

                        if !self.installed_apps.is_empty() && !self.scanning_installed {
                            let status_txt = if l == Lang::Vi {
                                format!("{} app sẵn sàng", self.installed_apps.len())
                            } else {
                                format!("{} apps ready", self.installed_apps.len())
                            };
                            ui.label(RichText::new(status_txt).size(11.5).color(p.text_muted));
                        }
                    });
                });

                ui.add_space(8.0);

                // Row 1: Unified search / path input + Clear + Browse file
                ui.horizontal(|ui| {
                    let browse_w = 136.0;
                    let clear_extra = if self.app_path_input.is_empty() {
                        0.0
                    } else {
                        36.0
                    };
                    let input_w =
                        (card_inner_w - browse_w - clear_extra - 8.0 - 22.0).max(120.0);
                    ui.add(
                        TextEdit::singleline(&mut self.app_path_input)
                            .hint_text(l.t(
                                "Gõ tên app trên máy (VD: Zalo) hoặc dán đường dẫn .exe / .msi...",
                                "Type PC app name (e.g. Zalo) or paste .exe / .msi path...",
                            ))
                            .desired_width(input_w)
                            .margin(Margin::symmetric(10, 8))
                            .vertical_align(Align::Center),
                    );
                    if !self.app_path_input.is_empty()
                        && ui
                            .add(
                                Button::new(RichText::new("✕").size(12.0).color(p.text_muted))
                                    .fill(p.btn_sec_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(28.0, 32.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(l.t("Xóa", "Clear"))
                            .clicked()
                    {
                        self.app_path_input.clear();
                    }

                    let browse_hex = if is_light { "#1e293b" } else { "#f1f5f9" };
                    let browse_tex = self.icons.svg_icon(ctx, "browse", browse_hex, 14).cloned();
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                make_icon_btn(
                                    browse_tex.as_ref(),
                                    14.0,
                                    RichText::new(l.t("Chọn tệp...", "Browse..."))
                                        .size(12.0)
                                        .color(p.text_primary),
                                )
                                .fill(p.btn_sec_bg)
                                .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                .corner_radius(CornerRadius::same(9))
                                .min_size(Vec2::new(browse_w, 33.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            if let Some(path) = rfd::FileDialog::new()
                                .set_title(l.t(
                                    "Chọn tệp bộ cài hoặc ứng dụng",
                                    "Select installer or executable",
                                ))
                                .add_filter(
                                    l.t("Ứng dụng & Bộ cài", "Apps & Installers"),
                                    &["exe", "msi", "bat", "cmd"],
                                )
                                .pick_file()
                            {
                                if self.app_name_input.trim().is_empty() {
                                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                                        self.app_name_input = stem.to_string();
                                    }
                                }
                                self.app_path_input = path.to_string_lossy().to_string();
                            }
                        }
                    });
                });

                // Inline quick-pick app results when user types a keyword (not a file path)
                let raw_q = self.app_path_input.trim();
                let is_path_like = raw_q.contains('\\')
                    || raw_q.contains('/')
                    || raw_q.contains(':')
                    || raw_q.to_ascii_lowercase().ends_with(".exe")
                    || raw_q.to_ascii_lowercase().ends_with(".msi");
                if !raw_q.is_empty() && !is_path_like {
                    let q = raw_q.to_lowercase();
                    let matches: Vec<InstalledAppInfo> = self
                        .installed_apps
                        .iter()
                        .filter(|a| {
                            a.launchable
                                && format!("{} {} {}", a.name, a.publisher, a.exe_path)
                                    .to_lowercase()
                                    .contains(&q)
                        })
                        .take(12)
                        .cloned()
                        .collect();

                    if !matches.is_empty() {
                        ui.add_space(8.0);
                        ScrollArea::vertical()
                            .id_salt("installed_apps_scroll")
                            .max_height(145.0)
                            .show(ui, |ui| {
                                let tile_w = 128.0;
                                let cols = ((card_inner_w / (tile_w + 8.0)).floor() as usize)
                                    .clamp(2, 6);
                                for chunk in matches.chunks(cols) {
                                    ui.horizontal(|ui| {
                                        for app in chunk {
                                            let target = if !app.exe_path.is_empty() {
                                                app.exe_path.clone()
                                            } else {
                                                app.install_dir.clone()
                                            };
                                            let (rect, resp) = ui.allocate_exact_size(
                                                Vec2::new(tile_w, 66.0),
                                                Sense::click(),
                                            );
                                            let resp = resp
                                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                                            let fill = if resp.hovered() {
                                                p.btn_sec_bg
                                            } else {
                                                Color32::TRANSPARENT
                                            };
                                            let stroke = if resp.hovered() {
                                                Stroke::new(1.0_f32, p.btn_accent_border)
                                            } else {
                                                Stroke::NONE
                                            };
                                            ui.painter().rect(
                                                rect,
                                                CornerRadius::same(10),
                                                fill,
                                                stroke,
                                                egui::StrokeKind::Inside,
                                            );
                                            if let Some(tex) = self.icons.app_icon(
                                                ctx,
                                                &format!("inst_{}", app.name),
                                                &target,
                                                "",
                                                32,
                                            ) {
                                                let ic_rect = Rect::from_center_size(
                                                    egui::pos2(rect.center().x, rect.top() + 23.0),
                                                    Vec2::splat(30.0),
                                                );
                                                ui.painter().image(
                                                    tex.id(),
                                                    ic_rect,
                                                    Rect::from_min_max(
                                                        egui::pos2(0.0, 0.0),
                                                        egui::pos2(1.0, 1.0),
                                                    ),
                                                    Color32::WHITE,
                                                );
                                            }
                                            ui.painter().text(
                                                egui::pos2(rect.center().x, rect.bottom() - 12.0),
                                                egui::Align2::CENTER_CENTER,
                                                truncate_chars(&app.name, 16),
                                                egui::FontId::proportional(11.5),
                                                p.text_primary,
                                            );
                                            let tip = format!(
                                                "{}\n{}\n{}",
                                                app.name, app.publisher, target
                                            );
                                            if resp.on_hover_text(tip).clicked()
                                                && !target.is_empty()
                                            {
                                                self.app_path_input = target;
                                                if self.app_name_input.trim().is_empty() {
                                                    self.app_name_input = app.name.clone();
                                                }
                                            }
                                        }
                                    });
                                }
                            });
                    }
                }

                ui.add_space(8.0);

                // Row 2: Display name + Advanced toggle + Add button
                ui.horizontal(|ui| {
                    let adv_w = 104.0;
                    let add_w = 154.0;
                    let name_w = (card_inner_w - adv_w - add_w - 16.0 - 22.0).max(140.0);
                    ui.add(
                        TextEdit::singleline(&mut self.app_name_input)
                            .hint_text(l.t(
                                "Tên hiển thị bản clone (VD: Zalo 2)...",
                                "Clone display name (e.g. Zalo Work)...",
                            ))
                            .desired_width(name_w)
                            .margin(Margin::symmetric(10, 8))
                            .vertical_align(Align::Center),
                    );

                    let adv_hex = if is_light { "#1e293b" } else { "#e2e8f0" };
                    let adv_tex = self.icons.svg_icon(ctx, "settings", adv_hex, 13).cloned();
                    if ui
                        .add(
                            make_icon_btn(
                                adv_tex.as_ref(),
                                13.0,
                                RichText::new(l.t("Tùy chọn", "Options"))
                                    .size(12.0)
                                    .color(if self.show_advanced_add {
                                        p.btn_accent_text
                                    } else {
                                        p.btn_sec_text
                                    }),
                            )
                            .fill(if self.show_advanced_add {
                                p.btn_accent_bg
                            } else {
                                p.btn_sec_bg
                            })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if self.show_advanced_add {
                                    p.btn_accent_border
                                } else {
                                    p.btn_sec_border
                                },
                            ))
                            .corner_radius(CornerRadius::same(9))
                            .min_size(Vec2::new(adv_w, 33.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(l.t(
                            "Hiện/ẩn chế độ cài đặt nâng cao",
                            "Show/hide advanced install options",
                        ))
                        .clicked()
                    {
                        self.show_advanced_add = !self.show_advanced_add;
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let add_tex = self.icons.svg_icon(ctx, "add", "#ffffff", 14).cloned();
                        if ui
                            .add(
                                make_icon_btn(
                                    add_tex.as_ref(),
                                    14.0,
                                    RichText::new(l.t("Thêm phần mềm", "Add Clone"))
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(p.primary_bg)
                                .stroke(Stroke::new(1.0_f32, p.primary_border))
                                .corner_radius(CornerRadius::same(9))
                                .min_size(Vec2::new(add_w, 33.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            if self.app_path_input.trim().is_empty() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .set_title(l.t(
                                        "Chọn tệp bộ cài hoặc ứng dụng",
                                        "Select installer or executable",
                                    ))
                                    .add_filter(
                                        l.t("Ứng dụng & Bộ cài", "Apps & Installers"),
                                        &["exe", "msi", "bat", "cmd"],
                                    )
                                    .pick_file()
                                {
                                    self.app_path_input = path.to_string_lossy().to_string();
                                    if self.app_name_input.trim().is_empty() {
                                        if let Some(stem) =
                                            path.file_stem().and_then(|s| s.to_str())
                                        {
                                            self.app_name_input = stem.to_string();
                                        }
                                    }
                                }
                            }
                            let final_raw = self.app_path_input.trim().to_string();
                            if !final_raw.is_empty() {
                                match self.controller.install_or_register_app(
                                    &final_raw,
                                    self.app_name_input.trim(),
                                    &self.app_mode,
                                    self.silent_install,
                                    "",
                                    false,
                                    false,
                                ) {
                                    Ok(res) => {
                                        self.set_toast(format!(
                                            "{} '{}'",
                                            l.t("Đã thêm clone", "Added clone"),
                                            res.app.name
                                        ));
                                        self.app_path_input.clear();
                                        self.app_name_input.clear();
                                        self.refresh_vault_apps();
                                    }
                                    Err(e) => self
                                        .alert
                                        .show_error(l.t("Lỗi thêm phần mềm", "Add App Error"), e),
                                }
                            }
                        }
                    });
                });

                if self.show_advanced_add {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(l.t("Chế độ:", "Mode:"))
                                .size(12.0)
                                .color(p.text_muted),
                        );
                        ComboBox::from_id_salt("app_mode_combo")
                            .width(195.0)
                            .height(30.0)
                            .selected_text(app_mode_label(&self.app_mode, l))
                            .show_ui(ui, |ui| {
                                for key in ["auto", "installer", "portable_copy", "app"] {
                                    ui.selectable_value(
                                        &mut self.app_mode,
                                        key.to_string(),
                                        app_mode_label(key, l),
                                    );
                                }
                            });

                        ui.add_space(8.0);
                        ui.checkbox(
                            &mut self.silent_install,
                            l.t("Cài tự động (Silent install)", "Silent install"),
                        );
                    });
                }
            });

        ui.add_space(12.0);

        // Section 3 Header: Added Clone Apps (strictly bounded to content_w)
        ui.allocate_ui_with_layout(
            Vec2::new(content_w, 32.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        l.t("Phần mềm riêng tư đã thêm", "Added Clone Apps"),
                        self.vault_apps.len()
                    ))
                    .size(15.0)
                    .strong()
                    .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let ref_hex = if is_light { "#1e293b" } else { "#f1f5f9" };
                    let ref_tex = self.icons.svg_icon(ctx, "refresh", ref_hex, 13).cloned();
                    if ui
                        .add(
                            make_icon_btn(
                                ref_tex.as_ref(),
                                13.0,
                                RichText::new(l.t("Làm mới", "Refresh"))
                                    .size(12.0)
                                    .color(p.text_primary),
                            )
                            .fill(p.btn_sec_bg)
                            .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                            .corner_radius(CornerRadius::same(9))
                            .min_size(Vec2::new(98.0, 30.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        self.icons.clear_app_icons();
                        self.refresh_vault_apps();
                    }
                });
            },
        );

        ui.add_space(8.0);

        let apps_snapshot = self.vault_apps.clone();
        if apps_snapshot.is_empty() {
            Frame::new()
                .fill(p.card_bg)
                .stroke(Stroke::new(1.0_f32, p.card_border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::symmetric(20, 28))
                .show(ui, |ui| {
                    ui.set_width((content_w - 42.0).max(200.0));
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(l.t(
                                "Chưa có phần mềm clone nào",
                                "No clone apps yet",
                            ))
                            .size(14.0)
                            .strong()
                            .color(p.text_primary),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(l.t(
                                "Chọn tệp .exe / .msi hoặc tìm ứng dụng cài sẵn ở trên để tạo môi trường clone đầu tiên.",
                                "Pick an .exe / .msi or filter an installed app above to create your first isolated clone.",
                            ))
                            .size(12.0)
                            .color(p.text_muted),
                        );
                    });
                });
            return;
        }

        let mut action_launch: Option<VaultAppView> = None;
        let mut action_toggle_auto: Option<(String, bool)> = None;
        let mut action_rename: Option<(String, String)> = None;
        let mut action_bind: Option<VaultAppView> = None;
        let mut action_remove: Option<(String, String)> = None;
        let mut action_pick_icon: Option<VaultAppView> = None;
        let mut action_toggle_shortcut: Option<VaultAppView> = None;
        let mut action_open_lock_cfg: Option<(String, String)> = None;

        ScrollArea::vertical()
            .id_salt("vault_apps_grid_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Leave 10px right clearance so cards never touch the vertical scrollbar
                let grid_w = (content_w - 10.0).max(300.0);
                let cols = if grid_w >= 1220.0 {
                    3
                } else if grid_w >= 760.0 {
                    2
                } else {
                    1
                };
                let col_gap = 12.0;
                let col_w = ((grid_w - col_gap * (cols as f32 - 1.0)) / cols as f32).floor();
                let inner_w = (col_w - 26.0).max(240.0);

                egui::Grid::new("vault_clone_cards_grid")
                    .num_columns(cols)
                    .spacing(Vec2::new(col_gap, 10.0))
                    .show(ui, |ui| {
                        for (idx, app) in apps_snapshot.iter().enumerate() {
                            let aid = &app.record.app_id;
                            let custom_ic =
                                self.custom_icons.get(aid).cloned().unwrap_or_default();

                            ui.vertical(|ui| {
                                Frame::new()
                                    .fill(p.app_card_bg)
                                    .stroke(Stroke::new(1.0_f32, p.app_card_border))
                                    .corner_radius(CornerRadius::same(12))
                                    .inner_margin(Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.set_width(inner_w);

                                    // Row 1: Icon + Name/Path + Green "Open" button
                                    ui.horizontal(|ui| {
                                        Frame::new()
                                            .fill(p.icon_box_bg)
                                            .stroke(Stroke::new(1.0_f32, p.icon_box_border))
                                            .corner_radius(CornerRadius::same(10))
                                            .inner_margin(Margin::same(4))
                                            .show(ui, |ui| {
                                                if let Some(tex) = self.icons.app_icon(
                                                    ctx,
                                                    aid,
                                                    &app.record.exe_path,
                                                    &custom_ic,
                                                    32,
                                                ) {
                                                    ui.add(
                                                        egui::Image::new(tex)
                                                            .fit_to_exact_size(Vec2::splat(30.0)),
                                                    );
                                                } else if let Some(fb) = self.icons.brand_icon(ctx) {
                                                    ui.add(
                                                        egui::Image::new(fb)
                                                            .fit_to_exact_size(Vec2::splat(30.0)),
                                                    );
                                                } else {
                                                    ui.allocate_exact_size(
                                                        Vec2::splat(30.0),
                                                        Sense::hover(),
                                                    );
                                                }
                                            });

                                        ui.add_space(4.0);

                                        let open_w = 76.0;
                                        let info_w = (inner_w - 40.0 - open_w - 20.0).max(90.0);
                                        let max_path_chars =
                                            ((info_w / 6.3).floor() as usize).clamp(22, 54);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(info_w, 38.0),
                                            Layout::top_down(Align::Min),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(truncate_chars(
                                                        &app.record.name,
                                                        28,
                                                    ))
                                                    .size(14.5)
                                                    .strong()
                                                    .color(p.text_primary),
                                                )
                                                .on_hover_text(&app.record.name);

                                                let raw_path = if app.record.exe_path.is_empty() {
                                                    l.t(
                                                        "Chưa gắn tệp thực thi (.exe)",
                                                        "No executable (.exe) bound",
                                                    )
                                                } else {
                                                    &app.record.exe_path
                                                };
                                                ui.label(
                                                    RichText::new(elide_middle(
                                                        raw_path,
                                                        max_path_chars,
                                                    ))
                                                    .size(11.5)
                                                    .color(p.text_muted),
                                                )
                                                .on_hover_text(raw_path);
                                            },
                                        );

                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            let open_tex = self
                                                .icons
                                                .svg_icon(ctx, "open", "#ffffff", 13)
                                                .cloned();
                                            let open_btn = make_icon_btn(
                                                open_tex.as_ref(),
                                                12.0,
                                                RichText::new(l.t("Mở", "Open"))
                                                    .size(12.5)
                                                    .strong()
                                                    .color(Color32::WHITE),
                                            )
                                            .fill(p.success_bg)
                                            .stroke(Stroke::new(1.0_f32, p.success_border))
                                            .corner_radius(CornerRadius::same(8))
                                            .min_size(Vec2::new(open_w, 30.0));
                                            if ui
                                                .add(open_btn)
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                            {
                                                action_launch = Some(app.clone());
                                            }
                                        });
                                    });

                                    ui.add_space(6.0);

                                    // Row 2: Windows startup checkbox + Per-Clone Lock & Desktop Shortcut chips
                                    ui.horizontal(|ui| {
                                        let mut auto_start = app.record.auto_start_windows;
                                        if ui
                                            .checkbox(
                                                &mut auto_start,
                                                RichText::new(l.t(
                                                    "Chạy khi khởi động máy",
                                                    "Start with PC",
                                                ))
                                                .size(12.0),
                                            )
                                            .on_hover_text(l.t(
                                                "Chạy khi mở máy, không cần mở Multi Verse RS (không cần nhập pass Vault)",
                                                "Launch automatically on Windows startup — no need to open or unlock Multi Verse RS",
                                            ))
                                            .changed()
                                        {
                                            action_toggle_auto = Some((aid.clone(), auto_start));
                                        }

                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            let has_lnk = app.desktop_shortcut_exists;
                                            let (
                                                sc_ic_name,
                                                sc_ic_hex,
                                                sc_lbl,
                                                sc_bg,
                                                sc_border,
                                                sc_txt,
                                                sc_tip,
                                            ) = if has_lnk {
                                                (
                                                    "apply",
                                                    if is_light { "#15803d" } else { "#86efac" },
                                                    l.t("Trên Desktop", "On Desktop"),
                                                    p.chip_ok_bg,
                                                    p.chip_ok_border,
                                                    p.chip_ok_text,
                                                    l.t(
                                                        "Đã có shortcut trên Desktop — bấm để gỡ khỏi Desktop",
                                                        "Desktop shortcut exists — click to remove it",
                                                    ),
                                                )
                                            } else {
                                                (
                                                    "shortcut",
                                                    if is_light { "#1d4ed8" } else { "#60a5fa" },
                                                    l.t("Ra Desktop", "To Desktop"),
                                                    p.btn_accent_bg,
                                                    p.btn_accent_border,
                                                    p.btn_accent_text,
                                                    l.t(
                                                        "Tạo biểu tượng shortcut cho bản clone này ngoài Desktop",
                                                        "Create a Desktop shortcut for this clone",
                                                    ),
                                                )
                                            };

                                            let sc_tex = self
                                                .icons
                                                .svg_icon(ctx, sc_ic_name, sc_ic_hex, 12)
                                                .cloned();
                                            let sc_btn = make_icon_btn(
                                                sc_tex.as_ref(),
                                                12.0,
                                                RichText::new(sc_lbl)
                                                    .size(11.5)
                                                    .strong()
                                                    .color(sc_txt),
                                            )
                                            .fill(sc_bg)
                                            .stroke(Stroke::new(1.0_f32, sc_border))
                                            .corner_radius(CornerRadius::same(7))
                                            .min_size(Vec2::new(98.0, 25.0));
                                            if ui
                                                .add(sc_btn)
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text(sc_tip)
                                                .clicked()
                                            {
                                                action_toggle_shortcut = Some(app.clone());
                                            }

                                            let lock_mode =
                                                AppLockMode::from_str_lossy(&app.lock_mode);
                                            let (
                                                lk_ic_name,
                                                lk_ic_hex,
                                                lk_lbl,
                                                lk_bg,
                                                lk_border,
                                                lk_txt,
                                                lk_tip,
                                            ) = match lock_mode {
                                                AppLockMode::None => (
                                                    "unlock",
                                                    if is_light { "#475569" } else { "#94a3b8" },
                                                    l.t("Khóa riêng", "App Lock"),
                                                    p.btn_sec_bg,
                                                    p.btn_sec_border,
                                                    p.text_muted,
                                                    l.t(
                                                        "Thiết lập khóa PIN hoặc Windows Hello riêng khi mở shortcut",
                                                        "Configure PIN or Windows Hello lock for this clone's shortcut",
                                                    ),
                                                ),
                                                AppLockMode::Pin => (
                                                    "lock",
                                                    if is_light { "#b45309" } else { "#fcd34d" },
                                                    l.t("Khóa PIN", "PIN Lock"),
                                                    p.chip_warn_bg,
                                                    p.chip_warn_border,
                                                    p.chip_warn_text,
                                                    l.t(
                                                        "Đang khóa bằng mã PIN khi mở shortcut — bấm để chỉnh sửa",
                                                        "Locked with PIN on shortcut launch — click to configure",
                                                    ),
                                                ),
                                                AppLockMode::WindowsHello => (
                                                    "lock",
                                                    if is_light { "#b45309" } else { "#fcd34d" },
                                                    "Win Hello",
                                                    p.chip_warn_bg,
                                                    p.chip_warn_border,
                                                    p.chip_warn_text,
                                                    l.t(
                                                        "Đang khóa bằng Windows Hello khi mở shortcut — bấm để chỉnh sửa",
                                                        "Locked with Windows Hello on shortcut launch — click to configure",
                                                    ),
                                                ),
                                            };

                                            let lk_tex = self
                                                .icons
                                                .svg_icon(ctx, lk_ic_name, lk_ic_hex, 12)
                                                .cloned();
                                            let lk_btn = make_icon_btn(
                                                lk_tex.as_ref(),
                                                12.0,
                                                RichText::new(lk_lbl)
                                                    .size(11.5)
                                                    .strong()
                                                    .color(lk_txt),
                                            )
                                            .fill(lk_bg)
                                            .stroke(Stroke::new(1.0_f32, lk_border))
                                            .corner_radius(CornerRadius::same(7))
                                            .min_size(Vec2::new(86.0, 25.0));
                                            if ui
                                                .add(lk_btn)
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .on_hover_text(lk_tip)
                                                .clicked()
                                            {
                                                action_open_lock_cfg =
                                                    Some((aid.clone(), app.record.name.clone()));
                                            }
                                        });
                                    });

                                    // Subtle hairline divider between metadata and actions
                                    ui.add_space(6.0);
                                    let div_y = ui.cursor().top();
                                    ui.painter().hline(
                                        ui.min_rect().left()..=(ui.min_rect().left() + inner_w),
                                        div_y,
                                        Stroke::new(1.0_f32, p.app_card_border),
                                    );
                                    ui.add_space(7.0);

                                    // Row 3: Rename | Bind .exe | Change Icon | Remove (destructive last)
                                    ui.horizontal(|ui| {
                                        let gap = 6.0;
                                        ui.spacing_mut().item_spacing.x = gap;
                                        ui.spacing_mut().button_padding = Vec2::new(4.0, 4.0);
                                        let btn_w =
                                            ((inner_w - gap * 3.0) / 4.0).floor().max(60.0);
                                        let sec_hex = if is_light { "#1e293b" } else { "#e2e8f0" };
                                        let acc_hex = if is_light { "#1d4ed8" } else { "#60a5fa" };
                                        let dan_hex = if is_light { "#dc2626" } else { "#f87171" };

                                        let ren_tex = self
                                            .icons
                                            .svg_icon(ctx, "rename", sec_hex, 13)
                                            .cloned();
                                        if ui
                                            .add(
                                                make_icon_btn(
                                                    ren_tex.as_ref(),
                                                    13.0,
                                                    RichText::new(l.t("Đổi tên", "Rename"))
                                                        .size(11.5)
                                                        .color(p.btn_sec_text),
                                                )
                                                .fill(p.btn_sec_bg)
                                                .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                                .corner_radius(CornerRadius::same(8))
                                                .min_size(Vec2::new(btn_w, 28.0)),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            action_rename =
                                                Some((aid.clone(), app.record.name.clone()));
                                        }

                                        let bind_tex = self
                                            .icons
                                            .svg_icon(ctx, "bind", acc_hex, 13)
                                            .cloned();
                                        if ui
                                            .add(
                                                make_icon_btn(
                                                    bind_tex.as_ref(),
                                                    13.0,
                                                    RichText::new(l.t("Gắn .exe", "Bind .exe"))
                                                        .size(11.5)
                                                        .color(p.btn_accent_text),
                                                )
                                                .fill(p.btn_accent_bg)
                                                .stroke(Stroke::new(1.0_f32, p.btn_accent_border))
                                                .corner_radius(CornerRadius::same(8))
                                                .min_size(Vec2::new(btn_w, 28.0)),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            action_bind = Some(app.clone());
                                        }

                                        let ic_tex =
                                            self.icons.svg_icon(ctx, "icon", sec_hex, 13).cloned();
                                        if ui
                                            .add(
                                                make_icon_btn(
                                                    ic_tex.as_ref(),
                                                    13.0,
                                                    RichText::new(l.t("Đổi icon", "Icon"))
                                                        .size(11.5)
                                                        .color(p.btn_sec_text),
                                                )
                                                .fill(p.btn_sec_bg)
                                                .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                                .corner_radius(CornerRadius::same(8))
                                                .min_size(Vec2::new(btn_w, 28.0)),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text(l.t(
                                                "Chọn ảnh làm biểu tượng (tự đồng bộ sang shortcut Desktop; nếu .ico sẽ nhúng luôn vào .exe)",
                                                "Pick custom icon (auto-syncs Desktop shortcut; embeds .ico directly into .exe)",
                                            ))
                                            .clicked()
                                        {
                                            action_pick_icon = Some(app.clone());
                                        }

                                        let del_tex = self
                                            .icons
                                            .svg_icon(ctx, "remove", dan_hex, 13)
                                            .cloned();
                                        if ui
                                            .add(
                                                make_icon_btn(
                                                    del_tex.as_ref(),
                                                    13.0,
                                                    RichText::new(l.t("Gỡ", "Remove"))
                                                        .size(11.5)
                                                        .color(p.btn_danger_text),
                                                )
                                                .fill(p.btn_danger_bg)
                                                .stroke(Stroke::new(1.0_f32, p.btn_danger_border))
                                                .corner_radius(CornerRadius::same(8))
                                                .min_size(Vec2::new(btn_w, 28.0)),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .on_hover_text(l.t(
                                                "Gỡ phần mềm khỏi danh sách",
                                                "Remove this clone from the list",
                                            ))
                                            .clicked()
                                                {
                                                    action_remove =
                                                        Some((aid.clone(), app.record.name.clone()));
                                                }
                                            });
                                    });
                            });

                            if (idx + 1) % cols == 0 {
                                ui.end_row();
                            }
                        }
                    });
            });

        // Deferred card actions
        if let Some(app) = action_launch {
            self.attempt_launch_clone(&app);
        }
        if let Some((aid, val)) = action_toggle_auto {
            match self.controller.update_app_startup_options(&aid, None, Some(val)) {
                Ok(rec) => {
                    self.set_toast(if val {
                        format!(
                            "{} '{}'",
                            l.t(
                                "Đã bật tự chạy khi khởi động máy cho",
                                "Enabled Windows startup for",
                            ),
                            rec.name
                        )
                    } else {
                        format!(
                            "{} '{}'",
                            l.t(
                                "Đã tắt tự chạy khi khởi động máy cho",
                                "Disabled Windows startup for",
                            ),
                            rec.name
                        )
                    });
                }
                Err(e) => self
                    .alert
                    .show_error(l.t("Cập nhật khởi động", "Startup Option"), e),
            }
            self.refresh_vault_apps();
        }
        if let Some((aid, cur_name)) = action_rename {
            self.rename_modal = RenameAppState {
                open: true,
                app_id: aid,
                new_name: cur_name,
                error: String::new(),
            };
        }
        if let Some(app) = action_bind {
            if let Some(path) = rfd::FileDialog::new()
                .set_title(l.t("Chọn tệp .exe khởi chạy", "Select target executable (.exe)"))
                .add_filter("Executable", &["exe"])
                .pick_file()
            {
                let p_str = path.to_string_lossy().to_string();
                match self.controller.install_or_register_app(
                    &p_str,
                    &app.record.name,
                    "app",
                    false,
                    &app.record.args,
                    app.record.auto_launch_on_open,
                    app.record.auto_start_windows,
                ) {
                    Ok(_) => {
                        self.icons.clear_app_icons();
                        self.refresh_vault_apps();
                        self.set_toast(l.t(
                            "Đã gắn tệp .exe và đồng bộ shortcut (nếu có).",
                            "Executable bound and Desktop shortcut synced (if present).",
                        ));
                    }
                    Err(e) => self.alert.show_error(l.t("Gắn .exe", "Bind .exe"), e),
                }
            }
        }
        if let Some((aid, name)) = action_remove {
            self.remove_confirm = RemoveAppConfirmState {
                open: true,
                app_id: aid,
                app_name: name,
                delete_profile: false,
            };
        }
        if let Some(app) = action_pick_icon {
            if let Some(path) = rfd::FileDialog::new()
                .set_title(format!(
                    "{} {}",
                    l.t("Chọn biểu tượng cho", "Select icon for"),
                    app.record.name
                ))
                .add_filter(
                    l.t("Ảnh biểu tượng", "Icon images"),
                    &["ico", "png", "jpg", "jpeg", "webp", "bmp", "svg"],
                )
                .pick_file()
            {
                match self.controller.set_custom_app_icon(
                    &app.record.app_id,
                    &path,
                    &app.record.exe_path,
                ) {
                    Ok(Some(warn)) => {
                        self.icons.clear_app_icons();
                        self.refresh_vault_apps();
                        self.alert.show_info(l.t("Đổi icon", "Change Icon"), warn);
                    }
                    Ok(None) => {
                        self.icons.clear_app_icons();
                        self.refresh_vault_apps();
                        self.set_toast(l.t(
                            "Đã cập nhật biểu tượng và đồng bộ shortcut Desktop.",
                            "Icon updated and Desktop shortcut synced.",
                        ));
                    }
                    Err(e) => self.alert.show_error(l.t("Đổi icon", "Change Icon"), e),
                }
            }
        }
        if let Some(app) = action_toggle_shortcut {
            if app.desktop_shortcut_exists {
                match self.controller.remove_app_desktop_shortcut(&app.record.app_id) {
                    Ok(_) => {
                        self.set_toast(format!(
                            "{} {}",
                            l.t("Đã gỡ shortcut Desktop của", "Removed Desktop shortcut for"),
                            app.record.name
                        ));
                        self.refresh_vault_apps();
                    }
                    Err(e) => self
                        .alert
                        .show_error(l.t("Gỡ shortcut Desktop", "Remove Desktop Shortcut"), e),
                }
            } else {
                match self.controller.create_app_desktop_shortcut(&app.record.app_id) {
                    Ok(lnk) => {
                        self.set_toast(format!(
                            "{}: {}",
                            l.t("Đã tạo shortcut ngoài Desktop", "Created Desktop shortcut"),
                            lnk.file_name().and_then(|s| s.to_str()).unwrap_or_default()
                        ));
                        self.refresh_vault_apps();
                    }
                    Err(e) => self
                        .alert
                        .show_error(l.t("Tạo shortcut Desktop", "Create Desktop Shortcut"), e),
                }
            }
        }
        if let Some((aid, name)) = action_open_lock_cfg {
            let summary = self.controller.get_app_lock_config(&aid);
            let hello = self.controller.get_windows_hello_status(self.lang);
            self.hello_status = hello.clone();
            self.clone_lock_modal.open_for(aid, name, summary, hello);
        }
    }

    fn render_security_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: ThemePalette) {
        let l = self.lang;
        let is_light = self.theme == ThemeMode::Light;
        let st = self.controller.get_initial_state();
        let card_inner_w = (ui.available_width() - 38.0).max(260.0);

        ScrollArea::vertical()
            .id_salt("security_tab_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .fill(p.card_bg)
                    .stroke(Stroke::new(1.0_f32, p.card_border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_width(card_inner_w);
                        ui.label(
                            RichText::new(l.t(
                                "Bảo mật & Dữ liệu hệ thống",
                                "Security & Vault Data",
                            ))
                            .size(15.5)
                            .strong()
                            .color(p.text_primary),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "{}: {}",
                                l.t("Thư mục dữ liệu", "Runtime directory"),
                                st.runtime_dir.display()
                            ))
                            .size(12.0)
                            .color(p.text_muted),
                        );
                        ui.add_space(6.0);

                        let hello_col = if self.hello_status.available {
                            p.chip_ok_text
                        } else {
                            p.chip_warn_text
                        };
                        ui.label(
                            RichText::new(format!(
                                "Windows Hello: {} ({})",
                                self.hello_status.reason, self.hello_status.status
                            ))
                            .size(12.0)
                            .color(hello_col),
                        );

                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            let pin_hex = if is_light { "#1d4ed8" } else { "#93c5fd" };
                            let pin_tex = self.icons.svg_icon(ctx, "pin", pin_hex, 14).cloned();
                            if ui
                                .add(
                                    make_icon_btn(
                                        pin_tex.as_ref(),
                                        14.0,
                                        RichText::new(l.t("Đổi mã PIN", "Change PIN"))
                                            .size(12.5)
                                            .color(p.text_primary),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                    .corner_radius(CornerRadius::same(9))
                                    .min_size(Vec2::new(128.0, 34.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.change_pin = ChangePinState {
                                    open: true,
                                    ..Default::default()
                                };
                            }

                            let lock_tex =
                                self.icons.svg_icon(ctx, "lock", "#ffffff", 14).cloned();
                            if ui
                                .add(
                                    make_icon_btn(
                                        lock_tex.as_ref(),
                                        14.0,
                                        RichText::new(l.t("Khóa ngay", "Lock Now"))
                                            .size(12.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(217, 119, 6))
                                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(245, 158, 11)))
                                    .corner_radius(CornerRadius::same(9))
                                    .min_size(Vec2::new(120.0, 34.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.controller.lock_vault(true);
                                self.lock_focus_done = false;
                            }
                        });
                    });

                ui.add_space(12.0);

                Frame::new()
                    .fill(p.card_bg)
                    .stroke(Stroke::new(1.0_f32, p.card_border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_width(card_inner_w);
                        ui.label(
                            RichText::new(l.t("Sao lưu dữ liệu Vault", "Vault Data Backup"))
                                .size(15.5)
                                .strong()
                                .color(p.text_primary),
                        );
                        ui.add_space(8.0);
                        ui.checkbox(
                            &mut self.backup_include_auth,
                            l.t(
                                "Bao gồm bản sao dữ liệu xác thực (auth_snapshot)",
                                "Include authentication snapshot (auth_snapshot)",
                            ),
                        );
                        ui.add_space(10.0);
                        let mut trigger_backup = false;
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t(
                                            "Chọn thư mục & Sao lưu ngay",
                                            "Choose Folder & Backup Now",
                                        ))
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                    )
                                    .fill(p.primary_bg)
                                    .stroke(Stroke::new(1.0_f32, p.primary_border))
                                    .corner_radius(CornerRadius::same(9))
                                    .min_size(Vec2::new(224.0, 34.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                trigger_backup = true;
                            }
                        });
                        if trigger_backup {
                            if let Some(dir) = rfd::FileDialog::new()
                                .set_title(l.t(
                                    "Chọn thư mục lưu bản sao lưu",
                                    "Select backup folder",
                                ))
                                .pick_folder()
                            {
                                let dir_str = dir.to_string_lossy().to_string();
                                match self
                                    .controller
                                    .run_backup(&dir_str, self.backup_include_auth)
                                {
                                    Ok(res) => self.alert.show_info(
                                        l.t("Sao lưu thành công", "Backup Complete"),
                                        format!(
                                            "{}:\n{}\nManifest: {}",
                                            l.t("Đã sao lưu dữ liệu vào", "Backup saved to"),
                                            res.backup_dir,
                                            res.manifest
                                        ),
                                    ),
                                    Err(e) => {
                                        self.alert.show_error(l.t("Lỗi sao lưu", "Backup Error"), e)
                                    }
                                }
                            }
                        }
                    });
            });
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: ThemePalette) {
        let l = self.lang;
        let card_inner_w = (ui.available_width() - 38.0).max(260.0);

        ScrollArea::vertical()
            .id_salt("settings_tab_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::new()
                    .fill(p.card_bg)
                    .stroke(Stroke::new(1.0_f32, p.card_border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_width(card_inner_w);
                        ui.label(
                            RichText::new(l.t("Giao diện & Ngôn ngữ", "Appearance & Language"))
                                .size(15.5)
                                .strong()
                                .color(p.text_primary),
                        );
                        ui.add_space(12.0);

                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                Vec2::new(155.0, 28.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(155.0);
                                    ui.label(
                                        RichText::new(l.t(
                                            "Ngôn ngữ / Language:",
                                            "Language / Ngôn ngữ:",
                                        ))
                                        .size(12.5)
                                        .color(p.text_muted),
                                    );
                                },
                            );
                            let mut chosen_lang = self.lang;
                            ComboBox::from_id_salt("lang_combo")
                                .width(200.0)
                                .selected_text(chosen_lang.label())
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut chosen_lang,
                                        Lang::Vi,
                                        Lang::Vi.label(),
                                    );
                                    ui.selectable_value(
                                        &mut chosen_lang,
                                        Lang::En,
                                        Lang::En.label(),
                                    );
                                });
                            if chosen_lang != self.lang {
                                self.set_lang(chosen_lang);
                            }
                        });

                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                Vec2::new(155.0, 28.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(155.0);
                                    ui.label(
                                        RichText::new(l.t("Chế độ hiển thị:", "Theme:"))
                                            .size(12.5)
                                            .color(p.text_muted),
                                    );
                                },
                            );
                            let mut chosen = self.theme;
                            ComboBox::from_id_salt("theme_mode_combo")
                                .width(200.0)
                                .selected_text(chosen.label(l))
                                .show_ui(ui, |ui| {
                                    for m in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::Blur] {
                                        ui.selectable_value(&mut chosen, m, m.label(l));
                                    }
                                });
                            if chosen != self.theme {
                                self.theme = chosen;
                                self.controller.save_theme(chosen.as_str());
                                apply_egui_visuals(ctx, chosen);
                            }

                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t(
                                            "Chọn ảnh nền Blur...",
                                            "Pick Blur Wallpaper...",
                                        ))
                                        .size(12.0)
                                        .color(p.text_primary),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                    .corner_radius(CornerRadius::same(9))
                                    .min_size(Vec2::new(158.0, 30.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                if let Some(img_path) = rfd::FileDialog::new()
                                    .set_title(l.t(
                                        "Chọn ảnh nền cho chế độ Blur",
                                        "Select Blur background image",
                                    ))
                                    .add_filter(
                                        l.t("Hình ảnh", "Images"),
                                        &["png", "jpg", "jpeg", "webp"],
                                    )
                                    .pick_file()
                                {
                                    let cfg = self.controller.runtime_dir.join("ui_blur_bg.txt");
                                    let _ = fs::write(cfg, img_path.to_string_lossy().as_bytes());
                                    self.icons.invalidate_blur_bg();
                                    self.set_toast(l.t(
                                        "Đã cập nhật ảnh nền Blur.",
                                        "Blur wallpaper updated.",
                                    ));
                                }
                            }
                        });

                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(l.t(
                                "Ảnh nền Blur: đặt tại assets/bg/blur_bg.jpg hoặc chọn ảnh tùy chỉnh.",
                                "Blur wallpaper: place at assets/bg/blur_bg.jpg or choose a custom image.",
                            ))
                            .size(11.5)
                            .color(p.text_muted),
                        );
                    });

                ui.add_space(12.0);

                Frame::new()
                    .fill(p.card_bg)
                    .stroke(Stroke::new(1.0_f32, p.card_border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_width(card_inner_w);
                        ui.label(
                            RichText::new(l.t("Khởi động cùng Windows", "Windows Startup"))
                                .size(15.5)
                                .strong()
                                .color(p.text_primary),
                        );
                        ui.add_space(8.0);
                        let mut enabled = self.win_startup_enabled;
                        if ui
                            .checkbox(
                                &mut enabled,
                                l.t("Khởi động cùng Windows", "Start with Windows"),
                            )
                            .on_hover_text(l.t(
                                "Tự động mở Multi Verse RS khi đăng nhập vào Windows",
                                "Launch Multi Verse RS automatically when signing in to Windows",
                            ))
                            .changed()
                        {
                            match self.controller.set_windows_startup_enabled(enabled, l) {
                                Ok(msg) => {
                                    self.win_startup_enabled = enabled;
                                    self.win_startup_status = msg;
                                }
                                Err(e) => {
                                    self.alert.show_error(
                                        l.t("Khởi động cùng Windows", "Windows Startup"),
                                        e,
                                    );
                                }
                            }
                        }
                        let mut hidden = self.start_hidden_enabled;
                        if ui
                            .checkbox(
                                &mut hidden,
                                l.t(
                                    "Khởi động ẩn cửa sổ chính vào khay hệ thống (System Tray)",
                                    "Start with main window hidden in System Tray",
                                ),
                            )
                            .on_hover_text(l.t(
                                "Tự động ẩn hẳn cửa sổ chính vào biểu tượng khay hệ thống khi mở Multi Verse RS",
                                "Automatically hide the main window to the System Tray on startup",
                            ))
                            .changed()
                        {
                            self.start_hidden_enabled = hidden;
                            self.controller.save_start_hidden(hidden);
                            if self.win_startup_enabled {
                                if let Ok(msg) = self.controller.set_windows_startup_enabled(true, l)
                                {
                                    self.win_startup_status = msg;
                                }
                            }
                            self.set_toast(if hidden {
                                l.t(
                                    "Đã bật khởi động ẩn vào khay hệ thống.",
                                    "Start hidden in System Tray enabled.",
                                )
                            } else {
                                l.t(
                                    "Đã tắt khởi động ẩn vào khay hệ thống.",
                                    "Start hidden in System Tray disabled.",
                                )
                            });
                        }
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(&self.win_startup_status)
                                .size(11.5)
                                .color(p.text_muted),
                        );
                    });

                ui.add_space(12.0);

                Frame::new()
                    .fill(p.card_bg)
                    .stroke(Stroke::new(1.0_f32, p.card_border))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_width(card_inner_w);
                        ui.label(
                            RichText::new(l.t("Cập nhật phần mềm", "Software Updates"))
                                .size(15.5)
                                .strong()
                                .color(p.text_primary),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "{}: {} v{}",
                                l.t("Phiên bản hiện tại", "Current version"),
                                APP_NAME,
                                APP_VERSION
                            ))
                            .size(12.0)
                            .color(p.text_muted),
                        );
                        if !self.update_status_msg.is_empty() {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(&self.update_status_msg)
                                    .size(12.0)
                                    .color(if self.update_available.is_some() {
                                        p.chip_ok_text
                                    } else {
                                        p.text_muted
                                    }),
                            );
                        }
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            let chk_lbl = if self.update_checking {
                                l.t("Đang kiểm tra...", "Checking...")
                            } else {
                                l.t("Kiểm tra cập nhật", "Check for Updates")
                            };
                            if ui
                                .add_enabled(
                                    !self.update_checking && !self.update_downloading,
                                    Button::new(
                                        RichText::new(chk_lbl).size(12.5).color(p.text_primary),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                    .corner_radius(CornerRadius::same(9))
                                    .min_size(Vec2::new(158.0, 33.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.start_update_check(true);
                            }

                            if let Some(info) = self.update_available.clone() {
                                let upd_lbl = if self.update_downloading {
                                    l.t("Đang tải .msi...", "Downloading .msi...")
                                } else {
                                    l.t("Cập nhật ngay", "Update Now")
                                };
                                if ui
                                    .add_enabled(
                                        !self.update_downloading,
                                        Button::new(
                                            RichText::new(upd_lbl)
                                                .size(12.5)
                                                .strong()
                                                .color(Color32::WHITE),
                                        )
                                        .fill(p.success_bg)
                                        .stroke(Stroke::new(1.0_f32, p.success_border))
                                        .corner_radius(CornerRadius::same(9))
                                        .min_size(Vec2::new(138.0, 33.0)),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    self.update_modal_open = true;
                                    let _ = info;
                                }
                            }

                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t(
                                            "Xem lại hướng dẫn",
                                            "Replay Quick Guide",
                                        ))
                                        .size(12.5)
                                        .color(p.btn_accent_text),
                                    )
                                    .fill(p.btn_accent_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_accent_border))
                                    .corner_radius(CornerRadius::same(9))
                                    .min_size(Vec2::new(148.0, 33.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.onboarding.start();
                                self.sync_tab_for_onboarding_step();
                            }
                        });
                    });

                let spacer = (ui.available_height() - 26.0).max(16.0);
                ui.add_space(spacer);
                ui.allocate_ui_with_layout(
                    Vec2::new(card_inner_w + 36.0, 22.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        ui.label(
                            RichText::new(l.t(
                                "Ý tưởng và beta bởi GymHome. Rust rewrite và maintained bởi ToànBB.",
                                "Concept & beta by GymHome. Rust rewrite & maintained by ToànBB.",
                            ))
                            .size(11.5)
                            .italics()
                            .color(p.text_muted),
                        );
                    },
                );
            });
    }

    fn render_modals(&mut self, ctx: &egui::Context, p: ThemePalette) {
        let l = self.lang;
        let esc_pressed = ctx.input(|i| i.key_pressed(egui::Key::Escape));

        // 1. Change PIN modal
        if self.change_pin.open {
            let mut close = esc_pressed;
            let mut save = false;
            show_centered_modal(
                ctx,
                "modal_change_pin",
                l.t("Đổi mã PIN", "Change PIN"),
                370.0,
                p,
                |ui| {
                    ui.label(
                        RichText::new(l.t("PIN hiện tại:", "Current PIN:"))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.change_pin.current_pin)
                            .password(true)
                            .desired_width((ui.available_width() - 22.0).max(160.0))
                            .margin(Margin::symmetric(10, 7))
                            .vertical_align(Align::Center),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(l.t("PIN mới (tối thiểu 4 ký tự):", "New PIN (min 4 chars):"))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.change_pin.new_pin)
                            .password(true)
                            .desired_width((ui.available_width() - 22.0).max(160.0))
                            .margin(Margin::symmetric(10, 7))
                            .vertical_align(Align::Center),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(l.t("Xác nhận PIN mới:", "Confirm new PIN:"))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.change_pin.confirm_pin)
                            .password(true)
                            .desired_width((ui.available_width() - 22.0).max(160.0))
                            .margin(Margin::symmetric(10, 7))
                            .vertical_align(Align::Center),
                    );
                    if !self.change_pin.error.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(&self.change_pin.error)
                                .size(12.0)
                                .color(p.btn_danger_text),
                        );
                    }
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Lưu PIN mới", "Save PIN"))
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(p.primary_bg)
                                    .min_size(Vec2::new(105.0, 32.0)),
                                )
                                .clicked()
                            {
                                save = true;
                            }
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Hủy", "Cancel")).color(p.btn_sec_text),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .min_size(Vec2::new(72.0, 32.0)),
                                )
                                .clicked()
                            {
                                close = true;
                            }
                        });
                    });
                },
            );
            if save {
                if self.change_pin.new_pin.trim() != self.change_pin.confirm_pin.trim() {
                    self.change_pin.error = l
                        .t("Mã PIN mới và xác nhận chưa khớp.", "New PIN and confirmation do not match.")
                        .into();
                } else if self.change_pin.new_pin.trim().chars().count() < 4 {
                    self.change_pin.error = l
                        .t("Mã PIN mới phải có ít nhất 4 ký tự.", "New PIN must be at least 4 characters.")
                        .into();
                } else {
                    match self
                        .controller
                        .change_pin(&self.change_pin.current_pin, &self.change_pin.new_pin)
                    {
                        Ok(_) => {
                            self.change_pin.open = false;
                            self.alert.show_info(
                                l.t("Đổi mã PIN", "Change PIN"),
                                l.t("Đã đổi mã PIN thành công.", "PIN changed successfully."),
                            );
                        }
                        Err(e) => self.change_pin.error = e,
                    }
                }
            }
            if close {
                self.change_pin.open = false;
            }
        }

        // 2. Forgot PIN modal
        if self.forgot_pin.open {
            let mut close = esc_pressed;
            let mut reset = false;
            show_centered_modal(
                ctx,
                "modal_forgot_pin",
                l.t("Khôi phục khi quên mã PIN", "Reset Forgotten PIN"),
                390.0,
                p,
                |ui| {
                    ui.label(
                        RichText::new(l.t(
                            "Nhập mã dự phòng khôi phục (12 ký tự, ví dụ XXXX-YYYY-ZZZZ) để đặt mã PIN mới.",
                            "Enter your 12-character recovery code (e.g. XXXX-YYYY-ZZZZ) to set a new PIN.",
                        ))
                        .size(12.0)
                        .color(p.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(l.t("Mã dự phòng:", "Recovery code:"))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.forgot_pin.recovery_code)
                            .hint_text("XXXX-YYYY-ZZZZ")
                            .desired_width((ui.available_width() - 22.0).max(160.0))
                            .margin(Margin::symmetric(10, 7))
                            .vertical_align(Align::Center),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(l.t("PIN mới (tối thiểu 4 ký tự):", "New PIN (min 4 chars):"))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.forgot_pin.new_pin)
                            .password(true)
                            .desired_width((ui.available_width() - 22.0).max(160.0))
                            .margin(Margin::symmetric(10, 7))
                            .vertical_align(Align::Center),
                    );
                    if !self.forgot_pin.error.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(&self.forgot_pin.error)
                                .size(12.0)
                                .color(p.btn_danger_text),
                        );
                    }
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Đặt lại PIN", "Reset PIN"))
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(p.primary_bg)
                                    .min_size(Vec2::new(100.0, 32.0)),
                                )
                                .clicked()
                            {
                                reset = true;
                            }
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Hủy", "Cancel")).color(p.btn_sec_text),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .min_size(Vec2::new(72.0, 32.0)),
                                )
                                .clicked()
                            {
                                close = true;
                            }
                        });
                    });
                },
            );
            if reset {
                match self
                    .controller
                    .reset_pin_with_recovery(&self.forgot_pin.recovery_code, &self.forgot_pin.new_pin)
                {
                    Ok(res) => {
                        self.forgot_pin.open = false;
                        let mut msg = l
                            .t("Đã đặt lại mã PIN mới và mở khóa.", "PIN reset and vault unlocked.")
                            .to_string();
                        if !res.recovery_code.is_empty() {
                            msg.push_str(&format!(
                                "\n\n{}:\n{}",
                                l.t("Mã dự phòng mới của bạn", "Your new recovery code"),
                                res.recovery_code
                            ));
                        }
                        self.alert
                            .show_info(l.t("Khôi phục mã PIN", "PIN Recovery"), msg);
                        self.on_unlocked_success();
                    }
                    Err(e) => self.forgot_pin.error = e,
                }
            }
            if close {
                self.forgot_pin.open = false;
            }
        }

        // 3. Rename App modal
        if self.rename_modal.open {
            let mut close = esc_pressed;
            let mut save = false;
            show_centered_modal(
                ctx,
                "modal_rename_app",
                l.t("Đổi tên hiển thị", "Rename Clone"),
                360.0,
                p,
                |ui| {
                    ui.label(
                        RichText::new(l.t("Tên hiển thị mới:", "New display name:"))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    let resp = ui.add(
                        TextEdit::singleline(&mut self.rename_modal.new_name)
                            .desired_width((ui.available_width() - 22.0).max(160.0))
                            .margin(Margin::symmetric(10, 7))
                            .vertical_align(Align::Center),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        save = true;
                    }
                    if !self.rename_modal.error.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(&self.rename_modal.error)
                                .size(12.0)
                                .color(p.btn_danger_text),
                        );
                    }
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Lưu tên", "Save"))
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(p.primary_bg)
                                    .min_size(Vec2::new(90.0, 32.0)),
                                )
                                .clicked()
                            {
                                save = true;
                            }
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Hủy", "Cancel")).color(p.btn_sec_text),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .min_size(Vec2::new(72.0, 32.0)),
                                )
                                .clicked()
                            {
                                close = true;
                            }
                        });
                    });
                },
            );
            if save {
                match self
                    .controller
                    .rename_vault_app(&self.rename_modal.app_id, &self.rename_modal.new_name)
                {
                    Ok(_) => {
                        self.rename_modal.open = false;
                        self.refresh_vault_apps();
                        self.set_toast(l.t(
                            "Đã đổi tên và tự động đồng bộ shortcut Desktop (nếu có).",
                            "Renamed and Desktop shortcut synced (if present).",
                        ));
                    }
                    Err(e) => self.rename_modal.error = e,
                }
            }
            if close {
                self.rename_modal.open = false;
            }
        }

        // 4. Per-Clone Lock Configuration modal (PIN / Windows Hello)
        if self.clone_lock_modal.open {
            let mut close = esc_pressed;
            let mut save = false;
            let title = format!(
                "{} — {}",
                l.t("Khóa bảo mật", "Clone Lock"),
                self.clone_lock_modal.app_name
            );
            show_centered_modal(ctx, "modal_clone_lock", &title, 445.0, p, |ui| {
                let hello_ok = self.clone_lock_modal.hello_status.available;
                Frame::new()
                    .fill(if hello_ok { p.chip_ok_bg } else { p.chip_warn_bg })
                    .stroke(Stroke::new(
                        1.0_f32,
                        if hello_ok {
                            p.chip_ok_border
                        } else {
                            p.chip_warn_border
                        },
                    ))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "Windows Hello: {}",
                                self.clone_lock_modal.hello_status.reason
                            ))
                            .size(11.5)
                            .color(if hello_ok {
                                p.chip_ok_text
                            } else {
                                p.chip_warn_text
                            }),
                        );
                    });

                ui.add_space(10.0);
                ui.label(
                    RichText::new(l.t(
                        "Chế độ xác thực khi mở từ shortcut ngoài Desktop:",
                        "Authentication when launching from Desktop shortcut:",
                    ))
                    .size(12.5)
                    .strong()
                    .color(p.text_primary),
                );
                ui.add_space(4.0);

                ui.radio_value(
                    &mut self.clone_lock_modal.mode,
                    AppLockMode::None,
                    l.t(
                        "Không khóa — Mở thẳng app clone ngay lập tức",
                        "No lock — Launch clone immediately",
                    ),
                );
                ui.radio_value(
                    &mut self.clone_lock_modal.mode,
                    AppLockMode::Pin,
                    l.t(
                        "Khóa mã PIN — Hiện popup nhập PIN khi mở shortcut",
                        "PIN lock — Show PIN popup on shortcut launch",
                    ),
                );
                ui.radio_value(
                    &mut self.clone_lock_modal.mode,
                    AppLockMode::WindowsHello,
                    l.t(
                        "Khóa Windows Hello — Hiện popup vân tay / khuôn mặt / PIN Windows",
                        "Windows Hello — Native fingerprint / face / Windows PIN prompt",
                    ),
                );

                if self.clone_lock_modal.mode != AppLockMode::None {
                    ui.add_space(8.0);
                    let pin_sec_title = if self.clone_lock_modal.mode == AppLockMode::WindowsHello {
                        l.t(
                            "Mã PIN dự phòng (khi Windows Hello không khả dụng):",
                            "Fallback PIN (used if Windows Hello is unavailable):",
                        )
                    } else {
                        l.t("Thiết lập mã PIN:", "PIN configuration:")
                    };
                    ui.label(RichText::new(pin_sec_title).size(12.0).color(p.text_muted));
                    ui.checkbox(
                        &mut self.clone_lock_modal.use_vault_pin,
                        l.t(
                            "Dùng chung mã PIN chính của Multi Verse RS",
                            "Use main Multi Verse RS Vault PIN",
                        ),
                    );

                    if !self.clone_lock_modal.use_vault_pin {
                        ui.add_space(4.0);
                        let hint = if self.clone_lock_modal.has_existing_custom_pin {
                            l.t(
                                "Để trống để giữ nguyên PIN cũ (hoặc nhập PIN mới >= 4 ký tự)",
                                "Leave blank to keep existing PIN (or enter new >= 4 chars)",
                            )
                        } else {
                            l.t(
                                "Nhập mã PIN riêng cho clone này (tối thiểu 4 ký tự)",
                                "Enter custom PIN for this clone (min 4 characters)",
                            )
                        };
                        ui.add(
                            TextEdit::singleline(&mut self.clone_lock_modal.custom_pin)
                                .password(true)
                                .hint_text(hint)
                                .desired_width((ui.available_width() - 22.0).max(160.0))
                                .margin(Margin::symmetric(10, 7))
                                .vertical_align(Align::Center),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            TextEdit::singleline(&mut self.clone_lock_modal.confirm_pin)
                                .password(true)
                                .hint_text(l.t(
                                    "Nhập lại mã PIN riêng để xác nhận",
                                    "Confirm custom PIN",
                                ))
                                .desired_width((ui.available_width() - 22.0).max(160.0))
                                .margin(Margin::symmetric(10, 7))
                                .vertical_align(Align::Center),
                        );
                    }

                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.clone_lock_modal.require_in_app,
                        l.t(
                            "Cũng yêu cầu xác thực khi bấm 'Mở' bên trong Multi Verse RS",
                            "Also require authentication when clicking 'Open' inside Multi Verse RS",
                        ),
                    );
                }

                if !self.clone_lock_modal.error.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(&self.clone_lock_modal.error)
                            .size(12.0)
                            .color(p.btn_danger_text),
                    );
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(l.t("Lưu thiết lập", "Save Settings"))
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(p.primary_bg)
                                .min_size(Vec2::new(112.0, 32.0)),
                            )
                            .clicked()
                        {
                            save = true;
                        }
                        if ui
                            .add(
                                Button::new(RichText::new(l.t("Hủy", "Cancel")).color(p.btn_sec_text))
                                    .fill(p.btn_sec_bg)
                                    .min_size(Vec2::new(72.0, 32.0)),
                            )
                            .clicked()
                        {
                            close = true;
                        }
                    });
                });
            });

            if save {
                let st = &mut self.clone_lock_modal;
                let custom_pin_trimmed = st.custom_pin.trim().to_string();
                let confirm_trimmed = st.confirm_pin.trim().to_string();
                if st.mode != AppLockMode::None
                    && !st.use_vault_pin
                    && !custom_pin_trimmed.is_empty()
                    && custom_pin_trimmed != confirm_trimmed
                {
                    st.error = l
                        .t(
                            "Mã PIN riêng và xác nhận chưa khớp.",
                            "Custom PIN and confirmation do not match.",
                        )
                        .into();
                    return;
                }
                let pin_arg = if custom_pin_trimmed.is_empty() {
                    None
                } else {
                    Some(custom_pin_trimmed.as_str())
                };
                match self.controller.set_app_lock_config(
                    &st.app_id,
                    st.mode,
                    pin_arg,
                    st.use_vault_pin,
                    st.require_in_app,
                ) {
                    Ok(_) => {
                        let mode_lbl = st.mode.label(l);
                        let app_n = st.app_name.clone();
                        st.open = false;
                        self.refresh_vault_apps();
                        self.set_toast(format!(
                            "{} '{}' ({})",
                            l.t("Đã lưu khóa", "Saved lock"),
                            mode_lbl,
                            app_n
                        ));
                    }
                    Err(e) => st.error = e,
                }
            }
            if close {
                self.clone_lock_modal.open = false;
            }
        }

        // 5. In-app unlock modal
        if self.in_app_unlock.open {
            let mut close = esc_pressed;
            let mut verify = false;
            let mut retry_hello = false;
            let title = format!("{} {}", l.t("Mở khóa", "Unlock"), self.in_app_unlock.app_name);
            show_centered_modal(ctx, "modal_in_app_unlock", &title, 370.0, p, |ui| {
                ui.label(
                    RichText::new(&self.in_app_unlock.note)
                        .size(12.0)
                        .color(p.text_muted),
                );
                ui.add_space(8.0);
                let resp = ui.add(
                    TextEdit::singleline(&mut self.in_app_unlock.pin_input)
                        .password(true)
                        .hint_text(l.t("Nhập mã PIN...", "Enter PIN..."))
                        .desired_width(ui.available_width())
                        .margin(Margin::symmetric(10, 7))
                        .vertical_align(Align::Center),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    verify = true;
                }
                if !self.in_app_unlock.error.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(&self.in_app_unlock.error)
                            .size(12.0)
                            .color(p.btn_danger_text),
                    );
                }
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if self.in_app_unlock.allow_retry_hello
                        && ui
                            .add(
                                Button::new(
                                    RichText::new(l.t("Thử Windows Hello", "Try Windows Hello"))
                                        .color(p.chip_warn_text),
                                )
                                .fill(p.chip_warn_bg)
                                .min_size(Vec2::new(126.0, 32.0)),
                            )
                            .clicked()
                    {
                        retry_hello = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(l.t("Mở khóa", "Unlock"))
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(p.success_bg)
                                .min_size(Vec2::new(88.0, 32.0)),
                            )
                            .clicked()
                        {
                            verify = true;
                        }
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(l.t("Hủy", "Cancel")).color(p.btn_sec_text),
                                )
                                .fill(p.btn_sec_bg)
                                .min_size(Vec2::new(68.0, 32.0)),
                            )
                            .clicked()
                        {
                            close = true;
                        }
                    });
                });
            });

            if retry_hello {
                let res = WindowsHelloAuthenticator::request_windows_hello_verification(
                    &format!(
                        "{} {}",
                        l.t("Xác thực để mở", "Authenticate to open"),
                        self.in_app_unlock.app_name
                    ),
                    l,
                );
                if res.verified {
                    let aid = self.in_app_unlock.app_id.clone();
                    self.in_app_unlock.open = false;
                    self.execute_launch_clone(&aid);
                } else {
                    self.in_app_unlock.error = res.message;
                }
            } else if verify {
                if self
                    .controller
                    .verify_app_pin(&self.in_app_unlock.app_id, &self.in_app_unlock.pin_input)
                {
                    let aid = self.in_app_unlock.app_id.clone();
                    self.in_app_unlock.open = false;
                    self.execute_launch_clone(&aid);
                } else {
                    self.in_app_unlock.error = l.t("Mã PIN không chính xác.", "Incorrect PIN.").into();
                    self.in_app_unlock.pin_input.clear();
                }
            }
            if close {
                self.in_app_unlock.open = false;
            }
        }

        // 6. Confirm remove app modal
        if self.remove_confirm.open {
            let mut close = esc_pressed;
            let mut confirm = false;
            show_centered_modal(
                ctx,
                "modal_remove_app",
                l.t("Xác nhận gỡ phần mềm", "Confirm Removal"),
                390.0,
                p,
                |ui| {
                    ui.label(
                        RichText::new(if l == Lang::Vi {
                            format!(
                                "Bạn có chắc muốn gỡ '{}' khỏi danh sách?\n(Shortcut Desktop và khóa riêng cũng sẽ được xóa tự động.)",
                                self.remove_confirm.app_name
                            )
                        } else {
                            format!(
                                "Remove '{}' from the list?\n(Its Desktop shortcut and clone lock will also be removed.)",
                                self.remove_confirm.app_name
                            )
                        })
                        .size(12.5)
                        .color(p.text_primary),
                    );
                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.remove_confirm.delete_profile,
                        l.t(
                            "Xóa luôn thư mục dữ liệu hồ sơ (profile) của bản clone này",
                            "Also delete this clone's isolated profile data folder",
                        ),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Gỡ bỏ", "Remove"))
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(220, 38, 38))
                                    .min_size(Vec2::new(84.0, 32.0)),
                                )
                                .clicked()
                            {
                                confirm = true;
                            }
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Hủy", "Cancel")).color(p.btn_sec_text),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .min_size(Vec2::new(72.0, 32.0)),
                                )
                                .clicked()
                            {
                                close = true;
                            }
                        });
                    });
                },
            );
            if confirm {
                let aid = self.remove_confirm.app_id.clone();
                let del_prof = self.remove_confirm.delete_profile;
                self.remove_confirm.open = false;
                if let Err(e) = self.controller.remove_vault_app(&aid, del_prof) {
                    self.alert.show_error(l.t("Gỡ phần mềm", "Remove Clone"), e);
                } else {
                    self.refresh_vault_apps();
                    self.set_toast(l.t(
                        "Đã gỡ phần mềm và dọn shortcut Desktop.",
                        "Clone removed and Desktop shortcut cleaned up.",
                    ));
                }
            }
            if close {
                self.remove_confirm.open = false;
            }
        }

        // 7. Auto-Update confirmation modal
        if self.update_modal_open {
            if let Some(info) = self.update_available.clone() {
                let mut close = esc_pressed && !self.update_downloading;
                let mut start_dl = false;
                let title = format!("{} {}", l.t("Cập nhật mới", "New Update"), info.tag);
                show_centered_modal(ctx, "modal_auto_update", &title, 440.0, p, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "v{}  →  {}  ({} — {:.2} MB)",
                            APP_VERSION,
                            info.tag,
                            info.msi_name,
                            info.size_bytes as f64 / (1024.0 * 1024.0)
                        ))
                        .size(12.5)
                        .strong()
                        .color(p.chip_ok_text),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(l.t(
                            "App sẽ tải file cài đặt .msi từ GitHub Releases, tự chạy trình nâng cấp và đóng app hiện tại. Dữ liệu clone & PIN của bạn được giữ nguyên.",
                            "The app will download the .msi installer from GitHub Releases, start the upgrade, and close itself. Your clones & PIN data remain untouched.",
                        ))
                        .size(12.0)
                        .color(p.text_muted),
                    );

                    if !info.notes.trim().is_empty() {
                        ui.add_space(8.0);
                        Frame::new()
                            .fill(p.input_bg)
                            .stroke(Stroke::new(1.0_f32, p.input_border))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("update_notes_scroll")
                                    .max_height(110.0)
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(
                                            RichText::new(info.notes.trim())
                                                .size(11.5)
                                                .color(p.text_primary),
                                        );
                                    });
                            });
                    }

                    if self.update_downloading {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(l.t(
                                "Đang tải bộ cài .msi, vui lòng chờ...",
                                "Downloading .msi installer, please wait...",
                            ))
                            .size(12.0)
                            .color(p.btn_accent_text),
                        );
                    }

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    !self.update_downloading,
                                    Button::new(
                                        RichText::new(l.t("Tải & Cài đặt (.msi)", "Download & Install"))
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(p.success_bg)
                                    .min_size(Vec2::new(150.0, 32.0)),
                                )
                                .clicked()
                            {
                                start_dl = true;
                            }
                            if ui
                                .add_enabled(
                                    !self.update_downloading,
                                    Button::new(
                                        RichText::new(l.t("Để sau", "Later")).color(p.btn_sec_text),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .min_size(Vec2::new(76.0, 32.0)),
                                )
                                .clicked()
                            {
                                close = true;
                            }
                        });
                    });
                });

                if start_dl {
                    self.start_update_download(info);
                }
                if close {
                    self.update_modal_open = false;
                }
            } else {
                self.update_modal_open = false;
            }
        }

        // 7b. First-time Onboarding Guide (shown after unlock, and after Recovery Code alert closes)
        if self.onboarding.open && !self.alert.open && self.controller.is_unlocked() {
            let step = self.onboarding.step.min(OnboardingGuideState::TOTAL_STEPS - 1);
            let is_last = step + 1 >= OnboardingGuideState::TOTAL_STEPS;
            let (left_key, right_key, enter_key) = ctx.input(|i| {
                (
                    i.key_pressed(egui::Key::ArrowLeft),
                    i.key_pressed(egui::Key::ArrowRight),
                    i.key_pressed(egui::Key::Enter),
                )
            });

            let mut finish_now = esc_pressed;
            let mut next_step: Option<usize> = None;
            if left_key && step > 0 {
                next_step = Some(step - 1);
            } else if right_key || enter_key {
                if is_last {
                    finish_now = true;
                } else {
                    next_step = Some(step + 1);
                }
            }

            let (step_title, step_subtitle, bullets): (&str, &str, &[&str]) = match step {
                0 => (
                    l.t("Chào mừng đến với Multi Verse RS", "Welcome to Multi Verse RS"),
                    l.t(
                        "Chạy nhiều tài khoản song song của cùng một phần mềm Windows với dữ liệu cô lập hoàn toàn.",
                        "Run multiple independent accounts of the same Windows app with fully isolated profiles.",
                    ),
                    if matches!(l, Lang::Vi) {
                        &[
                            "Mỗi bản clone có thư mục AppData, LocalAppData và Temp riêng — không đụng dữ liệu với bản gốc.",
                            "Hỗ trợ đặc biệt cho Zalo PC (tự cô lập tiến trình chụp màn hình ZaloCap để không bị xoay chuột loading).",
                            "Bấm nút VI / EN trên thanh tiêu đề bất cứ lúc nào để chuyển đổi ngôn ngữ.",
                        ]
                    } else {
                        &[
                            "Each clone gets its own AppData, LocalAppData, and Temp folders — completely isolated from the original app.",
                            "Built-in Zalo PC compatibility (isolates ZaloCap helper so secondary Zalo instances never loop).",
                            "Click the VI / EN button in the title bar anytime to switch languages.",
                        ]
                    },
                ),
                1 => (
                    l.t("Thêm & mở ứng dụng Clone", "Add & Launch Clone Apps"),
                    l.t(
                        "Tạo bản sao độc lập chỉ trong vài giây ngay tại tab Ứng dụng.",
                        "Create isolated app clones in seconds from the Apps tab.",
                    ),
                    if matches!(l, Lang::Vi) {
                        &[
                            "Chọn nhanh phần mềm từ danh sách đã cài trên máy, hoặc bấm chọn trực tiếp tệp .exe / bộ cài.",
                            "Đặt tên dễ phân biệt (vd: Zalo Công việc, Zalo Phụ) rồi bấm Thêm và bấm Mở để khởi chạy.",
                            "Dùng nút Tạo Shortcut Desktop để mở thẳng clone từ màn hình chính mà không cần mở cửa sổ này.",
                        ]
                    } else {
                        &[
                            "Pick an app from the installed apps scanner, or browse directly for any .exe / installer.",
                            "Give each clone a distinct name (e.g., Work Zalo, Personal Zalo), add it, and click Launch.",
                            "Create a Desktop Shortcut to open a clone directly without opening the main window.",
                        ]
                    },
                ),
                2 => (
                    l.t("Khóa riêng từng Clone & Bảo mật Vault", "Per-Clone Lock & Vault Security"),
                    l.t(
                        "Bảo vệ từng tài khoản phụ bằng mã PIN hoặc Windows Hello.",
                        "Protect individual clones with a PIN or native Windows Hello.",
                    ),
                    if matches!(l, Lang::Vi) {
                        &[
                            "Bấm nút Khóa trên từng thẻ ứng dụng để bật khóa bằng PIN riêng, PIN Vault hoặc vân tay / khuôn mặt Windows Hello.",
                            "Trong tab Bảo mật, bạn có thể đổi mã PIN chính và lưu mã dự phòng (Recovery Code) phòng khi quên PIN.",
                            "Hỗ trợ mã hóa tệp tin nhạy cảm và sao lưu dữ liệu Vault an toàn.",
                        ]
                    } else {
                        &[
                            "Click the Lock button on any clone card to require a custom PIN, Vault PIN, or Windows Hello.",
                            "In the Security tab, change your master PIN and manage your Recovery Code.",
                            "Encrypt sensitive files and back up your Vault data safely.",
                        ]
                    },
                ),
                _ => (
                    l.t("Giao diện, Khởi động & Cập nhật", "Appearance, Startup & Updates"),
                    l.t(
                        "Tùy biến trải nghiệm theo thói quen sử dụng của bạn trong tab Cài đặt.",
                        "Tailor the app to your workflow from the Settings tab.",
                    ),
                    if matches!(l, Lang::Vi) {
                        &[
                            "Chọn 3 giao diện Sáng, Tối hoặc Blur Glass (hỗ trợ chọn ảnh nền tùy chỉnh).",
                            "Bật Khởi động cùng Windows và Khởi động ẩn để các clone tự sẵn sàng khi bật máy.",
                            "Bạn có thể mở lại hướng dẫn này bất cứ lúc nào qua nút ? trên thanh tiêu đề hoặc trong Cài đặt.",
                        ]
                    } else {
                        &[
                            "Switch between Light, Dark, and Blur Glass themes (with custom wallpaper support).",
                            "Enable Start with Windows and Start minimized so your clones are ready right on boot.",
                            "Re-open this guide anytime using the ? button in the title bar or from Settings.",
                        ]
                    },
                ),
            };

            let modal_title = format!(
                "{} ({}/{})",
                l.t("Hướng dẫn nhanh", "Quick Start Guide"),
                step + 1,
                OnboardingGuideState::TOTAL_STEPS
            );
            show_centered_modal(ctx, "modal_onboarding_guide", &modal_title, 480.0, p, |ui| {
                // Clickable step indicator bar
                ui.horizontal(|ui| {
                    for idx in 0..OnboardingGuideState::TOTAL_STEPS {
                        let active = idx == step;
                        let done = idx < step;
                        let (fill, border, txt_col) = if active {
                            (p.primary_bg, p.primary_border, Color32::WHITE)
                        } else if done {
                            (p.chip_ok_bg, p.chip_ok_border, p.chip_ok_text)
                        } else {
                            (p.btn_sec_bg, p.btn_sec_border, p.text_muted)
                        };
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(format!("{}", idx + 1))
                                        .size(11.5)
                                        .strong()
                                        .color(txt_col),
                                )
                                .fill(fill)
                                .stroke(Stroke::new(1.0_f32, border))
                                .corner_radius(CornerRadius::same(12))
                                .min_size(Vec2::new(26.0, 24.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            next_step = Some(idx);
                        }
                    }
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(step_title)
                            .size(14.5)
                            .strong()
                            .color(p.text_primary),
                    );
                });

                ui.add_space(8.0);
                ui.label(
                    RichText::new(step_subtitle)
                        .size(12.5)
                        .color(p.text_muted),
                );
                ui.add_space(10.0);

                Frame::new()
                    .fill(p.input_bg)
                    .stroke(Stroke::new(1.0_f32, p.input_border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for (i, line) in bullets.iter().enumerate() {
                            if i > 0 {
                                ui.add_space(7.0);
                            }
                            ui.horizontal_top(|ui| {
                                ui.label(
                                    RichText::new("•")
                                        .size(13.0)
                                        .strong()
                                        .color(p.btn_accent_text),
                                );
                                ui.label(
                                    RichText::new(*line)
                                        .size(12.2)
                                        .color(p.text_primary),
                                );
                            });
                        }
                    });

                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            Button::new(
                                RichText::new(l.t("Bỏ qua", "Skip"))
                                    .size(12.0)
                                    .color(p.text_muted),
                            )
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::NONE)
                            .min_size(Vec2::new(62.0, 32.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        finish_now = true;
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let primary_lbl = if is_last {
                            l.t("Bắt đầu dùng", "Get Started")
                        } else {
                            l.t("Tiếp theo →", "Next →")
                        };
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(primary_lbl)
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(if is_last { p.success_bg } else { p.primary_bg })
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if is_last {
                                        p.success_border
                                    } else {
                                        p.primary_border
                                    },
                                ))
                                .corner_radius(CornerRadius::same(8))
                                .min_size(Vec2::new(112.0, 32.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            if is_last {
                                finish_now = true;
                            } else {
                                next_step = Some(step + 1);
                            }
                        }

                        if step > 0 {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("← Quay lại", "← Back"))
                                            .size(12.0)
                                            .color(p.btn_sec_text),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(92.0, 32.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                next_step = Some(step - 1);
                            }
                        }
                    });
                });
            });

            if finish_now {
                self.finish_onboarding();
            } else if let Some(target_step) = next_step {
                self.onboarding.step = target_step.min(OnboardingGuideState::TOTAL_STEPS - 1);
                self.sync_tab_for_onboarding_step();
            }
        }

        // 8. Generic Info / Error Alert modal
        if self.alert.open {
            let mut close = esc_pressed;
            let title = self.alert.title.clone();
            show_centered_modal(ctx, "modal_alert", &title, 400.0, p, |ui| {
                ui.label(
                    RichText::new(&self.alert.message)
                        .size(12.5)
                        .color(if self.alert.is_error {
                            p.btn_danger_text
                        } else {
                            p.text_primary
                        }),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(l.t("Đóng", "Close"))
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(p.primary_bg)
                                .min_size(Vec2::new(82.0, 32.0)),
                            )
                            .clicked()
                        {
                            close = true;
                        }
                    });
                });
            });
            if close {
                self.alert.open = false;
            }
        }
    }
}

impl eframe::App for MultiVerseApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut pending_tray_action: Option<TrayEvent> = None;
        while let Some(ev) = self.tray.try_recv() {
            if ev == TrayEvent::Quit {
                pending_tray_action = Some(TrayEvent::Quit);
                break;
            }
            pending_tray_action = Some(ev);
        }
        if let Some(ev) = pending_tray_action {
            match ev {
                TrayEvent::Show => {
                    self.start_minimized_stage = 0;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayEvent::Hide => {
                    self.start_minimized_stage = 0;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                    self.tray.hide_main_window(&self.window_title);
                }
                TrayEvent::Quit => {
                    self.start_minimized_stage = 0;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        // eframe keeps the native window hidden until `post_rendering` after frame 0,
        // where it calls `window.set_visible(true)`. Wait until after frame 0 before
        // hiding completely to the System Tray (`Visible(false)` + `SW_HIDE`).
        match self.start_minimized_stage {
            1 => {
                self.start_minimized_stage = 2;
                ctx.request_repaint();
            }
            2 => {
                self.start_minimized_stage = 3;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.tray.hide_main_window(&self.window_title);
                ctx.request_repaint_after(std::time::Duration::from_millis(60));
            }
            3 => {
                self.start_minimized_stage = 0;
                if self.tray.is_main_window_visible(&self.window_title) == Some(true) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                    self.tray.hide_main_window(&self.window_title);
                }
            }
            _ => {}
        }
        self.poll_background_tasks(ctx);
        if self.scanning_installed
            || self.update_checking
            || self.update_downloading
            || self.hello_unlocking
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        let p = ThemePalette::for_mode(self.theme);
        let screen = ctx.screen_rect();
        let bg_painter = ctx.layer_painter(egui::LayerId::background());
        if self.theme == ThemeMode::Blur {
            if let Some(bg_tex) = self.icons.blur_background(ctx) {
                bg_painter.image(
                    bg_tex.id(),
                    screen,
                    Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                    Color32::WHITE,
                );
                bg_painter.rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(10, 16, 30, 82));
            } else {
                bg_painter.rect_filled(screen, 0.0, p.window_bg);
            }
        } else {
            bg_painter.rect_filled(screen, 0.0, p.window_bg);
        }

        self.render_custom_title_bar(ctx, p);

        if !self.controller.is_unlocked() {
            self.render_lock_screen(ctx, p);
        } else {
            self.render_sidebar(ctx, p);
            egui::CentralPanel::default()
                .frame(Frame::new().fill(Color32::TRANSPARENT).inner_margin(Margin {
                    left: 8,
                    right: 14,
                    top: 8,
                    bottom: 12,
                }))
                .show(ctx, |ui| match self.active_tab {
                    MainTab::Apps => self.render_apps_tab(ui, ctx, p),
                    MainTab::Security => self.render_security_tab(ui, ctx, p),
                    MainTab::Settings => self.render_settings_tab(ui, ctx, p),
                });
        }

        if let Some((msg, t0)) = self.status_toast.clone() {
            if t0.elapsed() < std::time::Duration::from_millis(3500) {
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
                egui::Area::new(egui::Id::new("status_toast"))
                    .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -14.0))
                    .order(egui::Order::Tooltip)
                    .show(ctx, |ui| {
                        Frame::new()
                            .fill(p.card_bg)
                            .stroke(Stroke::new(1.0_f32, p.primary_border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.label(RichText::new(msg).size(12.0).color(p.text_primary));
                            });
                    });
            } else {
                self.status_toast = None;
            }
        }

        self.render_modals(ctx, p);
    }
}

fn make_icon_btn<'a>(
    tex: Option<&'a egui::TextureHandle>,
    icon_size: f32,
    text: RichText,
) -> Button<'a> {
    if let Some(t) = tex {
        Button::image_and_text(
            egui::Image::new(t).fit_to_exact_size(Vec2::splat(icon_size)),
            text,
        )
    } else {
        Button::new(text)
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn elide_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 8 {
        return s.to_string();
    }
    let head = (max_chars - 1) / 2;
    let tail = max_chars - 1 - head;
    let mut out = String::with_capacity(max_chars + 2);
    out.extend(&chars[..head]);
    out.push('…');
    out.extend(&chars[chars.len() - tail..]);
    out
}
