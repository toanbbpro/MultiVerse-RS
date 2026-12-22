use crate::auth::{AppLockMode, AppLockSummary, WindowsHelloAuthenticator, WindowsHelloStatus};
use crate::i18n::Lang;
use crate::ui::theme::{apply_egui_visuals, install_vietnamese_fonts, ThemeMode, ThemePalette};
use crate::vault::exe_icon::{extract_exe_icon_rgba, load_image_as_rgba};
use crate::APP_NAME;
use eframe::egui;
use egui::{
    Align, Align2, Button, Color32, ColorImage, CornerRadius, Frame, Layout, Margin, RichText,
    Stroke, TextEdit, TextureHandle, TextureOptions, Vec2,
};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Debug, Default)]
pub struct ChangePinState {
    pub open: bool,
    pub current_pin: String,
    pub new_pin: String,
    pub confirm_pin: String,
    pub error: String,
}

#[derive(Debug, Default)]
pub struct ForgotPinState {
    pub open: bool,
    pub recovery_code: String,
    pub new_pin: String,
    pub error: String,
}

#[derive(Debug, Default)]
pub struct RenameAppState {
    pub open: bool,
    pub app_id: String,
    pub new_name: String,
    pub error: String,
}

#[derive(Debug)]
pub struct CloneLockDialogState {
    pub open: bool,
    pub app_id: String,
    pub app_name: String,
    pub mode: AppLockMode,
    pub use_vault_pin: bool,
    pub has_existing_custom_pin: bool,
    pub custom_pin: String,
    pub confirm_pin: String,
    pub require_in_app: bool,
    pub hello_status: WindowsHelloStatus,
    pub error: String,
}

impl Default for CloneLockDialogState {
    fn default() -> Self {
        Self {
            open: false,
            app_id: String::new(),
            app_name: String::new(),
            mode: AppLockMode::None,
            use_vault_pin: true,
            has_existing_custom_pin: false,
            custom_pin: String::new(),
            confirm_pin: String::new(),
            require_in_app: false,
            hello_status: WindowsHelloStatus {
                available: false,
                status: String::new(),
                reason: String::new(),
            },
            error: String::new(),
        }
    }
}

impl CloneLockDialogState {
    pub fn open_for(
        &mut self,
        app_id: String,
        app_name: String,
        summary: AppLockSummary,
        hello_status: WindowsHelloStatus,
    ) {
        self.open = true;
        self.app_id = app_id;
        self.app_name = app_name;
        self.mode = summary.mode;
        self.use_vault_pin = summary.use_vault_pin;
        self.has_existing_custom_pin = summary.has_custom_pin;
        self.custom_pin.clear();
        self.confirm_pin.clear();
        self.require_in_app = summary.require_in_app;
        self.hello_status = hello_status;
        self.error.clear();
    }
}

#[derive(Debug, Default)]
pub struct InAppUnlockState {
    pub open: bool,
    pub app_id: String,
    pub app_name: String,
    pub pin_input: String,
    pub note: String,
    pub error: String,
    pub allow_retry_hello: bool,
}

#[derive(Debug, Default)]
pub struct RemoveAppConfirmState {
    pub open: bool,
    pub app_id: String,
    pub app_name: String,
    pub delete_profile: bool,
}

#[derive(Debug, Default)]
pub struct OnboardingGuideState {
    pub open: bool,
    pub step: usize,
}

impl OnboardingGuideState {
    pub const TOTAL_STEPS: usize = 4;

    pub fn start(&mut self) {
        self.open = true;
        self.step = 0;
    }
}

#[derive(Debug, Default)]
pub struct AlertDialogState {
    pub open: bool,
    pub title: String,
    pub message: String,
    pub is_error: bool,
}

impl AlertDialogState {
    pub fn show_info(&mut self, title: impl Into<String>, message: impl Into<String>) {
        self.open = true;
        self.title = title.into();
        self.message = message.into();
        self.is_error = false;
    }

    pub fn show_error(&mut self, title: impl Into<String>, message: impl Into<String>) {
        self.open = true;
        self.title = title.into();
        self.message = message.into();
        self.is_error = true;
    }
}

/// Standalone compact themed PIN popup launched ONLY when double-clicking a locked Desktop shortcut.
#[allow(clippy::too_many_arguments)]
pub fn run_shortcut_pin_prompt(
    auth: WindowsHelloAuthenticator,
    app_id: String,
    app_name: String,
    exe_path: String,
    custom_icon_path: String,
    theme_mode: ThemeMode,
    lang: Lang,
    fallback_note: Option<String>,
    allow_windows_hello_retry: bool,
) -> bool {
    let verified_flag = Arc::new(Mutex::new(false));
    let verified_clone = Arc::clone(&verified_flag);

    let icon_rgba = if !custom_icon_path.trim().is_empty() {
        load_image_as_rgba(Path::new(custom_icon_path.trim()), 64)
    } else {
        None
    }
    .or_else(|| {
        if !exe_path.trim().is_empty() {
            extract_exe_icon_rgba(Path::new(exe_path.trim()), 64)
        } else {
            None
        }
    });

    let win_title = format!("{} — {}", lang.t("Mở khóa", "Unlock"), app_name);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(win_title.clone())
        .with_inner_size([420.0, 276.0])
        .with_resizable(false)
        .with_decorations(false)
        .with_always_on_top();

    if let Some((w, h, ref rgba)) = icon_rgba {
        viewport = viewport.with_icon(Arc::new(egui::IconData {
            rgba: rgba.clone(),
            width: w,
            height: h,
        }));
    }

    let options = eframe::NativeOptions {
        viewport,
        centered: true,
        ..Default::default()
    };

    struct ShortcutPinApp {
        auth: WindowsHelloAuthenticator,
        app_id: String,
        app_name: String,
        theme: ThemeMode,
        lang: Lang,
        fallback_note: Option<String>,
        allow_hello_retry: bool,
        pin: String,
        error: String,
        icon_rgba: Option<(u32, u32, Vec<u8>)>,
        icon_tex: Option<TextureHandle>,
        focused_once: bool,
        verified_out: Arc<Mutex<bool>>,
    }

    impl eframe::App for ShortcutPinApp {
        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            let p = ThemePalette::for_mode(self.theme);
            let l = self.lang;

            if self.icon_tex.is_none() {
                if let Some((w, h, ref rgba)) = self.icon_rgba {
                    let img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba);
                    self.icon_tex =
                        Some(ctx.load_texture("shortcut_unlock_icon", img, TextureOptions::LINEAR));
                }
            }

            let panel_frame = Frame::new()
                .fill(p.card_bg)
                .stroke(Stroke::new(1.2_f32, p.card_border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(18));

            egui::CentralPanel::default()
                .frame(panel_frame)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let drag_w = (ui.available_width() - 36.0).max(160.0);
                        let (drag_rect, drag_resp) =
                            ui.allocate_exact_size(Vec2::new(drag_w, 26.0), egui::Sense::drag());
                        if drag_resp.drag_started() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }
                        ui.painter().text(
                            egui::pos2(drag_rect.left(), drag_rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            format!(
                                "{} — {}",
                                APP_NAME.to_uppercase(),
                                l.t("XÁC THỰC CLONE", "CLONE AUTH")
                            ),
                            egui::FontId::proportional(11.5),
                            p.text_muted,
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(RichText::new("✕").color(p.text_primary).size(12.5))
                                        .fill(p.btn_sec_bg)
                                        .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                        .corner_radius(CornerRadius::same(7))
                                        .min_size(Vec2::new(26.0, 26.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        });
                    });

                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        Frame::new()
                            .fill(p.icon_box_bg)
                            .stroke(Stroke::new(1.0_f32, p.icon_box_border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(5))
                            .show(ui, |ui| {
                                if let Some(ref tex) = self.icon_tex {
                                    ui.add(
                                        egui::Image::new(tex).fit_to_exact_size(Vec2::splat(32.0)),
                                    );
                                } else {
                                    ui.allocate_exact_size(Vec2::splat(32.0), egui::Sense::hover());
                                }
                            });
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} {}",
                                    l.t("Mở khóa", "Unlock"),
                                    self.app_name
                                ))
                                .size(16.0)
                                .strong()
                                .color(p.text_primary),
                            );
                            let default_sub = l.t(
                                "Ứng dụng này được bảo vệ bằng mã PIN riêng.",
                                "This clone is protected with a PIN lock.",
                            );
                            let sub = self.fallback_note.as_deref().unwrap_or(default_sub);
                            ui.label(RichText::new(sub).size(11.5).color(p.text_muted));
                        });
                    });

                    ui.add_space(14.0);

                    let pin_edit = ui.add(
                        TextEdit::singleline(&mut self.pin)
                            .password(true)
                            .hint_text(l.t("Nhập mã PIN...", "Enter PIN..."))
                            .desired_width((ui.available_width() - 24.0).max(120.0))
                            .margin(Margin::symmetric(12, 9))
                            .vertical_align(Align::Center),
                    );
                    if !self.focused_once {
                        pin_edit.request_focus();
                        self.focused_once = true;
                    }

                    let mut submit =
                        pin_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }

                    ui.add_space(6.0);
                    if !self.error.is_empty() {
                        ui.label(RichText::new(&self.error).size(12.0).color(p.btn_danger_text));
                    } else {
                        ui.add_space(14.0);
                    }

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if self.allow_hello_retry {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Thử Windows Hello", "Try Windows Hello"))
                                            .size(12.0)
                                            .color(p.chip_warn_text),
                                    )
                                    .fill(p.chip_warn_bg)
                                    .stroke(Stroke::new(1.0_f32, p.chip_warn_border))
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(126.0, 32.0)),
                                )
                                .clicked()
                            {
                                let res =
                                    WindowsHelloAuthenticator::request_windows_hello_verification(
                                        &format!(
                                            "{} {}",
                                            l.t("Xác thực để mở", "Authenticate to open"),
                                            self.app_name
                                        ),
                                        l,
                                    );
                                if res.verified {
                                    if let Ok(mut g) = self.verified_out.lock() {
                                        *g = true;
                                    }
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                } else {
                                    self.error = res.message;
                                }
                            }
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Mở khóa", "Unlock"))
                                            .size(12.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(p.success_bg)
                                    .stroke(Stroke::new(1.0_f32, p.success_border))
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(92.0, 32.0)),
                                )
                                .clicked()
                            {
                                submit = true;
                            }

                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(l.t("Hủy", "Cancel"))
                                            .size(12.5)
                                            .color(p.btn_sec_text),
                                    )
                                    .fill(p.btn_sec_bg)
                                    .stroke(Stroke::new(1.0_f32, p.btn_sec_border))
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(72.0, 32.0)),
                                )
                                .clicked()
                            {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        });
                    });

                    if submit {
                        if self.auth.verify_app_pin(&self.app_id, &self.pin) {
                            if let Ok(mut g) = self.verified_out.lock() {
                                *g = true;
                            }
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        } else {
                            self.error = l
                                .t("Mã PIN không chính xác.", "Incorrect PIN.")
                                .into();
                            self.pin.clear();
                            pin_edit.request_focus();
                        }
                    }
                });
        }
    }

    let _ = eframe::run_native(
        &win_title,
        options,
        Box::new(move |cc| {
            install_vietnamese_fonts(&cc.egui_ctx);
            apply_egui_visuals(&cc.egui_ctx, theme_mode);
            Ok(Box::new(ShortcutPinApp {
                auth,
                app_id,
                app_name,
                theme: theme_mode,
                lang,
                fallback_note,
                allow_hello_retry: allow_windows_hello_retry,
                pin: String::new(),
                error: String::new(),
                icon_rgba,
                icon_tex: None,
                focused_once: false,
                verified_out: verified_clone,
            }))
        }),
    );

    verified_flag.lock().map(|g| *g).unwrap_or(false)
}

/// Renders a modal backdrop + centered floating egui::Window helper.
pub fn show_centered_modal(
    ctx: &egui::Context,
    id: &str,
    title: &str,
    width: f32,
    p: ThemePalette,
    content: impl FnOnce(&mut egui::Ui),
) {
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new(format!("{}_backdrop", id)))
        .fixed_pos(screen.min)
        .order(egui::Order::Middle)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            ui.painter()
                .rect_filled(rect, 0.0, Color32::from_rgba_unmultiplied(4, 8, 18, 165));
        });

    egui::Window::new(RichText::new(title).size(14.5).strong().color(p.text_primary))
        .id(egui::Id::new(id))
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .min_width(width)
        .max_width(width)
        .default_width(width)
        .order(egui::Order::Foreground)
        .frame(
            Frame::new()
                .fill(p.card_bg)
                .stroke(Stroke::new(1.2_f32, p.card_border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(20)),
        )
        .show(ctx, |ui| {
            ui.set_width((width - 40.0).max(200.0));
            content(ui);
        });
}
