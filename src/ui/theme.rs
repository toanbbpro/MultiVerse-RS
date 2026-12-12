use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, Style, Visuals};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Light,
    Dark,
    Blur,
}

impl ThemeMode {
    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "light" => Self::Light,
            "blur" => Self::Blur,
            _ => Self::Dark,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::Blur => "blur",
        }
    }

    pub fn label(&self, lang: crate::i18n::Lang) -> &'static str {
        match self {
            Self::Light => lang.t("Sáng (Xám trắng)", "Light"),
            Self::Dark => lang.t("Tối (Xanh đen)", "Dark"),
            Self::Blur => lang.t("Nền mờ (Blur)", "Blur Glass"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub window_bg: Color32,
    pub sidebar_bg: Color32,
    pub sidebar_border: Color32,
    pub card_bg: Color32,
    pub card_border: Color32,
    pub app_card_bg: Color32,
    pub app_card_border: Color32,
    pub icon_box_bg: Color32,
    pub icon_box_border: Color32,
    pub input_bg: Color32,
    pub input_border: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub primary_bg: Color32,
    pub primary_border: Color32,
    pub success_bg: Color32,
    pub success_border: Color32,
    pub btn_sec_bg: Color32,
    pub btn_sec_border: Color32,
    pub btn_sec_text: Color32,
    pub btn_accent_bg: Color32,
    pub btn_accent_border: Color32,
    pub btn_accent_text: Color32,
    pub btn_danger_bg: Color32,
    pub btn_danger_border: Color32,
    pub btn_danger_text: Color32,
    pub chip_warn_bg: Color32,
    pub chip_warn_border: Color32,
    pub chip_warn_text: Color32,
    pub chip_ok_bg: Color32,
    pub chip_ok_border: Color32,
    pub chip_ok_text: Color32,
    pub nav_active_bg: Color32,
    pub nav_active_border: Color32,
    pub lock_btn_bg: Color32,
    pub lock_btn_border: Color32,
    pub lock_btn_text: Color32,
}

impl ThemePalette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Light => Self {
                window_bg: Color32::from_rgb(241, 245, 249),
                sidebar_bg: Color32::from_rgb(255, 255, 255),
                sidebar_border: Color32::from_rgb(219, 234, 254),
                card_bg: Color32::from_rgb(255, 255, 255),
                card_border: Color32::from_rgb(203, 213, 225),
                app_card_bg: Color32::from_rgb(255, 255, 255),
                app_card_border: Color32::from_rgb(226, 232, 240),
                icon_box_bg: Color32::from_rgb(241, 245, 249),
                icon_box_border: Color32::from_rgb(203, 213, 225),
                input_bg: Color32::from_rgb(248, 250, 252),
                input_border: Color32::from_rgb(203, 213, 225),
                text_primary: Color32::from_rgb(15, 23, 42),
                text_muted: Color32::from_rgb(71, 85, 105),
                primary_bg: Color32::from_rgb(37, 99, 235),
                primary_border: Color32::from_rgb(29, 78, 216),
                success_bg: Color32::from_rgb(22, 163, 74),
                success_border: Color32::from_rgb(21, 128, 61),
                btn_sec_bg: Color32::from_rgb(241, 245, 249),
                btn_sec_border: Color32::from_rgb(203, 213, 225),
                btn_sec_text: Color32::from_rgb(30, 41, 59),
                btn_accent_bg: Color32::from_rgb(239, 246, 255),
                btn_accent_border: Color32::from_rgb(147, 197, 253),
                btn_accent_text: Color32::from_rgb(29, 78, 216),
                btn_danger_bg: Color32::from_rgb(254, 242, 242),
                btn_danger_border: Color32::from_rgb(254, 202, 202),
                btn_danger_text: Color32::from_rgb(220, 38, 38),
                chip_warn_bg: Color32::from_rgb(254, 243, 199),
                chip_warn_border: Color32::from_rgb(252, 211, 77),
                chip_warn_text: Color32::from_rgb(180, 83, 9),
                chip_ok_bg: Color32::from_rgb(220, 252, 231),
                chip_ok_border: Color32::from_rgb(134, 239, 172),
                chip_ok_text: Color32::from_rgb(21, 128, 61),
                nav_active_bg: Color32::from_rgb(37, 99, 235),
                nav_active_border: Color32::from_rgb(29, 78, 216),
                lock_btn_bg: Color32::from_rgb(254, 243, 199),
                lock_btn_border: Color32::from_rgb(245, 158, 11),
                lock_btn_text: Color32::from_rgb(180, 83, 9),
            },
            ThemeMode::Dark => Self {
                window_bg: Color32::from_rgb(9, 17, 32),
                sidebar_bg: Color32::from_rgb(13, 23, 42),
                sidebar_border: Color32::from_rgb(30, 46, 72),
                card_bg: Color32::from_rgb(16, 27, 46),
                card_border: Color32::from_rgb(36, 54, 84),
                app_card_bg: Color32::from_rgb(16, 26, 43),
                app_card_border: Color32::from_rgb(30, 46, 72),
                icon_box_bg: Color32::from_rgb(24, 38, 61),
                icon_box_border: Color32::from_rgb(37, 56, 88),
                input_bg: Color32::from_rgb(11, 19, 36),
                input_border: Color32::from_rgb(56, 78, 112),
                text_primary: Color32::from_rgb(248, 250, 252),
                text_muted: Color32::from_rgb(156, 173, 196),
                primary_bg: Color32::from_rgb(37, 99, 235),
                primary_border: Color32::from_rgb(59, 130, 246),
                success_bg: Color32::from_rgb(22, 163, 74),
                success_border: Color32::from_rgb(34, 197, 94),
                btn_sec_bg: Color32::from_rgb(24, 38, 61),
                btn_sec_border: Color32::from_rgb(56, 80, 118),
                btn_sec_text: Color32::from_rgb(226, 232, 240),
                btn_accent_bg: Color32::from_rgba_unmultiplied(37, 99, 235, 45),
                btn_accent_border: Color32::from_rgba_unmultiplied(59, 130, 246, 95),
                btn_accent_text: Color32::from_rgb(96, 165, 250),
                btn_danger_bg: Color32::from_rgba_unmultiplied(239, 68, 68, 36),
                btn_danger_border: Color32::from_rgba_unmultiplied(239, 68, 68, 84),
                btn_danger_text: Color32::from_rgb(248, 113, 113),
                chip_warn_bg: Color32::from_rgba_unmultiplied(245, 158, 11, 40),
                chip_warn_border: Color32::from_rgba_unmultiplied(251, 191, 36, 105),
                chip_warn_text: Color32::from_rgb(252, 211, 77),
                chip_ok_bg: Color32::from_rgba_unmultiplied(34, 197, 94, 42),
                chip_ok_border: Color32::from_rgba_unmultiplied(74, 222, 128, 105),
                chip_ok_text: Color32::from_rgb(134, 239, 172),
                nav_active_bg: Color32::from_rgb(37, 99, 235),
                nav_active_border: Color32::from_rgb(59, 130, 246),
                lock_btn_bg: Color32::from_rgba_unmultiplied(180, 83, 9, 62),
                lock_btn_border: Color32::from_rgba_unmultiplied(251, 191, 36, 115),
                lock_btn_text: Color32::from_rgb(252, 211, 77),
            },
            ThemeMode::Blur => Self {
                window_bg: Color32::from_rgb(10, 17, 34),
                sidebar_bg: Color32::from_rgba_unmultiplied(20, 30, 48, 185),
                sidebar_border: Color32::from_rgba_unmultiplied(148, 163, 184, 82),
                card_bg: Color32::from_rgba_unmultiplied(24, 36, 58, 165),
                card_border: Color32::from_rgba_unmultiplied(148, 163, 184, 82),
                app_card_bg: Color32::from_rgba_unmultiplied(24, 36, 58, 178),
                app_card_border: Color32::from_rgba_unmultiplied(148, 163, 184, 88),
                icon_box_bg: Color32::from_rgba_unmultiplied(15, 23, 42, 195),
                icon_box_border: Color32::from_rgba_unmultiplied(148, 163, 184, 80),
                input_bg: Color32::from_rgba_unmultiplied(15, 23, 42, 175),
                input_border: Color32::from_rgba_unmultiplied(148, 163, 184, 90),
                text_primary: Color32::from_rgb(248, 250, 252),
                text_muted: Color32::from_rgb(203, 213, 225),
                primary_bg: Color32::from_rgb(37, 99, 235),
                primary_border: Color32::from_rgb(96, 165, 250),
                success_bg: Color32::from_rgb(22, 163, 74),
                success_border: Color32::from_rgb(34, 197, 94),
                btn_sec_bg: Color32::from_rgba_unmultiplied(30, 41, 59, 200),
                btn_sec_border: Color32::from_rgba_unmultiplied(148, 163, 184, 78),
                btn_sec_text: Color32::from_rgb(241, 245, 249),
                btn_accent_bg: Color32::from_rgba_unmultiplied(30, 58, 138, 135),
                btn_accent_border: Color32::from_rgba_unmultiplied(96, 165, 250, 110),
                btn_accent_text: Color32::from_rgb(147, 197, 253),
                btn_danger_bg: Color32::from_rgba_unmultiplied(127, 29, 29, 130),
                btn_danger_border: Color32::from_rgba_unmultiplied(248, 113, 113, 95),
                btn_danger_text: Color32::from_rgb(252, 165, 165),
                chip_warn_bg: Color32::from_rgba_unmultiplied(180, 83, 9, 95),
                chip_warn_border: Color32::from_rgba_unmultiplied(251, 191, 36, 135),
                chip_warn_text: Color32::from_rgb(253, 224, 71),
                chip_ok_bg: Color32::from_rgba_unmultiplied(22, 163, 74, 90),
                chip_ok_border: Color32::from_rgba_unmultiplied(74, 222, 128, 135),
                chip_ok_text: Color32::from_rgb(134, 239, 172),
                nav_active_bg: Color32::from_rgba_unmultiplied(37, 99, 235, 130),
                nav_active_border: Color32::from_rgba_unmultiplied(96, 165, 250, 190),
                lock_btn_bg: Color32::from_rgba_unmultiplied(180, 83, 9, 80),
                lock_btn_border: Color32::from_rgba_unmultiplied(251, 191, 36, 130),
                lock_btn_text: Color32::from_rgb(252, 211, 77),
            },
        }
    }
}

pub fn apply_egui_visuals(ctx: &egui::Context, mode: ThemeMode) {
    let p = ThemePalette::for_mode(mode);
    let mut visuals = if mode == ThemeMode::Light {
        Visuals::light()
    } else {
        Visuals::dark()
    };

    visuals.window_fill = p.card_bg;
    visuals.panel_fill = p.window_bg;
    visuals.extreme_bg_color = p.input_bg;
    visuals.faint_bg_color = p.btn_sec_bg;
    visuals.window_stroke = Stroke::new(1.0_f32, p.card_border);
    visuals.window_corner_radius = CornerRadius::same(14);

    visuals.selection.bg_fill = Color32::from_rgb(37, 99, 235);
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    visuals.widgets.noninteractive.bg_fill = p.card_bg;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.card_border);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    // Keep default widget corner radius crisp (5px) so checkboxes stay rounded squares
    // instead of turning into low-contrast circles; buttons set their own 8-10px radius.
    visuals.widgets.inactive.bg_fill = p.input_bg;
    visuals.widgets.inactive.weak_bg_fill = p.btn_sec_bg;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.5_f32, p.text_primary);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.2_f32, p.input_border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = if mode == ThemeMode::Light {
        Color32::from_rgb(226, 232, 240)
    } else {
        Color32::from_rgb(34, 52, 82)
    };
    visuals.widgets.hovered.weak_bg_fill = visuals.widgets.hovered.bg_fill;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, p.text_primary);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.4_f32, Color32::from_rgb(96, 165, 250));
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);

    visuals.widgets.active.bg_fill = Color32::from_rgb(37, 99, 235);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(37, 99, 235);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, Color32::WHITE);
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, Color32::from_rgb(147, 197, 253));
    visuals.widgets.active.corner_radius = CornerRadius::same(5);

    let mut style = Style::default();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.spacing.interact_size.y = 28.0;
    style.spacing.icon_width = 16.0;
    style.spacing.icon_width_inner = 10.0;
    style.spacing.icon_spacing = 6.0;
    style.spacing.text_edit_width = 220.0;
    ctx.set_style(style);
}

/// Loads Windows Segoe UI fonts so all Vietnamese glyphs render crisply.
pub fn install_vietnamese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        ("segoe_ui", r"C:\Windows\Fonts\segoeui.ttf"),
        ("arial", r"C:\Windows\Fonts\arial.ttf"),
        ("tahoma", r"C:\Windows\Fonts\tahoma.ttf"),
    ];

    for (name, path_str) in candidates {
        if let Ok(bytes) = fs::read(Path::new(path_str)) {
            fonts
                .font_data
                .insert(name.to_string(), std::sync::Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, name.to_string());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push(name.to_string());
            break;
        }
    }

    if let Ok(sym_bytes) = fs::read(Path::new(r"C:\Windows\Fonts\seguisym.ttf")) {
        fonts.font_data.insert(
            "segoe_sym".to_string(),
            std::sync::Arc::new(FontData::from_owned(sym_bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .push("segoe_sym".to_string());
    }

    ctx.set_fonts(fonts);
}

/// Generates a smooth dark-blue/indigo/amber fallback gradient image for Blur theme if no wallpaper exists.
pub fn generate_default_blur_bg(w: usize, h: usize) -> egui::ColorImage {
    let mut pixels = vec![Color32::BLACK; w * h];
    for y in 0..h {
        let fy = y as f32 / (h.max(1) as f32);
        for x in 0..w {
            let fx = x as f32 / (w.max(1) as f32);
            let t = (fx * 0.55 + fy * 0.45).clamp(0.0, 1.0);
            let mut r = 9.0 + 20.0 * t;
            let mut g = 17.0 + 18.0 * (1.0 - (t - 0.5).abs() * 2.0);
            let mut b = 38.0 + 46.0 * (1.0 - (t - 0.45).abs() * 1.6).max(0.0);

            // Soft blue radial glow top-left
            let d1 = ((fx - 0.22).powi(2) + (fy - 0.24).powi(2)).sqrt();
            let g1 = (1.0 - (d1 / 0.58)).clamp(0.0, 1.0).powi(2);
            r += 42.0 * g1;
            g += 86.0 * g1;
            b += 165.0 * g1;

            // Soft warm amber radial glow bottom-right
            let d2 = ((fx - 0.82).powi(2) + (fy - 0.72).powi(2)).sqrt();
            let g2 = (1.0 - (d2 / 0.52)).clamp(0.0, 1.0).powi(2);
            r += 110.0 * g2;
            g += 46.0 * g2;
            b += 14.0 * g2;

            pixels[y * w + x] = Color32::from_rgb(
                r.clamp(0.0, 255.0) as u8,
                g.clamp(0.0, 255.0) as u8,
                b.clamp(0.0, 255.0) as u8,
            );
        }
    }
    egui::ColorImage {
        size: [w, h],
        pixels,
    }
}
