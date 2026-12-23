pub mod app_window;
pub mod dialogs;
pub mod icons;
pub mod theme;
pub mod tray;

use crate::controller::SecureVaultController;
use crate::ui::app_window::MultiVerseApp;
use crate::ui::icons::EMBEDDED_APP_ICON_PNG;
use crate::ui::theme::install_vietnamese_fonts;
use crate::vault::exe_icon::{load_image_as_rgba, load_image_bytes_as_rgba};
use crate::{APP_NAME, APP_VERSION};
use eframe::egui;
use std::sync::Arc;

pub fn run_main_gui(
    controller: Arc<SecureVaultController>,
    start_minimized: bool,
) -> Result<(), String> {
    let win_title = format!("{} v{}", APP_NAME, APP_VERSION);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(win_title.clone())
        .with_inner_size([1020.0, 700.0])
        .with_min_inner_size([840.0, 580.0])
        .with_decorations(false);
    if start_minimized {
        viewport = viewport.with_active(false);
    }

    let icon_rgba = controller
        .app_brand_icon_path()
        .and_then(|p| load_image_as_rgba(&p, 128))
        .or_else(|| load_image_bytes_as_rgba(EMBEDDED_APP_ICON_PNG, 128));
    let tray_icon_rgba = controller
        .app_brand_icon_path()
        .and_then(|p| load_image_as_rgba(&p, 32))
        .or_else(|| load_image_bytes_as_rgba(EMBEDDED_APP_ICON_PNG, 32));
    if let Some((w, h, rgba)) = icon_rgba {
        viewport = viewport.with_icon(Arc::new(egui::IconData {
            rgba,
            width: w,
            height: h,
        }));
    }

    let options = eframe::NativeOptions {
        viewport,
        centered: true,
        ..Default::default()
    };

    let title_for_app = win_title.clone();
    eframe::run_native(
        &win_title,
        options,
        Box::new(move |cc| {
            install_vietnamese_fonts(&cc.egui_ctx);
            Ok(Box::new(MultiVerseApp::new(
                controller,
                &cc.egui_ctx,
                title_for_app,
                tray_icon_rgba,
                start_minimized,
            )))
        }),
    )
    .map_err(|e| format!("GUI init error: {}", e))
}
