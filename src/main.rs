#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use multi_verse_rs::controller::SecureVaultController;
use multi_verse_rs::vault::exe_icon::embed_icon_into_exe;
use multi_verse_rs::{
    launch_clone_from_shortcut, parse_cli_args, show_native_error_box, CliAction,
    ShortcutLaunchOutcome, APP_NAME,
};
use std::env;
use std::process::ExitCode;
use std::sync::Arc;

fn main() -> ExitCode {
    if multi_verse_rs::is_zalocap_stub_invocation() {
        multi_verse_rs::run_zalocap_stub();
        return ExitCode::SUCCESS;
    }

    let args: Vec<String> = env::args().collect();
    match parse_cli_args(&args) {
        CliAction::EmbedIcon { exe_path, ico_path } => {
            if let Err(e) = embed_icon_into_exe(&exe_path, &ico_path, 1, 0) {
                eprintln!("[ERROR] {}", e);
                return ExitCode::from(1);
            }
            println!(
                "[OK] Embedded icon '{}' into '{}'",
                ico_path.display(),
                exe_path.display()
            );
            ExitCode::SUCCESS
        }
        CliAction::LaunchApp {
            app_id,
            runtime_dir,
        } => {
            let rt = runtime_dir.unwrap_or_else(SecureVaultController::default_runtime_dir);
            match launch_clone_from_shortcut(&rt, &app_id) {
                ShortcutLaunchOutcome::Launched { .. } | ShortcutLaunchOutcome::Canceled => {
                    ExitCode::SUCCESS
                }
                ShortcutLaunchOutcome::Failed(err) => {
                    show_native_error_box(&format!("{} — Shortcut Error", APP_NAME), &err);
                    ExitCode::from(1)
                }
            }
        }
        CliAction::RunGui {
            runtime_dir,
            start_minimized,
        } => {
            #[cfg(windows)]
            unsafe {
                let app_id = windows::core::HSTRING::from("toanbbpro.MultiVerseRS");
                let _ = windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(&app_id);
            }
            let rt = runtime_dir.unwrap_or_else(SecureVaultController::default_runtime_dir);
            let bundle = SecureVaultController::default_bundle_dir();
            let controller = Arc::new(SecureVaultController::new(rt, bundle));
            let minimized = start_minimized || controller.load_start_hidden();
            if let Err(e) = multi_verse_rs::ui::run_main_gui(controller, minimized) {
                show_native_error_box(&format!("{} — Startup Error", APP_NAME), &e);
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
    }
}
