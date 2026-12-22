pub mod auth;
pub mod controller;
pub mod guard;
pub mod i18n;
pub mod ui;
pub mod updater;
pub mod vault;

use crate::auth::{AppLockMode, WindowsHelloAuthenticator};
use crate::controller::SecureVaultController;
use crate::i18n::Lang;
use crate::ui::dialogs::run_shortcut_pin_prompt;
use crate::ui::theme::ThemeMode;
use crate::vault::sandbox::SandboxAppManager;
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "Multi Verse RS";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Parsed CLI command for headless shortcut launching or utility invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    RunGui {
        runtime_dir: Option<PathBuf>,
        start_minimized: bool,
    },
    LaunchApp {
        app_id: String,
        runtime_dir: Option<PathBuf>,
    },
    EmbedIcon {
        exe_path: PathBuf,
        ico_path: PathBuf,
    },
}

pub fn parse_cli_args(args: &[String]) -> CliAction {
    let mut launch_app: Option<String> = None;
    let mut runtime_dir: Option<PathBuf> = None;
    let mut embed_exe: Option<PathBuf> = None;
    let mut embed_ico: Option<PathBuf> = None;
    let mut start_minimized = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--launch-app" if i + 1 < args.len() => {
                launch_app = Some(args[i + 1].trim().trim_matches('"').to_string());
                i += 2;
            }
            "--runtime-dir" if i + 1 < args.len() => {
                runtime_dir = Some(PathBuf::from(args[i + 1].trim().trim_matches('"')));
                i += 2;
            }
            "--embed-icon" if i + 2 < args.len() => {
                embed_exe = Some(PathBuf::from(&args[i + 1]));
                embed_ico = Some(PathBuf::from(&args[i + 2]));
                i += 3;
            }
            "--minimized" | "--hidden" => {
                start_minimized = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    if let (Some(exe_path), Some(ico_path)) = (embed_exe, embed_ico) {
        return CliAction::EmbedIcon { exe_path, ico_path };
    }
    if let Some(app_id) = launch_app.filter(|s| !s.is_empty()) {
        return CliAction::LaunchApp {
            app_id,
            runtime_dir,
        };
    }
    CliAction::RunGui {
        runtime_dir,
        start_minimized,
    }
}

/// Outcome of the headless/locked shortcut launch pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutLaunchOutcome {
    Launched { app_id: String, pid: u32 },
    Canceled,
    Failed(String),
}

/// Executes the Desktop shortcut launch flow with custom verifier hooks (for unit testing).
pub fn launch_clone_from_shortcut_with_hooks<FHello, FPin>(
    runtime_dir: &Path,
    app_id: &str,
    mut hello_verifier: FHello,
    mut pin_prompter: FPin,
) -> ShortcutLaunchOutcome
where
    FHello: FnMut(&str) -> crate::auth::WindowsHelloVerifyResult,
    FPin: FnMut(&WindowsHelloAuthenticator, &str, &str, &str, &str, Option<String>, bool) -> bool,
{
    let lang = Lang::load_from_runtime(runtime_dir);
    let auth_dir = runtime_dir.join("auth");
    let apps_root = runtime_dir.join("storage").join("apps");
    let mut sandbox = SandboxAppManager::new(&apps_root);
    let auth = WindowsHelloAuthenticator::new(&auth_dir);

    let Some(entry) = sandbox.get_app(app_id) else {
        return ShortcutLaunchOutcome::Failed(format!(
            "{} '{}' ({})",
            lang.t("Không tìm thấy ứng dụng clone", "Clone app not found"),
            app_id,
            APP_NAME
        ));
    };

    if entry.exe_path.is_empty() || !Path::new(&entry.exe_path).is_file() {
        return ShortcutLaunchOutcome::Failed(format!(
            "{} '{}'.",
            lang.t(
                "Không tìm thấy tệp thực thi .exe của",
                "Executable .exe not found for",
            ),
            entry.name
        ));
    }

    let custom_icon_path = {
        let ctrl =
            SecureVaultController::new(runtime_dir, SecureVaultController::default_bundle_dir());
        ctrl.get_custom_icon_path(app_id)
    };

    let lock = auth.get_app_lock(app_id);
    match lock.mode {
        AppLockMode::None => {}
        AppLockMode::WindowsHello => {
            let prompt = format!(
                "{} {}",
                lang.t("Xác thực để mở", "Authenticate to open"),
                entry.name
            );
            let res = hello_verifier(&prompt);
            if res.verified {
                // Proceed to launch
            } else if res.canceled {
                return ShortcutLaunchOutcome::Canceled;
            } else {
                let note = format!(
                    "{} {}",
                    res.message,
                    lang.t("Hãy nhập mã PIN để mở.", "Enter PIN to unlock.")
                );
                let ok = pin_prompter(
                    &auth,
                    app_id,
                    &entry.name,
                    &entry.exe_path,
                    &custom_icon_path,
                    Some(note),
                    true,
                );
                if !ok {
                    return ShortcutLaunchOutcome::Canceled;
                }
            }
        }
        AppLockMode::Pin => {
            let ok = pin_prompter(
                &auth,
                app_id,
                &entry.name,
                &entry.exe_path,
                &custom_icon_path,
                None,
                false,
            );
            if !ok {
                return ShortcutLaunchOutcome::Canceled;
            }
        }
    }

    match sandbox.launch_app(app_id) {
        Ok(res) => ShortcutLaunchOutcome::Launched {
            app_id: res.app_id,
            pid: res.pid,
        },
        Err(e) => ShortcutLaunchOutcome::Failed(e),
    }
}

/// Production Desktop shortcut launch entry point.
pub fn launch_clone_from_shortcut(runtime_dir: &Path, app_id: &str) -> ShortcutLaunchOutcome {
    let lang = Lang::load_from_runtime(runtime_dir);
    let theme_mode = {
        let saved = std::fs::read_to_string(runtime_dir.join("ui_theme.txt"))
            .unwrap_or_else(|_| "dark".into());
        ThemeMode::from_str_lossy(&saved)
    };

    launch_clone_from_shortcut_with_hooks(
        runtime_dir,
        app_id,
        |prompt| WindowsHelloAuthenticator::request_windows_hello_verification(prompt, lang),
        |auth, aid, name, exe, custom_ic, note, allow_hello| {
            run_shortcut_pin_prompt(
                auth.clone(),
                aid.to_string(),
                name.to_string(),
                exe.to_string(),
                custom_ic.to_string(),
                theme_mode,
                lang,
                note,
                allow_hello,
            )
        },
    )
}

/// Returns `true` when this binary is invoked under the filename `ZaloCap.exe`
/// inside a Zalo clone's shadow directory.
pub fn is_zalocap_stub_invocation() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case("zalocap.exe")))
        .unwrap_or(false)
}

/// Quietly stays alive until the parent `Zalo.exe` process exits, preventing
/// secondary Zalo clones from respawning `ZaloCap.exe` in a tight loop when
/// the primary Zalo instance already holds `ZaloCap`'s single-instance lock.
pub fn run_zalocap_stub() {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
        };
        use windows::Win32::UI::WindowsAndMessaging::{PeekMessageW, MSG, PM_NOREMOVE};

        unsafe {
            // Clear Windows' background-loading cursor (IDC_APPSTARTING) immediately.
            let mut msg = MSG::default();
            let _ = PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE);

            let my_pid = std::process::id();
            let mut parent_pid: Option<u32> = None;

            if let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                let mut entry = PROCESSENTRY32W {
                    dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                    ..Default::default()
                };
                if Process32FirstW(snapshot, &mut entry).is_ok() {
                    loop {
                        if entry.th32ProcessID == my_pid {
                            parent_pid = Some(entry.th32ParentProcessID);
                            break;
                        }
                        if Process32NextW(snapshot, &mut entry).is_err() {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(snapshot);
            }

            if let Some(ppid) = parent_pid {
                if let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, ppid) {
                    let _ = WaitForSingleObject(handle, INFINITE);
                    let _ = CloseHandle(handle);
                }
            }
        }
    }
}

/// Shows a native Windows error dialog when headless shortcut launch fails.
pub fn show_native_error_box(title: &str, message: &str) {
    #[cfg(windows)]
    {
        use windows::core::HSTRING;
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let t = HSTRING::from(title);
        let m = HSTRING::from(message);
        unsafe {
            let _ = MessageBoxW(None, &m, &t, MB_OK | MB_ICONERROR);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("[{}] {}", title, message);
    }
}
