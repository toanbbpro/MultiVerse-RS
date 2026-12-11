use crate::guard::strip_extended_length_prefix;
use crate::vault::exe_icon::convert_image_to_ico;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Metadata read back from an existing `.lnk` file.
#[derive(Debug, Clone, Default)]
pub struct ShortcutReadback {
    pub target_path: String,
    pub arguments: String,
    pub working_dir: String,
    pub description: String,
    pub icon_path: String,
    pub icon_index: i32,
}

#[derive(Debug, Clone)]
pub struct ShortcutSpec {
    pub lnk_path: PathBuf,
    pub target_path: String,
    pub arguments: String,
    pub working_dir: String,
    pub description: String,
    pub icon_path: String,
    pub icon_index: i32,
}

const RESERVED_WIN_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes a clone display name into a valid Windows shortcut filename stem (without `.lnk`).
pub fn sanitize_shortcut_stem(display_name: &str, fallback: &str) -> String {
    let raw: String = display_name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control()
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim_matches(|c| c == '.' || c == ' ').to_string();
    let candidate = if trimmed.is_empty() {
        fallback.trim().to_string()
    } else {
        trimmed
    };
    let candidate = if candidate.is_empty() {
        "CloneApp".to_string()
    } else {
        candidate
    };
    if RESERVED_WIN_NAMES
        .iter()
        .any(|r| r.eq_ignore_ascii_case(&candidate))
    {
        format!("{}_app", candidate)
    } else {
        candidate
    }
}

/// Resolves the true Windows Desktop directory via `SHGetKnownFolderPath(FOLDERID_Desktop)`
/// (correctly handling OneDrive Known Folder Move and localized Desktop paths).
pub fn get_desktop_dir() -> PathBuf {
    #[cfg(windows)]
    {
        use windows::Win32::System::Com::CoTaskMemFree;
        use windows::Win32::UI::Shell::{FOLDERID_Desktop, SHGetKnownFolderPath, KF_FLAG_DEFAULT};

        unsafe {
            if let Ok(pwstr) = SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None) {
                let path_str = pwstr.to_string().unwrap_or_default();
                CoTaskMemFree(Some(pwstr.0 as *const _));
                if !path_str.is_empty() {
                    let p = PathBuf::from(&path_str);
                    if p.is_dir() {
                        return p;
                    }
                }
            }
        }
    }

    if let Ok(profile) = env::var("USERPROFILE") {
        let onedrive_desktop = PathBuf::from(&profile).join("OneDrive").join("Desktop");
        let std_desktop = PathBuf::from(&profile).join("Desktop");
        if std_desktop.is_dir() {
            return std_desktop;
        }
        if onedrive_desktop.is_dir() {
            return onedrive_desktop;
        }
        return std_desktop;
    }

    PathBuf::from("Desktop")
}

/// Resolves the launcher executable and CLI arguments for launching a clone headless/with lock.
pub fn resolve_launcher_command(
    app_id: &str,
    runtime_dir_override: Option<&Path>,
) -> (String, String, String) {
    let exe_path = env::current_exe()
        .map(strip_extended_length_prefix)
        .unwrap_or_else(|_| PathBuf::from("Multi Verse RS.exe"));
    let target_str = exe_path.to_string_lossy().to_string();
    let working_dir = exe_path
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let mut args = format!("--launch-app \"{}\"", app_id.replace('"', ""));
    if let Some(rt) = runtime_dir_override {
        let rt_str = strip_extended_length_prefix(rt.to_path_buf())
            .to_string_lossy()
            .to_string();
        args.push_str(&format!(" --runtime-dir \"{}\"", rt_str.replace('"', "")));
    }
    (target_str, args, working_dir)
}

/// Resolves the best `.ico` or `.exe` icon path for a Windows `.lnk` shortcut.
/// Converts custom PNG/JPG/WEBP/BMP/SVG images to multi-resolution `.ico` automatically.
pub fn resolve_shortcut_icon(
    app_id: &str,
    exe_path: &str,
    custom_icon_path: &str,
    icons_cache_dir: &Path,
    fallback_app_ico: Option<&Path>,
) -> (String, i32) {
    if !custom_icon_path.trim().is_empty() {
        let src = Path::new(custom_icon_path.trim());
        if src.is_file() {
            let ext = src
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if ext == "ico" {
                let resolved = fs::canonicalize(src)
                    .map(strip_extended_length_prefix)
                    .unwrap_or_else(|_| src.to_path_buf());
                return (resolved.to_string_lossy().to_string(), 0);
            }
            let dst_ico = icons_cache_dir.join(format!("{}_shortcut.ico", app_id));
            if convert_image_to_ico(src, &dst_ico).is_ok() && dst_ico.is_file() {
                let resolved = fs::canonicalize(&dst_ico)
                    .map(strip_extended_length_prefix)
                    .unwrap_or(dst_ico);
                return (resolved.to_string_lossy().to_string(), 0);
            }
        }
    }

    if !exe_path.trim().is_empty() {
        let exe = Path::new(exe_path.trim());
        if exe.is_file() {
            let resolved = fs::canonicalize(exe)
                .map(strip_extended_length_prefix)
                .unwrap_or_else(|_| exe.to_path_buf());
            return (resolved.to_string_lossy().to_string(), 0);
        }
    }

    if let Some(fb) = fallback_app_ico {
        if fb.is_file() {
            let resolved = fs::canonicalize(fb)
                .map(strip_extended_length_prefix)
                .unwrap_or_else(|_| fb.to_path_buf());
            return (resolved.to_string_lossy().to_string(), 0);
        }
    }

    (String::new(), 0)
}

/// Computes a non-colliding `.lnk` path in `desktop_dir`, reusing `existing_owned_path` if appropriate.
pub fn resolve_shortcut_lnk_path(
    desktop_dir: &Path,
    display_name: &str,
    app_id: &str,
    existing_owned_path: Option<&Path>,
) -> PathBuf {
    let stem = sanitize_shortcut_stem(display_name, app_id);
    let primary = desktop_dir.join(format!("{}.lnk", stem));

    if let Some(owned) = existing_owned_path {
        if paths_equal_case_insensitive(&primary, owned) {
            return primary;
        }
    }
    if !primary.exists() {
        return primary;
    }

    // If an existing file with the same name already points to this exact app_id, reuse it
    if let Ok(info) = read_windows_lnk(&primary) {
        if info.arguments.contains(&format!("--launch-app \"{}\"", app_id)) {
            return primary;
        }
    }

    for n in 2..=99 {
        let candidate = desktop_dir.join(format!("{} ({}).lnk", stem, n));
        if let Some(owned) = existing_owned_path {
            if paths_equal_case_insensitive(&candidate, owned) {
                return candidate;
            }
        }
        if !candidate.exists() {
            return candidate;
        }
    }
    desktop_dir.join(format!("{} ({}).lnk", stem, app_id))
}

fn paths_equal_case_insensitive(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .to_ascii_lowercase()
        .eq(&b.to_string_lossy().to_ascii_lowercase())
}

/// Creates or updates a Windows `.lnk` file directly using native Win32 COM (`IShellLinkW` + `IPersistFile`).
pub fn create_windows_lnk(spec: &ShortcutSpec) -> Result<PathBuf, String> {
    if let Some(parent) = spec.lnk_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Không thể tạo thư mục chứa shortcut: {}", e))?;
    }

    #[cfg(windows)]
    {
        use windows::core::{Interface, HSTRING};
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED,
        };
        use windows::Win32::UI::Shell::{
            IShellLinkW, SHChangeNotify, ShellLink, SHCNE_UPDATEITEM, SHCNF_PATHW,
        };

        unsafe {
            let hr_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let should_uninit = hr_init.is_ok();

            let res: Result<(), String> = (|| {
                let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("Không thể khởi tạo IShellLinkW: {}", e))?;

                link.SetPath(&HSTRING::from(&spec.target_path))
                    .map_err(|e| format!("IShellLinkW::SetPath lỗi: {}", e))?;

                if !spec.arguments.is_empty() {
                    link.SetArguments(&HSTRING::from(&spec.arguments))
                        .map_err(|e| format!("IShellLinkW::SetArguments lỗi: {}", e))?;
                }
                if !spec.working_dir.is_empty() {
                    link.SetWorkingDirectory(&HSTRING::from(&spec.working_dir))
                        .map_err(|e| format!("IShellLinkW::SetWorkingDirectory lỗi: {}", e))?;
                }
                if !spec.description.is_empty() {
                    link.SetDescription(&HSTRING::from(&spec.description))
                        .map_err(|e| format!("IShellLinkW::SetDescription lỗi: {}", e))?;
                }
                if !spec.icon_path.is_empty() {
                    link.SetIconLocation(&HSTRING::from(&spec.icon_path), spec.icon_index)
                        .map_err(|e| format!("IShellLinkW::SetIconLocation lỗi: {}", e))?;
                }

                let persist: IPersistFile = link
                    .cast()
                    .map_err(|e| format!("Không thể cast sang IPersistFile: {}", e))?;
                let lnk_hstr = HSTRING::from(spec.lnk_path.as_os_str());
                persist
                    .Save(&lnk_hstr, true)
                    .map_err(|e| format!("IPersistFile::Save lỗi: {}", e))?;

                // Notify Windows Explorer to refresh icon cache immediately
                SHChangeNotify(
                    SHCNE_UPDATEITEM,
                    SHCNF_PATHW,
                    Some(lnk_hstr.as_ptr() as *const _),
                    None,
                );
                Ok(())
            })();

            if should_uninit {
                CoUninitialize();
            }
            res?;
        }
        Ok(spec.lnk_path.clone())
    }
    #[cfg(not(windows))]
    {
        let _ = spec;
        Err("Tạo tệp .lnk chỉ hỗ trợ trên Windows.".into())
    }
}

/// Reads back a Windows `.lnk` file via COM (`IPersistFile::Load` + `IShellLinkW`).
pub fn read_windows_lnk(lnk_path: &Path) -> Result<ShortcutReadback, String> {
    if !lnk_path.is_file() {
        return Err(format!("Không tìm thấy shortcut: {}", lnk_path.display()));
    }

    #[cfg(windows)]
    {
        use windows::core::{Interface, HSTRING};
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, STGM_READ,
        };
        use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

        unsafe {
            let hr_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let should_uninit = hr_init.is_ok();

            let res: Result<ShortcutReadback, String> = (|| {
                let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("Không thể khởi tạo IShellLinkW: {}", e))?;
                let persist: IPersistFile = link
                    .cast()
                    .map_err(|e| format!("Không thể cast sang IPersistFile: {}", e))?;
                let lnk_hstr = HSTRING::from(lnk_path.as_os_str());
                persist
                    .Load(&lnk_hstr, STGM_READ)
                    .map_err(|e| format!("IPersistFile::Load lỗi: {}", e))?;

                let mut path_buf = [0u16; 1024];
                let _ = link.GetPath(&mut path_buf, std::ptr::null_mut(), 0);
                let target_path = utf16_z_to_string(&path_buf);

                let mut args_buf = [0u16; 2048];
                let _ = link.GetArguments(&mut args_buf);
                let arguments = utf16_z_to_string(&args_buf);

                let mut wd_buf = [0u16; 1024];
                let _ = link.GetWorkingDirectory(&mut wd_buf);
                let working_dir = utf16_z_to_string(&wd_buf);

                let mut desc_buf = [0u16; 1024];
                let _ = link.GetDescription(&mut desc_buf);
                let description = utf16_z_to_string(&desc_buf);

                let mut ico_buf = [0u16; 1024];
                let mut ico_idx = 0i32;
                let _ = link.GetIconLocation(&mut ico_buf, &mut ico_idx);
                let icon_path = utf16_z_to_string(&ico_buf);

                Ok(ShortcutReadback {
                    target_path,
                    arguments,
                    working_dir,
                    description,
                    icon_path,
                    icon_index: ico_idx,
                })
            })();

            if should_uninit {
                CoUninitialize();
            }
            res
        }
    }
    #[cfg(not(windows))]
    {
        Err("Đọc tệp .lnk chỉ hỗ trợ trên Windows.".into())
    }
}

#[cfg(windows)]
fn utf16_z_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// Removes a `.lnk` file from disk if present and notifies Windows Explorer.
pub fn remove_windows_lnk(lnk_path: &Path) -> Result<bool, String> {
    if !lnk_path.exists() {
        return Ok(false);
    }
    fs::remove_file(lnk_path).map_err(|e| format!("Không thể xóa shortcut: {}", e))?;
    #[cfg(windows)]
    {
        use windows::core::HSTRING;
        use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_DELETE, SHCNF_PATHW};
        let hstr = HSTRING::from(lnk_path.as_os_str());
        unsafe {
            SHChangeNotify(SHCNE_DELETE, SHCNF_PATHW, Some(hstr.as_ptr() as *const _), None);
        }
    }
    Ok(true)
}
