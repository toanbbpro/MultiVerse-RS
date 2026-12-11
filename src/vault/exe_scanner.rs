use crate::guard::strip_extended_length_prefix;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;

fn exe_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)([A-Za-z]:\\[^"\r\n]+?\.exe)"#).unwrap())
}

fn lnk_exe_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)[A-Za-z]:\\[^\x00-\x1f"<>|]+?\.exe"#).unwrap())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledAppInfo {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub exe_path: String,
    pub install_dir: String,
    pub source: String,
    pub launchable: bool,
}

#[derive(Debug, Clone)]
pub struct InstalledAppsScanner {
    pub cache_file: PathBuf,
}

impl InstalledAppsScanner {
    const SKIP_NAME_SUBSTRINGS: &'static [&'static str] = &[
        "update",
        "redistributable",
        "runtime",
        "sdk",
        "driver",
        "webview2",
        "visual c++",
        ".net ",
        "uninstall",
    ];

    pub fn new(cache_file: impl AsRef<Path>) -> Self {
        let p = cache_file.as_ref().to_path_buf();
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        Self { cache_file: p }
    }

    fn clean_exe_candidate(raw: &str) -> String {
        let s = raw.trim().trim_matches('"').trim_matches('\'').trim();
        if s.is_empty() {
            return String::new();
        }
        if let Some(cap) = exe_path_regex().captures(s) {
            return cap[1].trim().to_string();
        }
        if let Some((first, _)) = s.split_once(',') {
            let first = first.trim().trim_matches('"');
            if first.to_ascii_lowercase().ends_with(".exe") {
                return first.to_string();
            }
        }
        if s.to_ascii_lowercase().ends_with(".exe") {
            s.to_string()
        } else {
            String::new()
        }
    }

    fn expand_env_vars(path_str: &str) -> String {
        if path_str.is_empty() || !path_str.contains('%') {
            return path_str.to_string();
        }
        let mut expanded = path_str.to_string();
        for env_key in [
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramFiles",
            "LOCALAPPDATA",
            "APPDATA",
            "USERPROFILE",
            "SystemRoot",
        ] {
            let token_low = format!("%{}%", env_key).to_ascii_lowercase();
            if expanded.to_ascii_lowercase().contains(&token_low) {
                if let Ok(val) = env::var(env_key) {
                    if let Ok(re) = Regex::new(&format!("(?i){}", regex::escape(&format!("%{}%", env_key)))) {
                        expanded = re.replace_all(&expanded, val.as_str()).to_string();
                    }
                }
            }
        }
        expanded
    }

    fn resolve_exe_from_entry(
        display_icon: &str,
        install_location: &str,
        display_name: &str,
    ) -> String {
        let mut candidates: Vec<String> = Vec::new();
        let icon_exe = Self::clean_exe_candidate(&Self::expand_env_vars(display_icon));
        if !icon_exe.is_empty() {
            candidates.push(icon_exe);
        }

        let loc = Self::expand_env_vars(install_location)
            .trim()
            .trim_matches('"')
            .to_string();
        if !loc.is_empty() {
            let loc_path = Path::new(&loc);
            if loc_path.is_file()
                && loc_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case("exe"))
                    .unwrap_or(false)
            {
                candidates.push(loc_path.to_string_lossy().to_string());
            } else if loc_path.is_dir() {
                let name_tokens: Vec<String> = display_name
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .filter(|t| t.len() >= 3)
                    .map(|t| t.to_ascii_lowercase())
                    .collect();

                let mut shallow_exes: Vec<(PathBuf, u64)> = Vec::new();
                for entry in WalkDir::new(loc_path).max_depth(3).into_iter().flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    let is_exe = p
                        .extension()
                        .and_then(|s| s.to_str())
                        .map(|s| s.eq_ignore_ascii_case("exe"))
                        .unwrap_or(false);
                    if !is_exe {
                        continue;
                    }
                    let low = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if ["unins", "setup", "crashpad", "helper", "update"]
                        .iter()
                        .any(|b| low.contains(b))
                    {
                        continue;
                    }
                    let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    shallow_exes.push((p.to_path_buf(), sz));
                }

                shallow_exes.sort_by(|(pa, sa), (pb, sb)| {
                    let stem_a = pa
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let stem_b = pb
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let match_a = if name_tokens.iter().any(|t| stem_a.contains(t)) {
                        0
                    } else {
                        1
                    };
                    let match_b = if name_tokens.iter().any(|t| stem_b.contains(t)) {
                        0
                    } else {
                        1
                    };
                    match_a.cmp(&match_b).then_with(|| sb.cmp(sa))
                });

                for (p, _) in shallow_exes.into_iter().take(3) {
                    candidates.push(p.to_string_lossy().to_string());
                }
            }
        }

        for cand in candidates {
            let p = Path::new(&cand);
            if p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case("exe"))
                    .unwrap_or(false)
            {
                let resolved = fs::canonicalize(p)
                    .map(strip_extended_length_prefix)
                    .unwrap_or_else(|_| p.to_path_buf());
                return resolved.to_string_lossy().to_string();
            }
        }
        String::new()
    }

    fn is_system_noise(name: &str, include_system: bool) -> bool {
        if include_system {
            return false;
        }
        let low = name.trim().to_ascii_lowercase();
        if low.is_empty() {
            return true;
        }
        Self::SKIP_NAME_SUBSTRINGS.iter().any(|s| low.contains(s))
    }

    fn scan_registry_apps(&self, include_system: bool) -> Vec<InstalledAppInfo> {
        let mut apps = Vec::new();
        #[cfg(windows)]
        {
            use windows::core::HSTRING;
            use windows::Win32::Foundation::ERROR_SUCCESS;
            use windows::Win32::System::Registry::{
                RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY,
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
                REG_VALUE_TYPE,
            };

            let read_reg_str = |hkey: HKEY, name: &str| -> String {
                let wname = HSTRING::from(name);
                let mut typ = REG_VALUE_TYPE(0);
                let mut size = 0u32;
                let st = unsafe { RegQueryValueExW(hkey, &wname, None, Some(&mut typ), None, Some(&mut size)) };
                if st != ERROR_SUCCESS || size == 0 || (typ != REG_SZ && typ != REG_EXPAND_SZ) {
                    return String::new();
                }
                let mut buf = vec![0u16; (size as usize / 2) + 1];
                let st = unsafe {
                    RegQueryValueExW(
                        hkey,
                        &wname,
                        None,
                        Some(&mut typ),
                        Some(buf.as_mut_ptr() as *mut u8),
                        Some(&mut size),
                    )
                };
                if st != ERROR_SUCCESS {
                    return String::new();
                }
                let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                String::from_utf16_lossy(&buf[..len])
            };

            let read_reg_dword = |hkey: HKEY, name: &str| -> u32 {
                let wname = HSTRING::from(name);
                let mut typ = REG_VALUE_TYPE(0);
                let mut val = 0u32;
                let mut size = std::mem::size_of::<u32>() as u32;
                let st = unsafe {
                    RegQueryValueExW(
                        hkey,
                        &wname,
                        None,
                        Some(&mut typ),
                        Some(&mut val as *mut u32 as *mut u8),
                        Some(&mut size),
                    )
                };
                if st == ERROR_SUCCESS && typ == REG_DWORD {
                    val
                } else {
                    0
                }
            };

            let sources = [
                (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    "HKLM-64",
                ),
                (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                    "HKLM-32",
                ),
                (
                    HKEY_CURRENT_USER,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    "HKCU",
                ),
            ];

            for (hive, subkey, tag) in sources {
                let wsub = HSTRING::from(subkey);
                let mut root_key = HKEY::default();
                let st = unsafe { RegOpenKeyExW(hive, &wsub, 0, KEY_READ, &mut root_key) };
                if st != ERROR_SUCCESS {
                    continue;
                }

                let mut idx = 0u32;
                loop {
                    let mut name_buf = [0u16; 260];
                    let mut name_len = name_buf.len() as u32;
                    let st = unsafe {
                        RegEnumKeyExW(
                            root_key,
                            idx,
                            windows::core::PWSTR(name_buf.as_mut_ptr()),
                            &mut name_len,
                            None,
                            windows::core::PWSTR::null(),
                            None,
                            None,
                        )
                    };
                    if st != ERROR_SUCCESS {
                        break;
                    }
                    idx += 1;

                    let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    let witem = HSTRING::from(sub_name);
                    let mut item_key = HKEY::default();
                    if unsafe { RegOpenKeyExW(root_key, &witem, 0, KEY_READ, &mut item_key) }
                        != ERROR_SUCCESS
                    {
                        continue;
                    }

                    let sys_comp = read_reg_dword(item_key, "SystemComponent");
                    if sys_comp == 1 && !include_system {
                        let _ = unsafe { RegCloseKey(item_key) };
                        continue;
                    }

                    let display_name = read_reg_str(item_key, "DisplayName").trim().to_string();
                    if display_name.is_empty() || Self::is_system_noise(&display_name, include_system)
                    {
                        let _ = unsafe { RegCloseKey(item_key) };
                        continue;
                    }

                    let publisher = read_reg_str(item_key, "Publisher").trim().to_string();
                    let version = read_reg_str(item_key, "DisplayVersion").trim().to_string();
                    let install_loc = read_reg_str(item_key, "InstallLocation").trim().to_string();
                    let display_icon = read_reg_str(item_key, "DisplayIcon").trim().to_string();
                    let _ = unsafe { RegCloseKey(item_key) };

                    let exe_path =
                        Self::resolve_exe_from_entry(&display_icon, &install_loc, &display_name);
                    let launchable = !exe_path.is_empty() && Path::new(&exe_path).is_file();
                    let install_dir = if !install_loc.is_empty() {
                        install_loc
                    } else if !exe_path.is_empty() {
                        Path::new(&exe_path)
                            .parent()
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };

                    apps.push(InstalledAppInfo {
                        name: display_name,
                        publisher: if publisher.is_empty() {
                            "Ứng dụng đã cài".into()
                        } else {
                            publisher
                        },
                        version,
                        exe_path,
                        install_dir,
                        source: tag.into(),
                        launchable,
                    });
                }

                let _ = unsafe { RegCloseKey(root_key) };
            }
        }
        apps
    }

    fn scan_start_menu_shortcuts(&self, include_system: bool) -> Vec<InstalledAppInfo> {
        let mut apps = Vec::new();
        let mut start_roots = Vec::new();
        let prog_data = env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".into());
        start_roots.push(PathBuf::from(prog_data).join(r"Microsoft\Windows\Start Menu\Programs"));
        if let Ok(appdata) = env::var("APPDATA") {
            start_roots.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
        }

        for root in start_roots {
            if !root.is_dir() {
                continue;
            }
            for entry in WalkDir::new(root).into_iter().flatten() {
                let item = entry.path();
                if !item.is_file() {
                    continue;
                }
                let ext = item
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let stem = item
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string();

                if ext == "exe" {
                    let low = item
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if ["unins", "setup", "update"].iter().any(|s| low.contains(s)) {
                        continue;
                    }
                    if Self::is_system_noise(&stem, include_system) {
                        continue;
                    }
                    let resolved = fs::canonicalize(item)
                        .map(strip_extended_length_prefix)
                        .unwrap_or_else(|_| item.to_path_buf());
                    let parent = resolved
                        .parent()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_default();
                    apps.push(InstalledAppInfo {
                        name: stem,
                        publisher: "Start Menu".into(),
                        version: String::new(),
                        exe_path: resolved.to_string_lossy().to_string(),
                        install_dir: parent,
                        source: "StartMenu".into(),
                        launchable: true,
                    });
                } else if ext == "lnk" {
                    let low = stem.to_ascii_lowercase();
                    if ["uninstall", "go cai dat", "help", "readme"]
                        .iter()
                        .any(|s| low.contains(s))
                    {
                        continue;
                    }
                    if Self::is_system_noise(&stem, include_system) {
                        continue;
                    }
                    let target_exe = Self::extract_lnk_exe_path(item);
                    if !target_exe.is_empty() && Path::new(&target_exe).is_file() {
                        let resolved = fs::canonicalize(&target_exe)
                            .map(strip_extended_length_prefix)
                            .unwrap_or_else(|_| PathBuf::from(&target_exe));
                        let parent = resolved
                            .parent()
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_default();
                        apps.push(InstalledAppInfo {
                            name: stem,
                            publisher: "Start Menu".into(),
                            version: String::new(),
                            exe_path: resolved.to_string_lossy().to_string(),
                            install_dir: parent,
                            source: "StartMenu.lnk".into(),
                            launchable: true,
                        });
                    }
                }
            }
        }
        apps
    }

    fn extract_lnk_exe_path(lnk_path: &Path) -> String {
        // First try clean Win32 COM resolution via shortcut reader
        if let Ok(info) = crate::vault::shortcut::read_windows_lnk(lnk_path) {
            if info.target_path.to_ascii_lowercase().ends_with(".exe")
                && Path::new(&info.target_path).is_file()
            {
                return info.target_path;
            }
        }
        // Binary scan fallback
        let Ok(data) = fs::read(lnk_path) else {
            return String::new();
        };
        let latin1: String = data.iter().map(|&b| b as char).collect();
        for m in lnk_exe_regex().find_iter(&latin1) {
            let cand = m.as_str().trim();
            if Path::new(cand).is_file() {
                return cand.to_string();
            }
        }
        String::new()
    }

    pub fn scan_installed_apps(
        &self,
        query: &str,
        only_launchable: bool,
        include_system: bool,
        use_cache: bool,
    ) -> Vec<InstalledAppInfo> {
        let raw_apps = if use_cache && !include_system && self.cache_file.is_file() {
            fs::read_to_string(&self.cache_file)
                .ok()
                .and_then(|s| serde_json::from_str::<Vec<InstalledAppInfo>>(&s).ok())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| self.collect_fresh(include_system))
        } else {
            self.collect_fresh(include_system)
        };

        let mut deduped = Vec::new();
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for app in raw_apps {
            let norm_name = app
                .name
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            let norm_exe = app.exe_path.trim().to_ascii_lowercase();
            if norm_name.is_empty() || !seen.insert((norm_name, norm_exe)) {
                continue;
            }
            deduped.push(app);
        }

        let q = query.trim().to_lowercase();
        let mut filtered: Vec<InstalledAppInfo> = deduped
            .into_iter()
            .filter(|app| {
                if only_launchable && !app.launchable {
                    return false;
                }
                if !q.is_empty() {
                    let hay = format!("{} {} {}", app.name, app.publisher, app.exe_path).to_lowercase();
                    if !hay.contains(&q) {
                        return false;
                    }
                }
                true
            })
            .collect();

        filtered.sort_by(|a, b| {
            let la = if a.launchable { 0 } else { 1 };
            let lb = if b.launchable { 0 } else { 1 };
            la.cmp(&lb)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        filtered
    }

    fn collect_fresh(&self, include_system: bool) -> Vec<InstalledAppInfo> {
        let mut combined = self.scan_registry_apps(include_system);
        combined.extend(self.scan_start_menu_shortcuts(include_system));
        if !include_system {
            if let Ok(json) = serde_json::to_string_pretty(&combined) {
                let _ = fs::write(&self.cache_file, json);
            }
        }
        combined
    }
}
