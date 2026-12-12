use crate::{APP_NAME, APP_VERSION};
use serde::Deserialize;
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/toanbbpro/MultiVerse-RS/releases/latest";

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub tag: String,
    pub version: String,
    pub msi_name: String,
    pub download_url: String,
    pub size_bytes: u64,
    pub release_url: String,
    pub notes: String,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Parses `"v2.1.0"` or `"2.1.0-beta.1"` into `(2, 1, 0)`.
pub fn parse_semver(raw: &str) -> Option<(u32, u32, u32)> {
    let clean = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()?;
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver(latest), parse_semver(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// Queries GitHub Releases `/latest` and returns `Some(UpdateInfo)` if a newer `.msi` release exists.
pub fn check_for_update(current_version: &str) -> Result<Option<UpdateInfo>, String> {
    let mut body = Vec::new();
    http_get_stream(GITHUB_LATEST_RELEASE_API, 2 * 1024 * 1024, |chunk| {
        body.extend_from_slice(chunk);
        Ok(())
    })?;

    let rel: GhRelease = serde_json::from_slice(&body)
        .map_err(|e| format!("Invalid GitHub Release JSON: {}", e))?;

    if !is_newer_version(&rel.tag_name, current_version) {
        return Ok(None);
    }

    let msi = rel
        .assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().ends_with("_x64.msi"))
        .or_else(|| {
            rel.assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".msi"))
        })
        .ok_or_else(|| format!("Release {} does not contain an .msi asset yet.", rel.tag_name))?;

    let version = rel.tag_name.trim_start_matches(['v', 'V']).to_string();
    Ok(Some(UpdateInfo {
        tag: rel.tag_name,
        version,
        msi_name: msi.name.clone(),
        download_url: msi.browser_download_url.clone(),
        size_bytes: msi.size,
        release_url: rel.html_url,
        notes: rel.body,
    }))
}

/// Downloads the `.msi` to `%TEMP%` (atomically via `.part`) and launches `msiexec /i ... /passive`.
pub fn download_and_launch_msi(info: &UpdateInfo) -> Result<PathBuf, String> {
    if !info.download_url.starts_with("https://github.com/")
        && !info
            .download_url
            .starts_with("https://objects.githubusercontent.com/")
    {
        return Err("Untrusted download URL.".into());
    }

    let safe_name: String = info
        .msi_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let final_path = env::temp_dir().join(if safe_name.is_empty() {
        "MultiVerseRS_Update.msi".into()
    } else {
        safe_name
    });
    let part_path = final_path.with_extension("msi.part");

    {
        let file = File::create(&part_path)
            .map_err(|e| format!("Cannot create temp file {}: {}", part_path.display(), e))?;
        let mut writer = BufWriter::new(file);
        let mut total = 0usize;
        let res = http_get_stream(&info.download_url, 250 * 1024 * 1024, |chunk| {
            total += chunk.len();
            writer.write_all(chunk).map_err(|e| e.to_string())
        });
        writer.flush().map_err(|e| e.to_string())?;
        if let Err(e) = res {
            let _ = fs::remove_file(&part_path);
            return Err(e);
        }
        if total < 64 * 1024 {
            let _ = fs::remove_file(&part_path);
            return Err("Downloaded MSI file appears truncated.".into());
        }
    }

    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&part_path, &final_path).map_err(|e| e.to_string())?;

    launch_msi_installer(&final_path)?;
    Ok(final_path)
}

fn launch_msi_installer(msi_path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use crate::guard::strip_extended_length_prefix;
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        let cur_exe = env::current_exe()
            .map(strip_extended_length_prefix)
            .ok();
        let msi_str = strip_extended_length_prefix(msi_path.to_path_buf())
            .to_string_lossy()
            .to_string();

        // Preserve custom install folder when upgrading an installed copy
        let install_dir = cur_exe
            .as_ref()
            .and_then(|p| p.parent())
            .filter(|dir| {
                let low = dir.to_string_lossy().to_ascii_lowercase();
                dir.join("assets").is_dir() && !low.contains(r"\target\debug") && !low.contains(r"\target\release")
            })
            .map(|d| d.to_string_lossy().to_string())
            .unwrap_or_default();

        let relaunch_exe = cur_exe
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let parent_pid = std::process::id().to_string();

        // Hidden PowerShell runner: waits for this process to exit, runs msiexec /passive,
        // and automatically relaunches Multi Verse RS.exe once the upgrade completes.
        let ps_script = r#"
if ($env:MVRS_PARENT_PID) {
    Wait-Process -Id ([int]$env:MVRS_PARENT_PID) -Timeout 5 -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 250
$msiArgs = @('/i', ('"' + $env:MVRS_MSI_PATH + '"'), '/passive')
if ($env:MVRS_INSTALL_DIR) {
    $msiArgs += ('INSTALLFOLDER="' + $env:MVRS_INSTALL_DIR + '"')
}
$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) {
    $target = $env:MVRS_RELAUNCH_EXE
    if (-not $target -or -not (Test-Path -LiteralPath $target)) {
        $target = Join-Path $env:ProgramFiles 'Multi Verse RS\Multi Verse RS.exe'
    }
    if (Test-Path -LiteralPath $target) {
        Start-Process -FilePath $target
    }
}
"#;

        Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                ps_script,
            ])
            .env("MVRS_PARENT_PID", &parent_pid)
            .env("MVRS_MSI_PATH", &msi_str)
            .env("MVRS_INSTALL_DIR", &install_dir)
            .env("MVRS_RELAUNCH_EXE", &relaunch_exe)
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .spawn()
            .map_err(|e| format!("Failed to start MSI updater helper: {}", e))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = msi_path;
        Err("MSI installer is only supported on Windows.".into())
    }
}

/// Native Windows HTTPS GET streaming via WinHTTP (supports system proxy, TLS 1.2/1.3, and 302 redirects).
#[cfg(windows)]
fn http_get_stream<F>(url: &str, max_bytes: usize, mut on_chunk: F) -> Result<(), String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    use std::ffi::c_void;
    use windows::core::{HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, URL_COMPONENTS, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };

    struct Handle(*mut c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let url_w: Vec<u16> = url.encode_utf16().collect();
    let mut host_buf = vec![0u16; 256];
    let mut path_buf = vec![0u16; 2048];
    let mut extra_buf = vec![0u16; 1024];

    let mut comps = URL_COMPONENTS {
        dwStructSize: std::mem::size_of::<URL_COMPONENTS>() as u32,
        lpszHostName: PWSTR(host_buf.as_mut_ptr()),
        dwHostNameLength: host_buf.len() as u32,
        lpszUrlPath: PWSTR(path_buf.as_mut_ptr()),
        dwUrlPathLength: path_buf.len() as u32,
        lpszExtraInfo: PWSTR(extra_buf.as_mut_ptr()),
        dwExtraInfoLength: extra_buf.len() as u32,
        ..Default::default()
    };

    unsafe {
        WinHttpCrackUrl(&url_w, 0, &mut comps).map_err(|e| format!("Invalid URL: {}", e))?;

        let host = String::from_utf16_lossy(&host_buf[..comps.dwHostNameLength as usize]);
        let mut full_path = String::from_utf16_lossy(&path_buf[..comps.dwUrlPathLength as usize]);
        if comps.dwExtraInfoLength > 0 {
            full_path.push_str(&String::from_utf16_lossy(
                &extra_buf[..comps.dwExtraInfoLength as usize],
            ));
        }
        if full_path.is_empty() {
            full_path.push('/');
        }

        let ua = HSTRING::from(format!("{}/{}", APP_NAME.replace(' ', "-"), APP_VERSION));
        let h_session = WinHttpOpen(
            &ua,
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if h_session.is_null() {
            return Err("WinHttpOpen failed.".into());
        }
        let _session = Handle(h_session);

        let host_h = HSTRING::from(&host);
        let h_connect = WinHttpConnect(h_session, &host_h, comps.nPort, 0);
        if h_connect.is_null() {
            return Err(format!("WinHttpConnect failed for {}", host));
        }
        let _connect = Handle(h_connect);

        let verb = HSTRING::from("GET");
        let path_h = HSTRING::from(&full_path);
        let flags = if url.starts_with("https://") {
            WINHTTP_FLAG_SECURE
        } else {
            windows::Win32::Networking::WinHttp::WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let h_req = WinHttpOpenRequest(
            h_connect,
            &verb,
            &path_h,
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        );
        if h_req.is_null() {
            return Err("WinHttpOpenRequest failed.".into());
        }
        let _req = Handle(h_req);

        let extra_headers: Vec<u16> = "Accept: application/vnd.github+json\r\n"
            .encode_utf16()
            .collect();
        WinHttpSendRequest(h_req, Some(&extra_headers), None, 0, 0, 0)
            .map_err(|e| format!("Network request failed: {}", e))?;
        WinHttpReceiveResponse(h_req, std::ptr::null_mut())
            .map_err(|e| format!("Network response failed: {}", e))?;

        let mut status_code: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status_code as *mut u32 as *mut c_void),
            &mut status_len,
            std::ptr::null_mut(),
        )
        .map_err(|e| format!("Failed reading HTTP status: {}", e))?;

        if status_code != 200 {
            return Err(format!("HTTP error {}", status_code));
        }

        let mut read_total = 0usize;
        let mut buf = vec![0u8; 65536];
        loop {
            let mut avail = 0u32;
            WinHttpQueryDataAvailable(h_req, &mut avail)
                .map_err(|e| format!("WinHttpQueryDataAvailable error: {}", e))?;
            if avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(buf.len()) as u32;
            let mut actually_read = 0u32;
            WinHttpReadData(
                h_req,
                buf.as_mut_ptr() as *mut c_void,
                to_read,
                &mut actually_read,
            )
            .map_err(|e| format!("WinHttpReadData error: {}", e))?;
            if actually_read == 0 {
                break;
            }
            read_total += actually_read as usize;
            if read_total > max_bytes {
                return Err("Response exceeded maximum allowed size.".into());
            }
            on_chunk(&buf[..actually_read as usize])?;
        }
    }

    Ok(())
}

#[cfg(not(windows))]
fn http_get_stream<F>(_url: &str, _max_bytes: usize, _on_chunk: F) -> Result<(), String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    Err("Auto-update is only supported on Windows.".into())
}
