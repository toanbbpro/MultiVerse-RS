use multi_verse_rs::auth::{AppLockMode, WindowsHelloAuthenticator, WindowsHelloVerifyResult};
use multi_verse_rs::controller::SecureVaultController;
use multi_verse_rs::i18n::Lang;
use multi_verse_rs::vault::exe_icon::convert_image_to_ico;
use multi_verse_rs::vault::shortcut::{read_windows_lnk, sanitize_shortcut_stem};
use multi_verse_rs::{
    launch_clone_from_shortcut_with_hooks, parse_cli_args, CliAction, ShortcutLaunchOutcome,
    APP_NAME, APP_VERSION,
};
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

#[test]
fn test_pin_recovery_and_change_pin() {
    let tmp = TempDir::new().unwrap();
    let ctrl = SecureVaultController::new(tmp.path().join("rt"), tmp.path());

    let setup = ctrl.setup_pin("1234").expect("setup_pin failed");
    assert!(setup.unlocked);
    assert!(!setup.recovery_code.is_empty());

    // Lock and test wrong/right PIN
    ctrl.lock_vault(true);
    assert!(!ctrl.is_unlocked());
    assert!(ctrl.unlock_with_pin("0000").is_err());
    assert!(ctrl.unlock_with_pin("1234").is_ok());
    assert!(ctrl.is_unlocked());

    // Change PIN
    assert!(ctrl.change_pin("9999", "5678").is_err());
    assert!(ctrl.change_pin("1234", "5678").is_ok());
    ctrl.lock_vault(true);
    assert!(ctrl.unlock_with_pin("1234").is_err());
    assert!(ctrl.unlock_with_pin("5678").is_ok());

    // Reset with recovery code
    ctrl.lock_vault(true);
    let reset = ctrl
        .reset_pin_with_recovery(&setup.recovery_code, "4321")
        .expect("recovery reset failed");
    assert!(reset.unlocked);
    assert!(!reset.recovery_code.is_empty());
    assert_ne!(reset.recovery_code, setup.recovery_code);

    // Main lock screen Windows Hello unlock state transition
    ctrl.lock_vault(true);
    assert!(!ctrl.is_unlocked());
    let hello_unlock = ctrl.unlock_after_external_auth();
    assert!(hello_unlock.unlocked);
    assert!(ctrl.is_unlocked());

    // Verify PBKDF2-SHA256 deterministic output (matches Python hashlib.pbkdf2_hmac)
    let h1 = WindowsHelloAuthenticator::hash_secret("1234", "salt_abc");
    let h2 = WindowsHelloAuthenticator::hash_secret("1234", "salt_abc");
    assert_eq!(h1.len(), 64);
    assert_eq!(h1, h2);
}

#[test]
fn test_crypto_encrypt_decrypt_and_backup() {
    let tmp = TempDir::new().unwrap();
    let src_file = tmp.path().join("secret_vi.txt");
    // > 64KB to test multi-chunk encryption/decryption
    let payload = "Nội dung bí mật Multi Verse RS v2.0.0 — UTF-8!\n".repeat(2500);
    fs::write(&src_file, payload.as_bytes()).unwrap();

    let export_dir = tmp.path().join("exported");
    let backup_dir = tmp.path().join("backup");

    let ctrl = SecureVaultController::new(tmp.path().join("rt_crypto"), tmp.path());
    ctrl.setup_pin("1234").unwrap();

    let imp = ctrl.import_file(src_file.to_str().unwrap()).unwrap();
    assert_eq!(imp.original_name, "secret_vi.txt");
    assert_eq!(ctrl.list_items().unwrap().len(), 1);

    let exp = ctrl
        .export_item(&imp.item, export_dir.to_str().unwrap())
        .unwrap();
    let restored = fs::read_to_string(&exp.exported_to).unwrap();
    assert_eq!(restored, payload);

    let bkp = ctrl.run_backup(backup_dir.to_str().unwrap(), false).unwrap();
    assert!(Path::new(&bkp.manifest).is_file());
    assert!(backup_dir.join("items").join(&imp.item).is_file());
}

#[test]
fn test_png_and_svg_to_ico_conversion() {
    let tmp = TempDir::new().unwrap();

    // 1. PNG -> ICO
    let png_path = tmp.path().join("custom.png");
    let img = RgbaImage::from_pixel(64, 64, Rgba([37, 99, 235, 255]));
    DynamicImage::ImageRgba8(img)
        .save_with_format(&png_path, ImageFormat::Png)
        .unwrap();

    let ico_from_png = tmp.path().join("from_png.ico");
    convert_image_to_ico(&png_path, &ico_from_png).unwrap();
    let data = fs::read(&ico_from_png).unwrap();
    assert!(data.len() > 6 + 5 * 16);
    assert_eq!(u16::from_le_bytes([data[0], data[1]]), 0); // reserved
    assert_eq!(u16::from_le_bytes([data[2], data[3]]), 1); // type = ICO
    assert_eq!(u16::from_le_bytes([data[4], data[5]]), 5); // 256, 64, 48, 32, 16

    // 2. SVG -> ICO
    let svg_path = tmp.path().join("custom.svg");
    fs::write(
        &svg_path,
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#2563eb"/></svg>"##,
    )
    .unwrap();

    let ico_from_svg = tmp.path().join("from_svg.ico");
    convert_image_to_ico(&svg_path, &ico_from_svg).unwrap();
    let sdata = fs::read(&ico_from_svg).unwrap();
    assert_eq!(u16::from_le_bytes([sdata[2], sdata[3]]), 1);
    assert_eq!(u16::from_le_bytes([sdata[4], sdata[5]]), 5);
}

#[test]
fn test_desktop_shortcut_create_sync_icon_rename_and_remove() {
    let tmp = TempDir::new().unwrap();
    let desktop_dir = tmp.path().join("Desktop");
    fs::create_dir_all(&desktop_dir).unwrap();

    let fake_exe = tmp.path().join("MyPortableTool.exe");
    fs::write(&fake_exe, b"MZ_FAKE_BINARY").unwrap();

    let rt_dir = tmp.path().join("rt_shortcuts");
    let ctrl = SecureVaultController::new(&rt_dir, tmp.path());
    ctrl.set_desktop_dir_override(desktop_dir.clone());
    ctrl.set_runtime_dir_override_for_shortcuts(rt_dir.clone());
    ctrl.setup_pin("5678").unwrap();

    let reg = ctrl
        .install_or_register_app(
            &format!("\"{}\"", fake_exe.display()),
            "Zalo Công Việc 796",
            "portable_copy",
            false,
            "",
            false,
            false,
        )
        .unwrap();
    let aid = reg.app.app_id.clone();
    assert!(!aid.is_empty());

    // Create Desktop shortcut
    let lnk_path = ctrl.create_app_desktop_shortcut(&aid).unwrap();
    assert!(lnk_path.is_file(), "Shortcut file must exist on Desktop");
    assert!(lnk_path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .contains("Zalo Công Việc 796"));

    // Read back real Windows `.lnk` via COM
    let readback = read_windows_lnk(&lnk_path).unwrap();
    assert!(
        readback.arguments.contains(&format!("--launch-app \"{}\"", aid)),
        "Shortcut arguments were: {}",
        readback.arguments
    );
    assert!(!readback.target_path.is_empty());

    let listed = ctrl.list_vault_apps().unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].desktop_shortcut_exists);

    // Pick custom PNG icon -> should auto-convert to `.ico` and sync `.lnk` IconLocation
    let png_path = tmp.path().join("avatar.png");
    let img = RgbaImage::from_pixel(64, 64, Rgba([22, 163, 74, 255]));
    DynamicImage::ImageRgba8(img)
        .save_with_format(&png_path, ImageFormat::Png)
        .unwrap();
    let _ = ctrl
        .set_custom_app_icon(&aid, &png_path, &reg.app.exe_path)
        .unwrap();

    let readback_after_icon = read_windows_lnk(&lnk_path).unwrap();
    assert!(
        readback_after_icon
            .icon_path
            .to_ascii_lowercase()
            .ends_with("_shortcut.ico"),
        "Expected converted .ico path, got: {}",
        readback_after_icon.icon_path
    );
    assert!(Path::new(&readback_after_icon.icon_path).is_file());

    // Rename app -> old `.lnk` should be removed and new `.lnk` auto-created
    let renamed = ctrl.rename_vault_app(&aid, "Zalo Cá Nhân 999").unwrap();
    assert_eq!(renamed.name, "Zalo Cá Nhân 999");
    assert!(!lnk_path.exists(), "Old shortcut should be removed after rename");
    let new_lnk = PathBuf::from(&renamed.desktop_shortcut_path);
    assert!(new_lnk.is_file(), "New renamed shortcut should exist");
    assert!(new_lnk
        .file_name()
        .unwrap()
        .to_string_lossy()
        .contains("Zalo Cá Nhân 999"));

    // Remove app -> Desktop shortcut & lock config should be cleaned up automatically
    ctrl.remove_vault_app(&aid, true).unwrap();
    assert!(!new_lnk.exists(), "Shortcut should be deleted when app is removed");
    assert!(ctrl.list_vault_apps().unwrap().is_empty());
}

#[test]
fn test_per_clone_lock_pin_and_windows_hello_shortcut_flow() {
    let tmp = TempDir::new().unwrap();
    let rt_dir = tmp.path().join("rt_locks");
    let ctrl = SecureVaultController::new(&rt_dir, tmp.path());
    ctrl.setup_pin("1234").unwrap();

    // Use real Windows cmd.exe with `/c exit 0` so actual isolated spawning works cleanly
    let cmd_exe = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    assert!(cmd_exe.is_file());

    let reg = ctrl
        .install_or_register_app(
            cmd_exe.to_str().unwrap(),
            "Clone Test App",
            "app",
            false,
            "/c exit 0",
            false,
            false,
        )
        .unwrap();
    let aid = reg.app.app_id;

    // 1. Mode None: launches directly without calling Hello or PIN
    let mut hello_called = false;
    let mut pin_called = false;
    let out = launch_clone_from_shortcut_with_hooks(
        &rt_dir,
        &aid,
        |_| {
            hello_called = true;
            unreachable!()
        },
        |_, _, _, _, _, _, _| {
            pin_called = true;
            unreachable!()
        },
    );
    assert!(matches!(out, ShortcutLaunchOutcome::Launched { .. }));
    assert!(!hello_called && !pin_called);

    // 2. Mode Pin (custom PIN "9876" != Vault PIN "1234")
    ctrl.set_app_lock_config(&aid, AppLockMode::Pin, Some("9876"), false, false)
        .unwrap();
    assert!(!ctrl.verify_app_pin(&aid, "1234"));
    assert!(ctrl.verify_app_pin(&aid, "9876"));

    // Ensure custom PIN is hashed, never plain-text in app_locks.json
    let locks_raw = fs::read_to_string(rt_dir.join("auth").join("app_locks.json")).unwrap();
    assert!(!locks_raw.contains("9876"));

    // User cancels PIN dialog -> Canceled
    let out_cancel = launch_clone_from_shortcut_with_hooks(
        &rt_dir,
        &aid,
        |_| unreachable!(),
        |_, _, _, _, _, _, _| false,
    );
    assert_eq!(out_cancel, ShortcutLaunchOutcome::Canceled);

    // User enters correct custom PIN -> Launched
    let out_ok = launch_clone_from_shortcut_with_hooks(
        &rt_dir,
        &aid,
        |_| unreachable!(),
        |auth, app_id, _, _, _, _, _| auth.verify_app_pin(app_id, "9876"),
    );
    assert!(matches!(out_ok, ShortcutLaunchOutcome::Launched { .. }));

    // 3. Mode Pin (shared Vault PIN "1234")
    ctrl.set_app_lock_config(&aid, AppLockMode::Pin, None, true, true)
        .unwrap();
    assert!(ctrl.verify_app_pin(&aid, "1234"));
    assert!(!ctrl.verify_app_pin(&aid, "9876"));
    assert!(ctrl.get_app_lock_config(&aid).require_in_app);

    // 4. Mode WindowsHello: Verified -> Launched immediately without PIN prompt
    ctrl.set_app_lock_config(&aid, AppLockMode::WindowsHello, None, true, false)
        .unwrap();
    let mut pin_fallback_invoked = false;
    let out_hello_ok = launch_clone_from_shortcut_with_hooks(
        &rt_dir,
        &aid,
        |_| WindowsHelloVerifyResult {
            verified: true,
            canceled: false,
            unavailable: false,
            status: "Verified".into(),
            message: "OK".into(),
        },
        |_, _, _, _, _, _, _| {
            pin_fallback_invoked = true;
            false
        },
    );
    assert!(matches!(out_hello_ok, ShortcutLaunchOutcome::Launched { .. }));
    assert!(!pin_fallback_invoked);

    // 5. Mode WindowsHello: Canceled -> Canceled without PIN prompt
    let out_hello_cancel = launch_clone_from_shortcut_with_hooks(
        &rt_dir,
        &aid,
        |_| WindowsHelloVerifyResult {
            verified: false,
            canceled: true,
            unavailable: false,
            status: "Canceled".into(),
            message: "Canceled".into(),
        },
        |_, _, _, _, _, _, _| unreachable!("Should not fallback when user canceled"),
    );
    assert_eq!(out_hello_cancel, ShortcutLaunchOutcome::Canceled);

    // 6. Mode WindowsHello: Unavailable -> Falls back to PIN popup with allow_hello_retry=true
    let mut saw_fallback_note = false;
    let mut saw_allow_retry = false;
    let out_hello_fallback = launch_clone_from_shortcut_with_hooks(
        &rt_dir,
        &aid,
        |_| WindowsHelloVerifyResult {
            verified: false,
            canceled: false,
            unavailable: true,
            status: "DeviceNotPresent".into(),
            message: "Máy chưa có thiết bị Windows Hello.".into(),
        },
        |auth, app_id, _, _, _, note, allow_retry| {
            saw_fallback_note = note.is_some();
            saw_allow_retry = allow_retry;
            auth.verify_app_pin(app_id, "1234")
        },
    );
    assert!(saw_fallback_note);
    assert!(saw_allow_retry);
    assert!(matches!(
        out_hello_fallback,
        ShortcutLaunchOutcome::Launched { .. }
    ));

    // Toggle per-clone auto_start_windows (runs on Windows startup without unlocking Vault)
    let rec_on = ctrl
        .update_app_startup_options(&aid, None, Some(true))
        .expect("enable auto_start_windows");
    assert!(rec_on.auto_start_windows);
    let rec_off = ctrl
        .update_app_startup_options(&aid, None, Some(false))
        .expect("disable auto_start_windows");
    assert!(!rec_off.auto_start_windows);

    // Removing app cleans up app_locks.json
    ctrl.remove_vault_app(&aid, true).unwrap();
    assert_eq!(ctrl.get_app_lock_config(&aid).mode, AppLockMode::None);
}

#[test]
fn test_cli_parsing_and_sanitize_and_windows_hello_probe() {
    assert_eq!(
        parse_cli_args(&["app.exe".into()]),
        CliAction::RunGui {
            runtime_dir: None,
            start_minimized: false,
        }
    );
    assert_eq!(
        parse_cli_args(&["app.exe".into(), "--minimized".into()]),
        CliAction::RunGui {
            runtime_dir: None,
            start_minimized: true,
        }
    );
    assert_eq!(
        parse_cli_args(&["app.exe".into(), "--hidden".into()]),
        CliAction::RunGui {
            runtime_dir: None,
            start_minimized: true,
        }
    );
    assert_eq!(
        parse_cli_args(&[
            "app.exe".into(),
            "--launch-app".into(),
            "zalo_796".into(),
            "--runtime-dir".into(),
            r"C:\Temp\SV".into(),
        ]),
        CliAction::LaunchApp {
            app_id: "zalo_796".into(),
            runtime_dir: Some(PathBuf::from(r"C:\Temp\SV")),
        }
    );

    assert_eq!(sanitize_shortcut_stem("Zalo: <796>*?", "fallback"), "Zalo_ _796___");
    assert_eq!(sanitize_shortcut_stem("CON", "fallback"), "CON_app");
    assert_eq!(sanitize_shortcut_stem("   ...", "my_app"), "my_app");

    // Brand identity, version & i18n check
    assert_eq!(APP_NAME, "Multi Verse RS");
    assert_eq!(APP_VERSION, "2.2.0");
    assert_eq!(Lang::Vi.t("Mở", "Open"), "Mở");
    assert_eq!(Lang::En.t("Mở", "Open"), "Open");
    assert_eq!(Lang::Vi.toggled(), Lang::En);

    // Updater semver comparison tests
    use multi_verse_rs::updater::{is_newer_version, parse_semver};
    assert_eq!(parse_semver("v2.1.0"), Some((2, 1, 0)));
    assert_eq!(parse_semver("2.1"), Some((2, 1, 0)));
    assert_eq!(parse_semver("v2.1.0-rc1"), Some((2, 1, 0)));
    assert!(is_newer_version("v2.1.0", "2.0.0"));
    assert!(is_newer_version("v3.0.0", "2.1.0"));
    assert!(!is_newer_version("v2.1.0", "2.1.0"));
    assert!(!is_newer_version("v2.0.9", "2.1.0"));

    let tmp_lang = TempDir::new().unwrap();
    assert_eq!(Lang::load_from_runtime(tmp_lang.path()), Lang::Vi);
    Lang::En.save_to_runtime(tmp_lang.path());
    assert_eq!(Lang::load_from_runtime(tmp_lang.path()), Lang::En);

    let ctrl_pref = SecureVaultController::new(tmp_lang.path(), tmp_lang.path());
    assert!(!ctrl_pref.load_start_hidden());
    ctrl_pref.save_start_hidden(true);
    assert!(ctrl_pref.load_start_hidden());
    ctrl_pref.save_start_hidden(false);
    assert!(!ctrl_pref.load_start_hidden());

    // Live native WinRT Windows Hello availability probe (read-only, no UI)
    let hello = WindowsHelloAuthenticator::check_windows_hello_availability(Lang::En);
    assert!(!hello.status.is_empty());
    assert!(!hello.reason.is_empty());
}

#[test]
fn test_isolated_sandbox_env_real_process_and_exe_icon_extraction() {
    use multi_verse_rs::vault::exe_icon::extract_exe_icon_rgba;
    use multi_verse_rs::vault::shortcut::get_desktop_dir;

    let tmp = TempDir::new().unwrap();
    let rt_dir = tmp.path().join("rt_env_check");
    let ctrl = SecureVaultController::new(&rt_dir, tmp.path());
    ctrl.setup_pin("1234").unwrap();

    let out_file = tmp.path().join("env_dump.txt");
    let cmd_exe = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    let args = format!(
        "/c echo %USERPROFILE%^|%APPDATA%^|%LOCALAPPDATA%^|%SECUREVAULT_SANDBOX%^|%SECUREVAULT_APP_ID% > \"{}\"",
        out_file.display()
    );

    let reg = ctrl
        .install_or_register_app(
            cmd_exe.to_str().unwrap(),
            "Env Probe Clone",
            "app",
            false,
            &args,
            false,
            false,
        )
        .unwrap();
    let aid = reg.app.app_id;

    let launch = ctrl.launch_vault_app(&aid).unwrap();
    assert!(launch.pid > 0);

    // Wait briefly for cmd.exe to write the isolated env dump
    for _ in 0..30 {
        if out_file.is_file() && fs::metadata(&out_file).map(|m| m.len()).unwrap_or(0) > 10 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let dumped = fs::read_to_string(&out_file).expect("cmd.exe should have written env dump");
    let parts: Vec<&str> = dumped.trim().split('|').collect();
    assert_eq!(parts.len(), 5, "Unexpected env dump: {}", dumped);
    let expected_prof = rt_dir
        .join("storage")
        .join("apps")
        .join("profiles")
        .join(&aid);
    assert!(
        parts[0]
            .to_ascii_lowercase()
            .ends_with(&format!(r"profiles\{}", aid)),
        "USERPROFILE was not isolated: {}",
        parts[0]
    );
    assert!(
        parts[1]
            .to_ascii_lowercase()
            .ends_with(&format!(r"profiles\{}\appdata\roaming", aid)),
        "APPDATA was not isolated: {}",
        parts[1]
    );
    assert!(
        parts[2]
            .to_ascii_lowercase()
            .ends_with(&format!(r"profiles\{}\appdata\local", aid)),
        "LOCALAPPDATA was not isolated: {}",
        parts[2]
    );
    assert_eq!(parts[3].trim(), "1");
    assert_eq!(parts[4].trim(), aid);
    assert!(expected_prof.join("AppData").join("Roaming").is_dir());

    // Real Windows Desktop path resolution
    let desktop = get_desktop_dir();
    assert!(desktop.is_dir(), "Desktop dir must exist: {}", desktop.display());

    // Real HICON extraction from Windows explorer.exe
    let explorer = PathBuf::from(r"C:\Windows\explorer.exe");
    if explorer.is_file() {
        let icon = extract_exe_icon_rgba(&explorer, 48).expect("Should extract explorer.exe icon");
        assert_eq!(icon.0, 48);
        assert_eq!(icon.1, 48);
        assert_eq!(icon.2.len(), 48 * 48 * 4);
        assert!(icon.2.iter().any(|&b| b != 0), "Extracted icon should not be all zeros");
    }

    // Real InstalledAppsScanner smoke test
    let scanned = ctrl.scan_installed_apps("", true, false, false).unwrap();
    assert!(!scanned.is_empty(), "Should detect installed Windows apps");
}

#[test]
#[ignore]
fn test_live_github_update_check() {
    use multi_verse_rs::updater::check_for_update;
    let upd = check_for_update("1.0.0")
        .expect("Live WinHTTP request to GitHub Releases failed")
        .expect("Expected v2.0.0+ release to be newer than 1.0.0");
    assert!(upd.msi_name.ends_with(".msi"), "Unexpected asset: {}", upd.msi_name);
    assert!(upd.download_url.starts_with("https://github.com/"));
    println!("Live update check OK: {} -> {} ({} bytes)", upd.tag, upd.msi_name, upd.size_bytes);
}
