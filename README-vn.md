<div align="center">

# Multi Verse RS `v2.1.7`

**Chạy nhiều bản clone độc lập của bất kỳ ứng dụng Windows nào — viết lại hoàn toàn bằng Rust.**

[English](README.md) · [Tiếng Việt](README-vn.md)

[![Phiên bản](https://img.shields.io/badge/version-2.1.7-2563eb.svg)](https://github.com/toanbbpro/MultiVerse-RS/releases)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Nền tảng](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4.svg)](#)
[![Giấy phép](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-d97706.svg)](LICENSE)

</div>

---

## ✨ Tính năng nổi bật

- **Môi trường clone cô lập như máy mới**: Chạy nhiều bản sao độc lập của các ứng dụng cài sẵn hoặc portable trên Windows (ví dụ nhiều tài khoản Zalo cùng lúc) với các thư mục `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `HOME`, `TEMP`, `TMP` hoàn toàn tách biệt.
- **Tạo Shortcut Desktop 1-click (`.lnk`)**:
  - Tạo shortcut Windows chuẩn qua Win32 COM (`IShellLinkW` + `IPersistFile`), tự nhận diện đúng đường dẫn Desktop thực tế (kể cả OneDrive Desktop qua `SHGetKnownFolderPath`).
  - Tự chuyển custom icon (`.png`, `.jpg`, `.webp`, `.bmp`, `.svg`) sang `.ico` đa kích thước (`256/64/48/32/16px`) và làm mới icon cache Windows Explorer ngay lập tức.
  - Tự động đồng bộ shortcut khi **Đổi tên**, **Đổi icon**, **Gắn `.exe`**, và tự động xóa khi **Gỡ** clone.
- **Khóa bảo mật riêng cho từng clone (PIN & Windows Hello)**:
  - **Không khóa**: Double-click shortcut ngoài Desktop mở thẳng app clone tức thì (chế độ headless, không bật cửa sổ chính).
  - **Khóa mã PIN**: Hiện popup nhập PIN gọn đẹp đồng bộ theme (hỗ trợ đặt mã PIN riêng cho từng clone hoặc dùng chung PIN chính của Vault).
  - **Khóa Windows Hello**: Gọi trực tiếp hộp thoại Windows Hello gốc của Windows (vân tay / khuôn mặt / PIN Windows qua WinRT `UserConsentVerifier`), tự động fallback sang popup PIN nếu thiết bị chưa bật Windows Hello.
  - Hỗ trợ tùy chọn yêu cầu xác thực cả khi bấm **Mở** bên trong app chính.
- **Bảo mật Vault & Sao lưu dữ liệu**:
  - Mã PIN chính bảo vệ bằng PBKDF2-HMAC-SHA256 (120.000 vòng, so sánh constant-time) + mã dự phòng khôi phục 12 ký tự tự xoay vòng.
  - Mã hóa tệp (`.svpkg`) và sao lưu dữ liệu kèm manifest SHA-256.
  - Tương thích 100% với dữ liệu runtime cũ tại `%LOCALAPPDATA%\SecureVault`.
- **Quét ứng dụng cài sẵn & Quản lý biểu tượng**:
  - Quét Windows Registry (`HKLM`/`HKCU` Uninstall) & Start Menu trên luồng nền mượt mà.
  - Trích xuất icon `.exe` độ phân giải cao (`SHGetImageList` Jumbo/ExtraLarge) và nhúng `.ico` trực tiếp vào tài nguyên PE của tệp `.exe` (`BeginUpdateResourceW`).
- **Song ngữ Anh – Việt & 3 giao diện**: Nút chuyển nhanh **`VI / EN`** ngay trên thanh tiêu đề và trong Cài đặt, hỗ trợ giao diện **Sáng**, **Tối**, và **Nền mờ (Blur)**.
- **Tự động cập nhật (Auto-Update `.msi`)**: Tự kiểm tra bản mới trên GitHub Releases ở luồng nền bằng WinHTTP gốc của Windows (không thêm crate mạng ngoài), tải file `.msi` và chạy `msiexec /passive` nâng cấp đè mà vẫn giữ nguyên toàn bộ clone & mã PIN.

---

## 🛠 Công nghệ sử dụng

| Thành phần | Công nghệ |
|---|---|
| Ngôn ngữ | **Rust** (Edition 2021, tối ưu LTO + strip còn ~6.9 MB, không phụ thuộc DLL ngoài) |
| Giao diện Native | **`eframe` / `egui` 0.31** (`glow` OpenGL) + font hệ thống `Segoe UI` hỗ trợ đầy đủ tiếng Việt |
| Windows API | **`windows` 0.58** (Win32 COM `IShellLinkW`, `IPersistFile`, `SHGetKnownFolderPath`, `SHGetImageList`, Registry, cập nhật PE Resource) |
| Sinh trắc học | **WinRT `Windows.Security.Credentials.UI.UserConsentVerifier`** (Windows Hello gốc) |
| Mã hóa & Băm | **`pbkdf2`**, **`hmac`**, **`sha2`**, **`subtle`**, **`rand`** |
| Đồ họa & Hộp thoại | **`image`**, **`resvg`** (render SVG), **`rfd`** (hộp thoại chọn file/thư mục gốc của Windows) |
| Bộ cài & CI/CD | **WiX Toolset v5** (`.msi`) + **GitHub Actions** tự phát hành khi push tag `v*` |

---

## 🚀 Biên dịch & Sử dụng

### Tự biên dịch từ mã nguồn
```powershell
# Chạy toàn bộ bộ test tích hợp
cargo test

# Build bản Release, nhúng icon và đồng bộ assets ra dist\Multi Verse RS\
.\release_build.bat
```

### Tự động xuất bộ cài `.msi` (GitHub Actions)
Chỉ cần tạo và push tag dạng `v*`, workflow `.github/workflows/release-msi.yml` sẽ tự chạy test, build bản Release, đóng gói `MultiVerseRS_<tag>_x64.msi` bằng WiX v5 và đăng lên **GitHub Releases**:
```powershell
git tag v2.1.7
git push origin v2.1.7
```

### Tham số dòng lệnh (CLI)
- `"Multi Verse RS.exe" --launch-app "<app_id>"` — Khởi chạy trực tiếp bản clone `<app_id>` (hiện popup PIN / Windows Hello nếu có khóa riêng).
- `"Multi Verse RS.exe" --runtime-dir "<dir>"` — Chỉ định thư mục dữ liệu runtime tùy chọn (mặc định: `%LOCALAPPDATA%\SecureVault`).
- `"Multi Verse RS.exe" --embed-icon "<target.exe>" "<icon.ico>"` — Nhúng biểu tượng `.ico` vào tài nguyên PE của tệp `.exe`.

---

## 📄 Giấy phép

Phát hành theo **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`). Miễn phí sử dụng cho mục đích cá nhân và phi thương mại; nghiêm cấm sử dụng cho mục đích thương mại khi chưa được phép.

`Required Notice: Copyright (c) 2026 toanbbpro (https://github.com/toanbbpro/MultiVerse-RS)`

---

## ⭐ Star History

<a href="https://www.star-history.com/#toanbbpro/MultiVerse-RS&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=toanbbpro/MultiVerse-RS&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=toanbbpro/MultiVerse-RS&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=toanbbpro/MultiVerse-RS&type=Date" />
 </picture>
</a>
