use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, RgbaImage};
use std::fs;
use std::io::Cursor;
use std::path::Path;

/// Decodes RGBA8 pixels from in-memory image bytes (PNG, ICO, etc.) resized to fit `target_size`.
pub fn load_image_bytes_as_rgba(bytes: &[u8], target_size: u32) -> Option<(u32, u32, Vec<u8>)> {
    let img = image::load_from_memory(bytes).ok()?;
    let resized = resize_square_contain(&img, target_size);
    let (w, h) = resized.dimensions();
    Some((w, h, resized.into_raw()))
}

/// Decodes a custom icon file (PNG, JPG, ICO, BMP, WEBP, SVG) into RGBA8 pixels resized to fit `target_size`.
pub fn load_image_as_rgba(path: &Path, target_size: u32) -> Option<(u32, u32, Vec<u8>)> {
    if !path.is_file() {
        return None;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if ext == "svg" {
        let raw = fs::read(path).ok()?;
        return render_svg_bytes_rgba(&raw, target_size);
    }

    let img = image::open(path).ok()?;
    let resized = resize_square_contain(&img, target_size);
    let (w, h) = resized.dimensions();
    Some((w, h, resized.into_raw()))
}

/// Renders an SVG byte slice (optionally replacing `currentColor`) to an RGBA8 square buffer.
pub fn render_svg_bytes_rgba(svg_bytes: &[u8], size: u32) -> Option<(u32, u32, Vec<u8>)> {
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(svg_bytes, &opt).ok()?;
    let mut pixmap = resvg::tiny_skia::Pixmap::new(size, size)?;
    let tree_size = tree.size();
    let sx = size as f32 / tree_size.width().max(1.0);
    let sy = size as f32 / tree_size.height().max(1.0);
    let scale = sx.min(sy);
    let tx = (size as f32 - tree_size.width() * scale) * 0.5;
    let ty = (size as f32 - tree_size.height() * scale) * 0.5;
    let transform = resvg::tiny_skia::Transform::from_scale(scale, scale).post_translate(tx, ty);
    resvg::render(&tree, transform, &mut pixmap.as_mut());

    // resvg outputs premultiplied RGBA; un-premultiply for standard RGBA textures / PNG encoding
    let mut rgba = pixmap.data().to_vec();
    for px in rgba.chunks_exact_mut(4) {
        let a = px[3];
        if a > 0 && a < 255 {
            let af = a as f32 / 255.0;
            px[0] = ((px[0] as f32 / af).min(255.0)) as u8;
            px[1] = ((px[1] as f32 / af).min(255.0)) as u8;
            px[2] = ((px[2] as f32 / af).min(255.0)) as u8;
        }
    }
    Some((size, size, rgba))
}

/// Renders a colored SVG icon from disk (replacing `currentColor` with `hex_color`).
pub fn render_colored_svg_file(
    svg_path: &Path,
    hex_color: &str,
    size: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    let raw = fs::read_to_string(svg_path).ok()?;
    let colored = raw.replace("currentColor", hex_color);
    render_svg_bytes_rgba(colored.as_bytes(), size)
}

fn resize_square_contain(img: &DynamicImage, size: u32) -> RgbaImage {
    let resized = img.resize(size, size, FilterType::Lanczos3).to_rgba8();
    if resized.width() == size && resized.height() == size {
        return resized;
    }
    let mut canvas = RgbaImage::new(size, size);
    let ox = (size.saturating_sub(resized.width())) / 2;
    let oy = (size.saturating_sub(resized.height())) / 2;
    image::imageops::overlay(&mut canvas, &resized, ox as i64, oy as i64);
    canvas
}

/// Converts any supported image (.png, .jpg, .webp, .bmp, .svg, .ico) into a crisp
/// multi-resolution Windows `.ico` file (Vista+ PNG-in-ICO format: 256, 64, 48, 32, 16 px).
pub fn convert_image_to_ico(src_path: &Path, dst_ico_path: &Path) -> Result<(), String> {
    let ext = src_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if ext == "ico" {
        if let Some(parent) = dst_ico_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if src_path != dst_ico_path {
            fs::copy(src_path, dst_ico_path).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let base_img: DynamicImage = if ext == "svg" {
        let raw = fs::read(src_path).map_err(|e| format!("Không đọc được tệp SVG: {}", e))?;
        let (w, h, rgba) = render_svg_bytes_rgba(&raw, 256)
            .ok_or_else(|| "Không thể render tệp SVG sang biểu tượng.".to_string())?;
        let rgba_img = RgbaImage::from_raw(w, h, rgba)
            .ok_or_else(|| "Dữ liệu ảnh SVG không hợp lệ.".to_string())?;
        DynamicImage::ImageRgba8(rgba_img)
    } else {
        image::open(src_path).map_err(|e| format!("Không thể mở tệp ảnh biểu tượng: {}", e))?
    };

    let sizes: &[u32] = &[256, 64, 48, 32, 16];
    let mut entries: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        let sq = resize_square_contain(&base_img, sz);
        if sz >= 256 {
            let mut cursor = Cursor::new(Vec::new());
            DynamicImage::ImageRgba8(sq)
                .write_to(&mut cursor, ImageFormat::Png)
                .map_err(|e| format!("Lỗi nén PNG cho kích thước {}px: {}", sz, e))?;
            entries.push((sz, cursor.into_inner()));
        } else {
            entries.push((sz, encode_ico_dib_32bpp(&sq)));
        }
    }

    let ico_bytes = build_png_ico_bytes(&entries);
    if let Some(parent) = dst_ico_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(dst_ico_path, ico_bytes).map_err(|e| format!("Không thể ghi tệp .ico: {}", e))
}

/// Encodes an RGBA image as a standard Windows 32-bit BGRA DIB + 1bpp AND mask frame
/// for maximum compatibility with Windows Shell, Taskbar, MSI, and Win32 LoadIcon APIs.
fn encode_ico_dib_32bpp(img: &RgbaImage) -> Vec<u8> {
    let w = img.width();
    let h = img.height();
    let and_stride = ((w + 31) / 32) * 4;
    let xor_size = w * h * 4;
    let and_size = and_stride * h;
    let mut out = Vec::with_capacity(40 + (xor_size + and_size) as usize);

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(w as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&((h * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    out.extend_from_slice(&(xor_size + and_size).to_le_bytes()); // biSizeImage
    out.extend_from_slice(&[0u8; 16]); // XPels, YPels, ClrUsed, ClrImportant

    // XOR bitmap: bottom-up BGRA
    for y in (0..h).rev() {
        for x in 0..w {
            let p = img.get_pixel(x, y);
            out.push(p[2]); // B
            out.push(p[1]); // G
            out.push(p[0]); // R
            out.push(p[3]); // A
        }
    }

    // AND mask: bottom-up 1bpp padded to 4-byte boundary (1 = transparent)
    for y in (0..h).rev() {
        let mut row = vec![0u8; and_stride as usize];
        for x in 0..w {
            if img.get_pixel(x, y)[3] == 0 {
                row[(x / 8) as usize] |= 0x80 >> (x & 7);
            }
        }
        out.extend_from_slice(&row);
    }

    out
}

/// Builds a valid Windows ICO file containing PNG-compressed frames.
pub fn build_png_ico_bytes(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let count = entries.len() as u16;
    let mut out = Vec::new();
    // ICONDIR: reserved(2)=0, type(2)=1, count(2)
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + (entries.len() as u32) * 16;
    for (sz, data) in entries {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0u8); // bColorCount
        out.push(0u8); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // dwBytesInRes
        out.extend_from_slice(&offset.to_le_bytes()); // dwImageOffset
        offset += data.len() as u32;
    }
    for (_, data) in entries {
        out.extend_from_slice(data);
    }
    out
}

/// Extracts the high-resolution icon of a Windows `.exe` as RGBA8 pixels.
pub fn extract_exe_icon_rgba(exe_path: &Path, target_size: u32) -> Option<(u32, u32, Vec<u8>)> {
    #[cfg(windows)]
    {
        if !exe_path.is_file() {
            return None;
        }
        unsafe {
            let hicon = extract_highres_shell_hicon(exe_path)
                .or_else(|| extract_icon_ex_hicon(exe_path))?;
            let result = hicon_to_rgba(hicon, target_size);
            let _ = windows::Win32::UI::WindowsAndMessaging::DestroyIcon(hicon);
            result
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, target_size);
        None
    }
}

#[cfg(windows)]
unsafe fn extract_highres_shell_hicon(
    exe_path: &Path,
) -> Option<windows::Win32::UI::WindowsAndMessaging::HICON> {
    use std::mem::size_of;
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
    use windows::Win32::UI::Controls::{IImageList, ILD_TRANSPARENT};
    use windows::Win32::UI::Shell::{
        SHGetFileInfoW, SHGetImageList, SHFILEINFOW, SHGFI_SYSICONINDEX, SHIL_EXTRALARGE,
        SHIL_JUMBO,
    };

    let wide = HSTRING::from(exe_path.as_os_str());
    let mut sfi = SHFILEINFOW::default();
    let ret = SHGetFileInfoW(
        &wide,
        FILE_FLAGS_AND_ATTRIBUTES(0),
        Some(&mut sfi),
        size_of::<SHFILEINFOW>() as u32,
        SHGFI_SYSICONINDEX,
    );
    if ret == 0 || sfi.iIcon < 0 {
        return None;
    }

    for shil in [SHIL_JUMBO as i32, SHIL_EXTRALARGE as i32] {
        if let Ok(iml) = SHGetImageList::<IImageList>(shil) {
            if let Ok(hicon) = iml.GetIcon(sfi.iIcon, ILD_TRANSPARENT.0) {
                if !hicon.is_invalid() {
                    return Some(hicon);
                }
            }
        }
    }
    None
}

#[cfg(windows)]
unsafe fn extract_icon_ex_hicon(
    exe_path: &Path,
) -> Option<windows::Win32::UI::WindowsAndMessaging::HICON> {
    use windows::core::HSTRING;
    use windows::Win32::UI::Shell::ExtractIconExW;
    use windows::Win32::UI::WindowsAndMessaging::HICON;

    let wide = HSTRING::from(exe_path.as_os_str());
    let mut large = HICON::default();
    let count = ExtractIconExW(&wide, 0, Some(&mut large), None, 1);
    if count > 0 && !large.is_invalid() {
        Some(large)
    } else {
        None
    }
}

#[cfg(windows)]
unsafe fn hicon_to_rgba(
    hicon: windows::Win32::UI::WindowsAndMessaging::HICON,
    target_size: u32,
) -> Option<(u32, u32, Vec<u8>)> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetIconInfo, ICONINFO};

    let mut info = ICONINFO::default();
    if GetIconInfo(hicon, &mut info).is_err() {
        return None;
    }

    let result = (|| -> Option<(u32, u32, Vec<u8>)> {
        let hbm = if !info.hbmColor.is_invalid() {
            info.hbmColor
        } else {
            info.hbmMask
        };
        if hbm.is_invalid() {
            return None;
        }
        let mut bmp = BITMAP::default();
        if GetObjectW(
            hbm,
            size_of::<BITMAP>() as i32,
            Some(&mut bmp as *mut _ as *mut c_void),
        ) == 0
        {
            return None;
        }
        let width = bmp.bmWidth.unsigned_abs();
        let height = bmp.bmHeight.unsigned_abs();
        if width == 0 || height == 0 || width > 1024 || height > 1024 {
            return None;
        }

        let hdc = CreateCompatibleDC(None);
        if hdc.is_invalid() {
            return None;
        }

        let mut bi = BITMAPINFO::default();
        bi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = width as i32;
        bi.bmiHeader.biHeight = -(height as i32); // top-down DIB
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB.0;

        let mut pixels = vec![0u8; (width * height * 4) as usize];
        let lines = GetDIBits(
            hdc,
            hbm,
            0,
            height,
            Some(pixels.as_mut_ptr() as *mut c_void),
            &mut bi,
            DIB_RGB_COLORS,
        );
        let _ = DeleteDC(hdc);
        if lines == 0 {
            return None;
        }

        // Convert BGRA -> RGBA and handle icons without alpha channel
        let has_alpha = pixels.chunks_exact(4).any(|px| px[3] != 0);
        for px in pixels.chunks_exact_mut(4) {
            px.swap(0, 2); // B <-> R
            if !has_alpha {
                px[3] = 255;
            }
        }

        let rgba_img = RgbaImage::from_raw(width, height, pixels)?;
        let resized = resize_square_contain(&DynamicImage::ImageRgba8(rgba_img), target_size);
        let (rw, rh) = resized.dimensions();
        Some((rw, rh, resized.into_raw()))
    })();

    if !info.hbmColor.is_invalid() {
        let _ = DeleteObject(info.hbmColor);
    }
    if !info.hbmMask.is_invalid() {
        let _ = DeleteObject(info.hbmMask);
    }
    result
}

/// Parses a Windows `.ico` file into individual icon frames and a `GRPICONDIR` resource block.
fn parse_ico(ico_path: &Path) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    let data = fs::read(ico_path).map_err(|e| format!("Không thể đọc tệp .ico: {}", e))?;
    if data.len() < 6 {
        return Err("Tệp .ico không hợp lệ (quá ngắn).".into());
    }
    let reserved = u16::from_le_bytes([data[0], data[1]]);
    let ico_type = u16::from_le_bytes([data[2], data[3]]);
    let count = u16::from_le_bytes([data[4], data[5]]);
    if reserved != 0 || ico_type != 1 || count < 1 {
        return Err("Định dạng header .ico không hợp lệ.".into());
    }

    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(count as usize);
    let mut grp: Vec<u8> = Vec::with_capacity(6 + (count as usize) * 14);
    grp.extend_from_slice(&0u16.to_le_bytes());
    grp.extend_from_slice(&1u16.to_le_bytes());
    grp.extend_from_slice(&count.to_le_bytes());

    for idx in 0..(count as usize) {
        let off = 6 + idx * 16;
        if off + 16 > data.len() {
            return Err("Bảng thư mục .ico bị thiếu dữ liệu.".into());
        }
        let width = data[off];
        let height = data[off + 1];
        let color_count = data[off + 2];
        let planes = u16::from_le_bytes([data[off + 4], data[off + 5]]);
        let bit_count = u16::from_le_bytes([data[off + 6], data[off + 7]]);
        let bytes_in_res =
            u32::from_le_bytes([data[off + 8], data[off + 9], data[off + 10], data[off + 11]])
                as usize;
        let image_offset =
            u32::from_le_bytes([data[off + 12], data[off + 13], data[off + 14], data[off + 15]])
                as usize;

        if image_offset + bytes_in_res > data.len() {
            return Err(format!("Dữ liệu ảnh icon thứ {} bị cắt cụt.", idx + 1));
        }
        let img_bytes = data[image_offset..image_offset + bytes_in_res].to_vec();

        // GRPICONDIRENTRY (14 bytes)
        grp.push(width);
        grp.push(height);
        grp.push(color_count);
        grp.push(0u8);
        grp.extend_from_slice(&planes.to_le_bytes());
        grp.extend_from_slice(&bit_count.to_le_bytes());
        grp.extend_from_slice(&(img_bytes.len() as u32).to_le_bytes());
        grp.extend_from_slice(&((idx + 1) as u16).to_le_bytes());

        frames.push(img_bytes);
    }

    Ok((frames, grp))
}

/// Embeds a `.ico` directly into a Windows `.exe` PE resource table (`RT_ICON` & `RT_GROUP_ICON`).
/// Direct Rust port of `tools/embed_exe_icon.py`.
pub fn embed_icon_into_exe(
    exe_path: &Path,
    ico_path: &Path,
    group_id: u16,
    lang_id: u16,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows::core::{HSTRING, PCWSTR};
        use windows::Win32::System::LibraryLoader::{
            BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW,
        };

        if !exe_path.is_file() {
            return Err(format!("Không tìm thấy tệp .exe: {}", exe_path.display()));
        }
        if !ico_path.is_file() {
            return Err(format!("Không tìm thấy tệp .ico: {}", ico_path.display()));
        }

        let (frames, grp_data) = parse_ico(ico_path)?;
        let exe_wide = HSTRING::from(exe_path.as_os_str());

        unsafe {
            let handle = BeginUpdateResourceW(&exe_wide, false).map_err(|e| {
                format!(
                    "BeginUpdateResourceW thất bại ({}). Có thể tệp .exe đang chạy hoặc bị khóa.",
                    e
                )
            })?;

            const RT_ICON: usize = 3;
            const RT_GROUP_ICON: usize = 14;

            for (idx, frame) in frames.iter().enumerate() {
                let icon_id = idx + 1;
                let res = UpdateResourceW(
                    handle,
                    PCWSTR(RT_ICON as *const u16),
                    PCWSTR(icon_id as *const u16),
                    lang_id,
                    Some(frame.as_ptr() as *const c_void),
                    frame.len() as u32,
                );
                if let Err(e) = res {
                    let _ = EndUpdateResourceW(handle, true);
                    return Err(format!("UpdateResourceW (RT_ICON #{}) thất bại: {}", icon_id, e));
                }
            }

            let res_grp = UpdateResourceW(
                handle,
                PCWSTR(RT_GROUP_ICON as *const u16),
                PCWSTR(group_id as usize as *const u16),
                lang_id,
                Some(grp_data.as_ptr() as *const c_void),
                grp_data.len() as u32,
            );
            if let Err(e) = res_grp {
                let _ = EndUpdateResourceW(handle, true);
                return Err(format!(
                    "UpdateResourceW (RT_GROUP_ICON #{}) thất bại: {}",
                    group_id, e
                ));
            }

            EndUpdateResourceW(handle, false)
                .map_err(|e| format!("EndUpdateResourceW thất bại: {}", e))?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, ico_path, group_id, lang_id);
        Err("Chỉ hỗ trợ nhúng .ico vào .exe trên Windows.".into())
    }
}
