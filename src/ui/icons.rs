use crate::ui::theme::generate_default_blur_bg;
use crate::vault::exe_icon::{
    extract_exe_icon_rgba, load_image_as_rgba, load_image_bytes_as_rgba, render_colored_svg_file,
};
use egui::{ColorImage, Context, TextureHandle, TextureOptions};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Embedded official Multi Verse RS brand icon PNG so the title bar, lock screen,
/// and window/taskbar icon always render accurately even outside the install folder.
pub const EMBEDDED_APP_ICON_PNG: &[u8] = include_bytes!("../../assets/icons/app_icon.png");

/// Caches UI SVG icons, extracted `.exe`/custom app icons, app brand logo, and Blur background texture.
pub struct IconCache {
    bundle_dir: PathBuf,
    runtime_dir: PathBuf,
    svg_cache: HashMap<String, Option<TextureHandle>>,
    app_icon_cache: HashMap<String, Option<TextureHandle>>,
    brand_icon: Option<TextureHandle>,
    blur_bg: Option<TextureHandle>,
    blur_bg_loaded: bool,
}

impl IconCache {
    pub fn new(bundle_dir: PathBuf, runtime_dir: PathBuf) -> Self {
        Self {
            bundle_dir,
            runtime_dir,
            svg_cache: HashMap::new(),
            app_icon_cache: HashMap::new(),
            brand_icon: None,
            blur_bg: None,
            blur_bg_loaded: false,
        }
    }

    pub fn clear_app_icons(&mut self) {
        self.app_icon_cache.clear();
    }

    pub fn invalidate_blur_bg(&mut self) {
        self.blur_bg = None;
        self.blur_bg_loaded = false;
    }

    fn icons_dir(&self) -> PathBuf {
        for cand in [
            self.bundle_dir.join("assets").join("icons"),
            self.bundle_dir.join("icons"),
            PathBuf::from("assets").join("icons"),
        ] {
            if cand.is_dir() {
                return cand;
            }
        }
        self.bundle_dir.join("assets").join("icons")
    }

    pub fn brand_icon(&mut self, ctx: &Context) -> Option<&TextureHandle> {
        if self.brand_icon.is_none() {
            let candidates = [
                self.bundle_dir.join("assets").join("icons").join("app_icon.png"),
                self.bundle_dir.join("assets").join("icons").join("app_icon.ico"),
                self.bundle_dir.join("assets").join("app_icon.png"),
                self.bundle_dir.join("assets").join("app_icon.ico"),
            ];
            let rgba_opt = candidates
                .iter()
                .find_map(|p| load_image_as_rgba(p, 128))
                .or_else(|| load_image_bytes_as_rgba(EMBEDDED_APP_ICON_PNG, 128));
            if let Some((w, h, rgba)) = rgba_opt {
                let img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
                self.brand_icon =
                    Some(ctx.load_texture("brand_logo", img, TextureOptions::LINEAR));
            }
        }
        self.brand_icon.as_ref()
    }

    pub fn svg_icon(
        &mut self,
        ctx: &Context,
        name: &str,
        hex_color: &str,
        size: u32,
    ) -> Option<&TextureHandle> {
        let key = format!("{}:{}:{}", name, hex_color, size);
        if !self.svg_cache.contains_key(&key) {
            let svg_path = self.icons_dir().join(format!("{}.svg", name));
            let tex = render_colored_svg_file(&svg_path, hex_color, size * 2).map(|(w, h, rgba)| {
                let img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
                ctx.load_texture(format!("svg_{}", key), img, TextureOptions::LINEAR)
            });
            self.svg_cache.insert(key.clone(), tex);
        }
        self.svg_cache.get(&key).and_then(|o| o.as_ref())
    }

    pub fn app_icon(
        &mut self,
        ctx: &Context,
        cache_key: &str,
        exe_path: &str,
        custom_icon_path: &str,
        size: u32,
    ) -> Option<&TextureHandle> {
        let key = format!("{}|{}|{}|{}", cache_key, exe_path, custom_icon_path, size);
        if !self.app_icon_cache.contains_key(&key) {
            let rgba_opt = if !custom_icon_path.trim().is_empty() {
                load_image_as_rgba(Path::new(custom_icon_path.trim()), size * 2)
            } else {
                None
            }
            .or_else(|| {
                if !exe_path.trim().is_empty() {
                    extract_exe_icon_rgba(Path::new(exe_path.trim()), size * 2)
                } else {
                    None
                }
            });

            let tex = rgba_opt.map(|(w, h, rgba)| {
                let img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
                ctx.load_texture(format!("app_ic_{}", key), img, TextureOptions::LINEAR)
            });
            self.app_icon_cache.insert(key.clone(), tex);
        }
        self.app_icon_cache.get(&key).and_then(|o| o.as_ref())
    }

    pub fn blur_background(&mut self, ctx: &Context) -> Option<&TextureHandle> {
        if !self.blur_bg_loaded {
            self.blur_bg_loaded = true;
            let mut candidates: Vec<PathBuf> = Vec::new();
            let cfg = self.runtime_dir.join("ui_blur_bg.txt");
            if let Ok(raw) = fs::read_to_string(cfg) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    candidates.push(PathBuf::from(trimmed));
                }
            }
            candidates.push(self.runtime_dir.join("assets").join("bg").join("blur_bg.png"));
            candidates.push(self.runtime_dir.join("assets").join("bg").join("blur_bg.jpg"));
            candidates.push(self.bundle_dir.join("assets").join("bg").join("blur_bg.png"));
            candidates.push(self.bundle_dir.join("assets").join("bg").join("blur_bg.jpg"));
            candidates.push(PathBuf::from("assets").join("bg").join("blur_bg.png"));
            candidates.push(PathBuf::from("assets").join("bg").join("blur_bg.jpg"));

            let mut loaded_img: Option<ColorImage> = None;
            for p in candidates {
                if p.is_file() {
                    if let Ok(dyn_img) = image::open(&p) {
                        let resized = dyn_img
                            .resize(960, 640, image::imageops::FilterType::Triangle)
                            .to_rgba8();
                        let (w, h) = resized.dimensions();
                        loaded_img = Some(ColorImage::from_rgba_unmultiplied(
                            [w as usize, h as usize],
                            &resized.into_raw(),
                        ));
                        break;
                    }
                }
            }

            let final_img = loaded_img.unwrap_or_else(|| generate_default_blur_bg(320, 220));
            self.blur_bg = Some(ctx.load_texture("blur_bg", final_img, TextureOptions::LINEAR));
        }
        self.blur_bg.as_ref()
    }
}
