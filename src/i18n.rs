use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Vi,
    En,
}

impl Default for Lang {
    fn default() -> Self {
        Self::Vi
    }
}

impl Lang {
    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "en" | "english" => Self::En,
            _ => Self::Vi,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vi => "vi",
            Self::En => "en",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Vi => "Tiếng Việt",
            Self::En => "English",
        }
    }

    pub fn short_code(&self) -> &'static str {
        match self {
            Self::Vi => "VI",
            Self::En => "EN",
        }
    }

    pub fn toggled(&self) -> Self {
        match self {
            Self::Vi => Self::En,
            Self::En => Self::Vi,
        }
    }

    #[inline]
    pub fn t<'a>(&self, vi: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Vi => vi,
            Self::En => en,
        }
    }

    pub fn load_from_runtime(runtime_dir: &Path) -> Self {
        fs::read_to_string(runtime_dir.join("ui_lang.txt"))
            .map(|s| Self::from_str_lossy(&s))
            .unwrap_or(Self::Vi)
    }

    pub fn save_to_runtime(&self, runtime_dir: &Path) {
        let _ = fs::write(runtime_dir.join("ui_lang.txt"), self.as_str());
    }
}
