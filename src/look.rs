//! Reads rustyfiles' `look.json` (theme, accent, colors, font, text_percent) with Windows system fallback.
//! Preserves `#RRGGBBAA` alpha channels as CSS `rgba(...)` so translucent borders and hovers match rustyfiles.

use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Look {
    pub theme: String,
    pub accent: String,
    pub font: String,
    pub text_percent: u32,
    pub bg: String,
    pub content: String,
    pub card: String,
    pub border: String,
    pub text: String,
    pub muted: String,
    pub hover: String,
    pub danger: String,
}

impl Look {
    pub fn dark() -> Self {
        Self {
            theme: "dark".into(),
            accent: "#3B82F6".into(),
            font: "Segoe UI".into(),
            text_percent: 100,
            bg: "#16161A".into(),
            content: "#1E1E24".into(),
            card: "#26262D".into(),
            border: "rgba(255,255,255,0.10)".into(),
            text: "rgba(255,255,255,0.94)".into(),
            muted: "rgba(255,255,255,0.62)".into(),
            hover: "rgba(255,255,255,0.08)".into(),
            danger: "#F87171".into(),
        }
    }

    pub fn light() -> Self {
        Self {
            theme: "light".into(),
            accent: "#0067C0".into(),
            font: "Segoe UI".into(),
            text_percent: 100,
            bg: "#F5F5F7".into(),
            content: "#EFEFF2".into(),
            card: "#FFFFFF".into(),
            border: "rgba(0,0,0,0.12)".into(),
            text: "rgba(20,20,24,0.94)".into(),
            muted: "rgba(20,20,24,0.60)".into(),
            hover: "rgba(0,0,0,0.05)".into(),
            danger: "#DC2626".into(),
        }
    }
}

#[derive(Deserialize)]
struct LookFile {
    theme: Option<String>,
    accent: Option<String>,
    font: Option<String>,
    text_percent: Option<u32>,
    colors: Option<LookColors>,
}

#[derive(Deserialize)]
struct LookColors {
    content: Option<String>,
    card: Option<String>,
    border: Option<String>,
    text: Option<String>,
    text_secondary: Option<String>,
    accent: Option<String>,
    hover: Option<String>,
    danger: Option<String>,
}

pub fn look_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RUSTYFILES_LOOK") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.parent()?.parent()?.join("look.json");
    if candidate.is_file() {
        return Some(candidate);
    }
    let local = std::env::var_os("LOCALAPPDATA")?;
    let fallback = PathBuf::from(local).join("rustyfiles-addons").join("look.json");
    fallback.is_file().then_some(fallback)
}

#[allow(dead_code)]
pub fn look_mtime(path: &Option<PathBuf>) -> Option<SystemTime> {
    path.as_ref().and_then(|p| fs::metadata(p).ok()).and_then(|m| m.modified().ok())
}

pub fn system_is_dark() -> bool {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RegGetValueW, RRF_RT_REG_DWORD};
    use windows::core::w;
    let mut val: u32 = 0;
    let mut size: u32 = 4;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut val as *mut u32 as *mut _),
            Some(&mut size),
        )
    };
    if status.is_ok() { val == 0 } else { true }
}

/// Converts `#RRGGBB` or `#RRGGBBAA` into valid CSS (`#RRGGBB` or `rgba(r,g,b,a)`).
fn to_css_color(s: Option<&str>) -> Option<String> {
    let raw = s?.trim().strip_prefix('#')?;
    if raw.len() == 6 {
        return Some(format!("#{raw}"));
    }
    if raw.len() == 8 {
        let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
        let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
        let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
        let a = u8::from_str_radix(&raw[6..8], 16).ok()?;
        let af = (a as f32 / 255.0).clamp(0.0, 1.0);
        return Some(format!("rgba({r},{g},{b},{af:.3})"));
    }
    None
}

pub fn load(theme_override: Option<&str>) -> Look {
    let sys_dark = system_is_dark();
    let parsed: Option<LookFile> = look_path()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok());
    let theme_name = parsed
        .as_ref()
        .and_then(|f| f.theme.as_deref())
        .or(theme_override)
        .unwrap_or("system");
    let mut look = match theme_name {
        "light" => Look::light(),
        "black" => {
            let mut l = Look::dark();
            l.theme = "black".into();
            l.bg = "#09090B".into();
            l.content = "#111115".into();
            l.card = "#16161B".into();
            l.border = "rgba(255,255,255,0.09)".into();
            l
        }
        "dark" => Look::dark(),
        _ => if sys_dark { Look::dark() } else { Look::light() },
    };
    if let Some(f) = parsed {
        if let Some(font) = f.font.filter(|s| !s.trim().is_empty()) {
            look.font = font;
        }
        if let Some(tp) = f.text_percent {
            look.text_percent = tp.clamp(80, 140);
        }
        if let Some(a) = to_css_color(f.accent.as_deref()) {
            look.accent = a;
        }
        if let Some(c) = f.colors {
            if let Some(v) = to_css_color(c.content.as_deref()) { look.content = v; }
            if let Some(v) = to_css_color(c.card.as_deref()) { look.card = v; }
            if let Some(v) = to_css_color(c.border.as_deref()) { look.border = v; }
            if let Some(v) = to_css_color(c.text.as_deref()) { look.text = v; }
            if let Some(v) = to_css_color(c.text_secondary.as_deref()) { look.muted = v; }
            if let Some(v) = to_css_color(c.accent.as_deref()) { look.accent = v; }
            if let Some(v) = to_css_color(c.hover.as_deref()) { look.hover = v; }
            if let Some(v) = to_css_color(c.danger.as_deref()) { look.danger = v; }
        }
    }
    look
}
