//! Persistent settings for RustyDrop stored in `%APPDATA%\rustydrop\settings.json`.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    #[default]
    Read,
    Write,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    #[default]
    Both,
    Send,
    Receive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolder {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub perm: Permission,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub port: u16,
    pub device_name: String,
    pub inbox_dir: PathBuf,
    pub access_mode: AccessMode,
    /// Auto-stop timer in minutes (`0` = until stopped manually).
    pub expire_minutes: u32,
    /// Max upload size in megabytes (`0` = unlimited).
    pub max_upload_mb: u64,
    pub require_pin: bool,
    pub ask_before_save: bool,
    pub allow_delete: bool,
    pub render_pdf_images: bool,
    pub https: bool,
    pub lan_only: bool,
    pub discoverable_mdns: bool,
    pub show_in_taskbar: bool,
    pub minimize_to_tray: bool,
    pub start_with_windows: bool,
    pub shares: Vec<SharedFolder>,
}

impl Default for Settings {
    fn default() -> Self {
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "RustyDrop-PC".into());
        let inbox = default_inbox_dir();
        Self {
            port: 8477,
            device_name: host,
            inbox_dir: inbox,
            access_mode: AccessMode::Both,
            expire_minutes: 60,
            max_upload_mb: 500,
            require_pin: true,
            ask_before_save: true,
            allow_delete: false,
            render_pdf_images: true,
            https: false,
            lan_only: true,
            discoverable_mdns: true,
            show_in_taskbar: true,
            minimize_to_tray: true,
            start_with_windows: false,
            shares: Vec::new(),
        }
    }
}

pub fn default_inbox_dir() -> PathBuf {
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        PathBuf::from(profile).join("Downloads").join("RustyDrop")
    } else {
        PathBuf::from("RustyDrop-Inbox")
    }
}

pub fn settings_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")?;
    Some(PathBuf::from(base).join("rustydrop").join("settings.json"))
}

pub fn load() -> Settings {
    let Some(path) = settings_path() else {
        return Settings::default();
    };
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save(s: &Settings) {
    let Some(path) = settings_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(s) {
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(tmp, path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_off_for_destructive_options() {
        let s = Settings::default();
        assert!(s.require_pin);
        assert!(s.ask_before_save);
        assert!(!s.allow_delete);
        assert!(s.render_pdf_images);
        assert!(s.lan_only);
        assert!(!s.start_with_windows);
    }
}
