//! 应用配置持久化、随机中文设备名生成器与默认路径解析。

use crate::protocol::multicast::{DEFAULT_MULTICAST_GROUP, DEFAULT_PORT};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "localsend-xc";
pub const APP_WINDOW_TITLE: &str = "LocalSend 信创离线版";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum QuickSaveMode {
    #[default]
    Off,
    Favorites,
    On,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FavoriteDevice {
    pub fingerprint: String,
    pub alias: String,
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppConfig {
    pub alias: String,
    pub port: u16,
    pub multicast_group: String,
    pub https: bool,
    pub bound_interface: Option<String>,
    pub save_dir: PathBuf,
    pub quick_save: QuickSaveMode,
    pub theme: ThemeMode,
    pub pin: Option<String>,
    #[serde(default = "default_close_to_tray")]
    pub close_to_tray: bool,
    #[serde(default)]
    pub favorites: Vec<FavoriteDevice>,
}

fn default_close_to_tray() -> bool {
    cfg!(target_os = "windows")
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            alias: generate_random_alias(),
            port: DEFAULT_PORT,
            multicast_group: DEFAULT_MULTICAST_GROUP.to_string(),
            https: true,
            bound_interface: None,
            save_dir: default_downloads_dir(),
            quick_save: QuickSaveMode::Off,
            theme: ThemeMode::Light,
            pin: None,
            close_to_tray: default_close_to_tray(),
            favorites: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn load() -> Self {
        let path = config_file_path();
        if path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(mut cfg) = serde_json::from_str::<Self>(&raw)
        {
            if cfg.alias.trim().is_empty() {
                cfg.alias = generate_random_alias();
            }
            if cfg.save_dir.as_os_str().is_empty() {
                cfg.save_dir = default_downloads_dir();
            }
            return cfg;
        }
        let cfg = Self::default();
        let _ = cfg.save();
        cfg
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let path = config_file_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, json)?;
        Ok(())
    }

    pub fn is_favorite(&self, fingerprint: &str) -> bool {
        self.favorites
            .iter()
            .any(|f| f.fingerprint.eq_ignore_ascii_case(fingerprint))
    }

    pub fn toggle_favorite(&mut self, fingerprint: &str, alias: &str, host: &str, port: u16) -> bool {
        if let Some(pos) = self
            .favorites
            .iter()
            .position(|f| f.fingerprint.eq_ignore_ascii_case(fingerprint))
        {
            self.favorites.remove(pos);
            false
        } else {
            self.favorites.push(FavoriteDevice {
                fingerprint: fingerprint.to_ascii_uppercase(),
                alias: alias.to_string(),
                host: host.to_string(),
                port,
            });
            true
        }
    }
}

pub fn app_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return PathBuf::from(appdata).join(APP_NAME);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join(APP_NAME);
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join(".config").join(APP_NAME);
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".localsend-xc")
}

pub fn config_file_path() -> PathBuf {
    app_data_dir().join("config.json")
}

pub fn cert_file_path() -> PathBuf {
    app_data_dir().join("cert.json")
}

pub fn default_downloads_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE")
            && !profile.trim().is_empty()
        {
            let dl = PathBuf::from(profile).join("Downloads");
            if dl.is_dir() {
                return dl;
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            for sub in ["下载", "Downloads"] {
                let cand = PathBuf::from(&home).join(sub);
                if cand.is_dir() {
                    return cand;
                }
            }
            return PathBuf::from(home).join("Downloads");
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn ensure_dir_exists(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

/// 生成与官方中文版风格一致的随机设备别名（`{形容词}的{水果}`）。
pub fn generate_random_alias() -> String {
    const ADJECTIVES: &[&str] = &[
        "迷人", "明亮", "干净", "聪明", "可爱", "坚定", "高效", "快速", "新鲜", "善良",
        "诚实", "神秘", "整洁", "开心", "耐心", "漂亮", "稳固", "特别", "智慧", "清爽",
    ];
    const FRUITS: &[&str] = &[
        "苹果", "香蕉", "蓝莓", "樱桃", "椰子", "葡萄", "柠檬", "芒果", "甜瓜", "橙子",
        "桃子", "梨", "菠萝", "南瓜", "草莓", "番茄", "猕猴桃", "柚子", "石榴", "荔枝",
    ];
    let bytes = *uuid::Uuid::new_v4().as_bytes();
    let a = ADJECTIVES[(bytes[0] as usize) % ADJECTIVES.len()];
    let f = FRUITS[(bytes[1] as usize) % FRUITS.len()];
    format!("{a}的{f}")
}

pub fn detect_device_model() -> String {
    #[cfg(target_os = "windows")]
    {
        "Windows".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/etc/os-release") {
            for line in raw.lines() {
                if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                    let clean = v.trim_matches('"').trim();
                    if !clean.is_empty() {
                        return clean.to_string();
                    }
                }
            }
        }
        "Linux".to_string()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        std::env::consts::OS.to_string()
    }
}
