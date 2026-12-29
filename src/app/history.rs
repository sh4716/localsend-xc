//! 接收历史持久化（本地 JSON，保留最近 200 条）与跨平台打开文件所在目录。

use crate::app::config::app_data_dir;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_HISTORY_ENTRIES: usize = 200;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiveHistoryEntry {
    pub id: String,
    pub file_name: String,
    pub saved_path: Option<PathBuf>,
    pub size: u64,
    pub sender_alias: String,
    pub timestamp: String,
    pub is_text: bool,
}

impl ReceiveHistoryEntry {
    pub fn new_file(file_name: String, saved_path: PathBuf, size: u64, sender_alias: String) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            file_name,
            saved_path: Some(saved_path),
            size,
            sender_alias,
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            is_text: false,
        }
    }

    pub fn new_text(preview: String, size: u64, sender_alias: String) -> Self {
        let summary: String = preview.lines().next().unwrap_or("文本消息").chars().take(48).collect();
        Self {
            id: Uuid::new_v4().to_string(),
            file_name: if summary.trim().is_empty() {
                "文本消息".to_string()
            } else {
                summary
            },
            saved_path: None,
            size,
            sender_alias,
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            is_text: true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReceiveHistory {
    pub entries: Vec<ReceiveHistoryEntry>,
}

impl ReceiveHistory {
    pub fn load() -> Self {
        let path = history_file_path();
        if path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(mut hist) = serde_json::from_str::<Self>(&raw)
        {
            hist.entries.truncate(MAX_HISTORY_ENTRIES);
            return hist;
        }
        Self::default()
    }

    pub fn push(&mut self, entry: ReceiveHistoryEntry) {
        self.entries.insert(0, entry);
        self.entries.truncate(MAX_HISTORY_ENTRIES);
        let _ = self.save();
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        let _ = self.save();
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let path = history_file_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, json)?;
        Ok(())
    }
}

pub fn history_file_path() -> PathBuf {
    app_data_dir().join("history.json")
}

/// 在系统文件管理器中打开目标文件所在目录（零外部动态库依赖）。
pub fn open_folder_for_path(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        if path.is_file() {
            let _ = std::process::Command::new("explorer")
                .arg("/select,")
                .arg(path)
                .spawn();
        } else {
            let dir = if path.is_dir() {
                path
            } else {
                path.parent().unwrap_or(path)
            };
            let _ = std::process::Command::new("explorer").arg(dir).spawn();
        }
    }

    #[cfg(target_os = "linux")]
    {
        let dir = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}
