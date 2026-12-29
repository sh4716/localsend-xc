//! 待发送条目模型、异步递归文件夹展开（保留合法相对子路径、仅读元数据不预计算 SHA-256）与格式化工具。

use crate::protocol::model::{FileDto, FileMetadata};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Debug)]
pub enum SelectedItemKind {
    File {
        path: PathBuf,
        relative_name: String,
    },
    Text {
        content: String,
    },
}

#[derive(Clone, Debug)]
pub struct SelectedItem {
    pub id: String,
    pub display_name: String,
    pub size: u64,
    pub mime: String,
    pub kind: SelectedItemKind,
}

impl SelectedItem {
    pub fn from_text(content: String) -> Self {
        let size = content.len() as u64;
        let preview_title = content
            .lines()
            .next()
            .unwrap_or("文本消息")
            .chars()
            .take(32)
            .collect::<String>();
        let display_name = if preview_title.trim().is_empty() {
            "文本消息".to_string()
        } else {
            preview_title
        };
        Self {
            id: Uuid::new_v4().to_string(),
            display_name,
            size,
            mime: "text/plain".to_string(),
            kind: SelectedItemKind::Text { content },
        }
    }

    pub fn to_file_dto(&self) -> FileDto {
        match &self.kind {
            SelectedItemKind::File {
                path,
                relative_name,
            } => FileDto {
                id: self.id.clone(),
                file_name: relative_name.clone(),
                size: self.size,
                file_type: self.mime.clone(),
                sha256: None,
                preview: None,
                metadata: FileMetadata::from_path(path),
            },
            SelectedItemKind::Text { content } => FileDto {
                id: self.id.clone(),
                file_name: format!("{}.txt", self.id),
                size: self.size,
                file_type: "text/plain".to_string(),
                sha256: None,
                preview: Some(content.clone()),
                metadata: None,
            },
        }
    }

    pub fn dedup_key(&self) -> Option<PathBuf> {
        match &self.kind {
            SelectedItemKind::File { path, .. } => {
                Some(std::fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
            }
            SelectedItemKind::Text { .. } => None,
        }
    }
}

/// 在后台线程池异步展开用户选择或拖拽的路径列表（支持文件与嵌套文件夹，保留相对子路径）。
/// 仅读取文件元数据，绝不在此阶段同步计算大文件 SHA-256。
pub async fn expand_paths_async(paths: Vec<PathBuf>) -> Vec<SelectedItem> {
    tokio::task::spawn_blocking(move || expand_paths_blocking(&paths))
        .await
        .unwrap_or_default()
}

fn expand_paths_blocking(paths: &[PathBuf]) -> Vec<SelectedItem> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();

    for path in paths {
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if meta.is_file() {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_string();
            push_file_item(path, name, meta.len(), &mut visited, &mut out);
        } else if meta.is_dir() {
            let root_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("folder")
                .to_string();
            walk_dir_recursive(path, &root_name, &mut visited, &mut out);
        }
    }
    out
}

fn walk_dir_recursive(
    dir: &Path,
    prefix: &str,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<SelectedItem>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    children.sort();

    for child in children {
        let Ok(meta) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let rel = format!("{prefix}/{name}");
        if meta.is_dir() {
            walk_dir_recursive(&child, &rel, visited, out);
        } else if meta.is_file() {
            push_file_item(&child, rel, meta.len(), visited, out);
        }
    }
}

fn push_file_item(
    path: &Path,
    relative_name: String,
    size: u64,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<SelectedItem>,
) {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canon) {
        return;
    }
    out.push(SelectedItem {
        id: Uuid::new_v4().to_string(),
        display_name: relative_name.clone(),
        size,
        mime: guess_mime_type(path),
        kind: SelectedItemKind::File {
            path: path.to_path_buf(),
            relative_name,
        },
    });
}

pub fn guess_mime_type(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "txt" | "md" | "log" | "csv" | "rs" | "py" | "js" | "ts" | "json" | "toml" | "yaml"
        | "yml" | "xml" | "html" | "css" => "text/plain",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "7z" => "application/x-7z-compressed",
        "tar" => "application/x-tar",
        "gz" => "application/gzip",
        "apk" => "application/vnd.android.package-archive",
        "deb" => "application/vnd.debian.binary-package",
        "exe" => "application/vnd.microsoft.portable-executable",
        _ => "application/octet-stream",
    }
    .to_string()
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_speed(bytes_per_sec: f64) -> String {
    if bytes_per_sec <= 0.0 {
        return "0 B/s".to_string();
    }
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes_per_sec >= GB {
        format!("{:.2} GB/s", bytes_per_sec / GB)
    } else if bytes_per_sec >= MB {
        format!("{:.2} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.1} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}
