//! 零 GTK 跨平台文件/文件夹选择器：
//! - Windows：原生 Win32 `IFileDialog`（via `rfd`）
//! - Linux：三级降级
//!   1. `rfd`（纯 Rust `xdg-portal`，零 GTK 链接依赖）
//!   2. 子进程调用系统自带 `zenity` 或 `kdialog`（零 ELF 动态库依赖）
//!   3. 返回 `DialogOutcome::FallbackNeeded`，由 UI 弹出内置纯 Iced 路径选择器

use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub enum DialogOutcome {
    Selected(Vec<PathBuf>),
    Cancelled,
    FallbackNeeded,
}

pub async fn pick_files_async(title: String, initial_dir: PathBuf) -> DialogOutcome {
    tokio::task::spawn_blocking(move || pick_files(&title, &initial_dir))
        .await
        .unwrap_or(DialogOutcome::FallbackNeeded)
}

pub async fn pick_folder_async(title: String, initial_dir: PathBuf) -> DialogOutcome {
    tokio::task::spawn_blocking(move || pick_folder(&title, &initial_dir))
        .await
        .unwrap_or(DialogOutcome::FallbackNeeded)
}

pub fn pick_files(title: &str, initial_dir: &Path) -> DialogOutcome {
    #[cfg(target_os = "windows")]
    {
        match rfd::FileDialog::new()
            .set_title(title)
            .set_directory(initial_dir)
            .pick_files()
        {
            Some(list) if !list.is_empty() => DialogOutcome::Selected(list),
            _ => DialogOutcome::Cancelled,
        }
    }

    #[cfg(target_os = "linux")]
    {
        // 1. 优先尝试 xdg-portal（Wayland 或已运行 portal 服务时）
        if prefer_portal() {
            if let Some(list) = rfd::FileDialog::new()
                .set_title(title)
                .set_directory(initial_dir)
                .pick_files()
            {
                return DialogOutcome::Selected(list);
            }
        }
        // 2. 降级子进程调用 zenity / kdialog（零 ELF 依赖，兼容老旧银河麒麟 V10 / UOS 20）
        if let Some(res) = linux_cli_pick_files(title, initial_dir) {
            return res;
        }
        // 3. 若未在第一步试过 portal，再兜底尝试一次 rfd
        if !prefer_portal() {
            if let Some(list) = rfd::FileDialog::new()
                .set_title(title)
                .set_directory(initial_dir)
                .pick_files()
            {
                return DialogOutcome::Selected(list);
            }
        }
        // 4. 全部不可用 -> 触发内置纯 Iced 路径选择器
        DialogOutcome::FallbackNeeded
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (title, initial_dir);
        DialogOutcome::FallbackNeeded
    }
}

pub fn pick_folder(title: &str, initial_dir: &Path) -> DialogOutcome {
    #[cfg(target_os = "windows")]
    {
        match rfd::FileDialog::new()
            .set_title(title)
            .set_directory(initial_dir)
            .pick_folder()
        {
            Some(dir) => DialogOutcome::Selected(vec![dir]),
            None => DialogOutcome::Cancelled,
        }
    }

    #[cfg(target_os = "linux")]
    {
        if prefer_portal() {
            if let Some(dir) = rfd::FileDialog::new()
                .set_title(title)
                .set_directory(initial_dir)
                .pick_folder()
            {
                return DialogOutcome::Selected(vec![dir]);
            }
        }
        if let Some(res) = linux_cli_pick_folder(title, initial_dir) {
            return res;
        }
        if !prefer_portal() {
            if let Some(dir) = rfd::FileDialog::new()
                .set_title(title)
                .set_directory(initial_dir)
                .pick_folder()
            {
                return DialogOutcome::Selected(vec![dir]);
            }
        }
        DialogOutcome::FallbackNeeded
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (title, initial_dir);
        DialogOutcome::FallbackNeeded
    }
}

#[cfg(target_os = "linux")]
fn which_cmd(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn prefer_portal() -> bool {
    std::env::var("XDG_SESSION_TYPE")
        .map(|s| s.eq_ignore_ascii_case("wayland"))
        .unwrap_or(false)
        || std::env::var("WAYLAND_DISPLAY")
            .map(|s| !s.is_empty())
            .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn linux_cli_pick_files(title: &str, initial_dir: &Path) -> Option<DialogOutcome> {
    if let Some(zenity) = which_cmd("zenity") {
        let init = format!("{}/", initial_dir.to_string_lossy().trim_end_matches('/'));
        if let Ok(out) = std::process::Command::new(zenity)
            .args([
                "--file-selection",
                "--multiple",
                "--separator=\n",
                "--title",
                title,
            ])
            .arg(format!("--filename={init}"))
            .output()
        {
            if out.status.success() {
                let paths: Vec<PathBuf> = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect();
                return Some(if paths.is_empty() {
                    DialogOutcome::Cancelled
                } else {
                    DialogOutcome::Selected(paths)
                });
            }
            return Some(DialogOutcome::Cancelled);
        }
    }
    if let Some(kdialog) = which_cmd("kdialog") {
        if let Ok(out) = std::process::Command::new(kdialog)
            .args(["--title", title, "--getopenfilename", "--multiple", "--separate-output"])
            .arg(initial_dir)
            .output()
        {
            if out.status.success() {
                let paths: Vec<PathBuf> = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect();
                return Some(if paths.is_empty() {
                    DialogOutcome::Cancelled
                } else {
                    DialogOutcome::Selected(paths)
                });
            }
            return Some(DialogOutcome::Cancelled);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_cli_pick_folder(title: &str, initial_dir: &Path) -> Option<DialogOutcome> {
    if let Some(zenity) = which_cmd("zenity") {
        let init = format!("{}/", initial_dir.to_string_lossy().trim_end_matches('/'));
        if let Ok(out) = std::process::Command::new(zenity)
            .args(["--file-selection", "--directory", "--title", title])
            .arg(format!("--filename={init}"))
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Some(if s.is_empty() {
                    DialogOutcome::Cancelled
                } else {
                    DialogOutcome::Selected(vec![PathBuf::from(s)])
                });
            }
            return Some(DialogOutcome::Cancelled);
        }
    }
    if let Some(kdialog) = which_cmd("kdialog") {
        if let Ok(out) = std::process::Command::new(kdialog)
            .args(["--title", title, "--getexistingdirectory"])
            .arg(initial_dir)
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Some(if s.is_empty() {
                    DialogOutcome::Cancelled
                } else {
                    DialogOutcome::Selected(vec![PathBuf::from(s)])
                });
            }
            return Some(DialogOutcome::Cancelled);
        }
    }
    None
}
