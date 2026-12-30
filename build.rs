//! Windows 资源嵌入脚本：仅在 `CARGO_CFG_TARGET_OS == "windows"` 时嵌入 `.ico` 图标与版本信息，
//! 交叉编译 Linux 时直接跳过，零外部构建依赖。

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app_icon.ico");
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("assets").join("app_icon.ico");
    if !ico_path.is_file() {
        return;
    }

    let Some(rc_exe) = find_windows_rc() else {
        println!("cargo:warning=Windows SDK rc.exe not found; skipping .exe icon embedding");
        return;
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_file = out_dir.join("localsend_xc_app.rc");
    let res_file = out_dir.join("localsend_xc_app.res");

    let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    let rc_content = format!(
        "#pragma code_page(65001)\r\n\
         1 ICON \"{ico_escaped}\"\r\n\
         1 VERSIONINFO\r\n\
         FILEVERSION 1,0,0,0\r\n\
         PRODUCTVERSION 1,0,0,0\r\n\
         FILEFLAGSMASK 0x3fL\r\n\
         FILEFLAGS 0x0L\r\n\
         FILEOS 0x40004L\r\n\
         FILETYPE 0x1L\r\n\
         FILESUBTYPE 0x0L\r\n\
         BEGIN\r\n\
             BLOCK \"StringFileInfo\"\r\n\
             BEGIN\r\n\
                 BLOCK \"080404b0\"\r\n\
                 BEGIN\r\n\
                     VALUE \"CompanyName\", \"LocalSend Rust Community\"\r\n\
                     VALUE \"FileDescription\", \"LocalSend Rust - 纯 Rust 零依赖局域网快传\"\r\n\
                     VALUE \"FileVersion\", \"1.0.0.0\"\r\n\
                     VALUE \"InternalName\", \"localsend-xc\"\r\n\
                     VALUE \"LegalCopyright\", \"Apache-2.0 License (Based on LocalSend)\"\r\n\
                     VALUE \"OriginalFilename\", \"localsend-xc.exe\"\r\n\
                     VALUE \"ProductName\", \"LocalSend Rust\"\r\n\
                     VALUE \"ProductVersion\", \"1.0.0\"\r\n\
                 END\r\n\
             END\r\n\
             BLOCK \"VarFileInfo\"\r\n\
             BEGIN\r\n\
                 VALUE \"Translation\", 0x0804, 1200\r\n\
             END\r\n\
         END\r\n"
    );

    if fs::write(&rc_file, rc_content).is_err() {
        return;
    }

    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/c65001")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status();

    if status.is_ok_and(|s| s.success()) && res_file.is_file() {
        println!("cargo:rustc-link-arg-bins={}", res_file.display());
    }
}

fn find_windows_rc() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if kits_bin.is_dir()
        && let Ok(entries) = fs::read_dir(kits_bin)
    {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|d| d.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for ver_dir in versions.into_iter().rev() {
            for arch in ["x64", "arm64", "x86"] {
                let cand = ver_dir.join(arch).join("rc.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}
