//! 路径穿越防御、文件夹合法子路径保留、防覆盖重命名与 `.part` 原子落盘管理。
//!
//! 安全底线：
//! - 严格拦截 `..`、`.`、绝对路径（`/`、`\`、`\\server\share`）、Windows 盘符（`C:`）、空字节 `\0` 与控制字符；
//! - 完整保留 LocalSend 文件夹传输的合法相对子路径（例如 `dir/sub/file.txt`）；
//! - 逐级检测并拒绝任何指向保存目录外部的符号链接（symlink escape）；
//! - 同名文件自动追加 `(1)`、`(2)` 防覆盖；
//! - 写入 `.part` 临时文件，完成后原子重命名；取消或 Drop 时自动清理残余 `.part`。

use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

const ILLEGAL_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const MAX_SEGMENT_BYTES: usize = 255;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathSafetyError {
    #[error("空文件名或非法路径")]
    EmptyPath,
    #[error("检测到空字节注入")]
    NullByte,
    #[error("检测到绝对路径或盘符前缀: {0}")]
    AbsoluteOrDrivePath(String),
    #[error("检测到父目录穿越段 `..`: {0}")]
    ParentTraversal(String),
    #[error("检测到符号链接逃逸，目标路径超出保存目录: {0}")]
    SymlinkEscape(String),
    #[error("无法解析保存目录: {0}")]
    BaseDirError(String),
}

/// 将文件名规范化为 Unicode NFC（修复 macOS NFD 组合字符问题）。
pub fn normalize_nfc(name: &str) -> String {
    name.nfc().collect()
}

/// 清洗单个路径段（文件或目录名），确保在 Windows / Linux / macOS 均合法。
pub fn sanitize_segment(segment: &str) -> String {
    let normalized = normalize_nfc(segment);
    let mut out = String::with_capacity(normalized.len());
    for c in normalized.chars() {
        if c.is_control() || ILLEGAL_CHARS.contains(&c) {
            out.push('_');
        } else {
            out.push(c);
        }
    }

    // 去除末尾的 `.` 和空格（Windows 禁止）
    let trimmed_len = out.trim_end_matches(['.', ' ']).len();
    if trimmed_len != out.len() {
        out.truncate(trimmed_len);
        out.push('_');
    }

    // 处理 Windows 保留设备名（CON, NUL, COM1...）
    if let Some(stem) = out.split('.').next()
        && RESERVED_WINDOWS_NAMES
            .iter()
            .any(|r| stem.eq_ignore_ascii_case(r))
    {
        out = format!("_{}", &out[stem.len()..]);
    }

    truncate_utf8_bytes(&mut out, MAX_SEGMENT_BYTES);
    let trimmed_len = out.trim_end_matches(['.', ' ']).len();
    if trimmed_len != out.len() {
        out.truncate(trimmed_len);
        out.push('_');
        truncate_utf8_bytes(&mut out, MAX_SEGMENT_BYTES);
    }

    if out.is_empty() || out == "." || out == ".." {
        "untitled".to_string()
    } else {
        out
    }
}

fn truncate_utf8_bytes(value: &mut String, max: usize) {
    if value.len() <= max {
        return;
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
}

/// 校验并解析对端提供的相对路径（支持合法嵌套子目录，例如 `project/docs/readme.md`）。
///
/// 明确拒绝：
/// - 空字节 `\0`
/// - 绝对路径（以 `/`、`\` 开头）或 Windows 盘符前缀（如 `C:\...`、`D:foo`）
/// - 任何 `..` 父目录穿越段
pub fn parse_safe_relative_path(raw: &str) -> Result<PathBuf, PathSafetyError> {
    if raw.contains('\0') {
        return Err(PathSafetyError::NullByte);
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PathSafetyError::EmptyPath);
    }

    // 拒绝以斜杠/反斜杠开头的绝对路径或 UNC 路径
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(PathSafetyError::AbsoluteOrDrivePath(raw.to_string()));
    }

    // 拒绝 Windows 盘符前缀（如 `C:foo`, `C:/foo`, `C:\foo`）
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PathSafetyError::AbsoluteOrDrivePath(raw.to_string()));
    }

    // 统一按 `/` 和 `\` 切分，保留合法子目录结构
    let mut clean = PathBuf::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PathSafetyError::ParentTraversal(raw.to_string()));
        }
        clean.push(sanitize_segment(seg));
    }

    if clean.as_os_str().is_empty() {
        return Err(PathSafetyError::EmptyPath);
    }

    Ok(clean)
}

/// 将对端提供的 `file_name` 解析为严格位于 `save_dir` 内部的最终保存路径。
///
/// - 保留合法嵌套子目录（如 `dir/sub/file.txt`）；
/// - 逐级检查已存在的目录或文件是否为指向 `save_dir` 外部的符号链接，拒绝任何符号链接逃逸；
/// - 不会自动创建子目录（由调用方在校验通过后创建，或配合 [`prepare_unique_save_path`] 使用）。
pub fn resolve_safe_path(save_dir: &Path, raw_file_name: &str) -> Result<PathBuf, PathSafetyError> {
    let canonical_base = std::fs::canonicalize(save_dir)
        .map_err(|e| PathSafetyError::BaseDirError(format!("{}: {e}", save_dir.display())))?;

    let rel = parse_safe_relative_path(raw_file_name)?;

    let mut current = canonical_base.clone();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(PathSafetyError::ParentTraversal(raw_file_name.to_string()));
        };
        current.push(seg);

        // 如果该路径或其任一父级已存在（包括悬空符号链接），校验它不是逃逸符号链接
        if let Ok(meta) = std::fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                // 即使符号链接指向目录内或悬空，为彻底杜绝 TOCTOU/逃逸风险，直接拒绝穿过符号链接写入
                return Err(PathSafetyError::SymlinkEscape(current.display().to_string()));
            }
            if let Ok(resolved) = std::fs::canonicalize(&current)
                && !resolved.starts_with(&canonical_base)
            {
                return Err(PathSafetyError::SymlinkEscape(resolved.display().to_string()));
            }
        }
    }

    Ok(current)
}

/// 若目标文件已存在，则自动追加 `(1)`、`(2)` ... 生成不冲突的路径（同时检查对应 `.part` 占用）。
pub fn unique_non_conflicting_path(target: &Path) -> PathBuf {
    let part_of = |p: &Path| part_path_for(p);
    if !target.exists() && !part_of(target).exists() {
        return target.to_path_buf();
    }

    let parent = target.parent().unwrap_or_else(|| Path::new(""));
    let stem = target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = target.extension().and_then(|s| s.to_str());

    for n in 1u32..=100_000 {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
            _ => format!("{stem} ({n})"),
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() && !part_of(&candidate).exists() {
            return candidate;
        }
    }

    parent.join(format!("{stem}_{}", uuid::Uuid::new_v4()))
}

/// 计算目标文件对应的 `.part` 临时文件路径。
pub fn part_path_for(final_path: &Path) -> PathBuf {
    let mut os = final_path.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

/// 综合解析安全路径、创建合法嵌套父目录（校验无符号链接逃逸）并生成防覆盖的最终路径与 `.part` 路径。
pub fn prepare_unique_save_path(
    save_dir: &Path,
    raw_file_name: &str,
) -> Result<PartFileGuard, PathSafetyError> {
    let safe_target = resolve_safe_path(save_dir, raw_file_name)?;
    if let Some(parent) = safe_target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| PathSafetyError::BaseDirError(format!("{}: {e}", parent.display())))?;
        // 创建后再次验证规范路径严格位于 save_dir 内
        let canonical_base = std::fs::canonicalize(save_dir)
            .map_err(|e| PathSafetyError::BaseDirError(format!("{}: {e}", save_dir.display())))?;
        let canonical_parent = std::fs::canonicalize(parent)
            .map_err(|e| PathSafetyError::BaseDirError(format!("{}: {e}", parent.display())))?;
        if !canonical_parent.starts_with(&canonical_base) {
            return Err(PathSafetyError::SymlinkEscape(
                canonical_parent.display().to_string(),
            ));
        }
    }

    let final_path = unique_non_conflicting_path(&safe_target);
    let part_path = part_path_for(&final_path);
    Ok(PartFileGuard {
        final_path,
        part_path,
        committed: false,
    })
}

/// `.part` 临时文件守卫：未调用 [`PartFileGuard::commit`] 前若被 Drop（取消/异常），自动删除残余 `.part`。
#[derive(Debug)]
pub struct PartFileGuard {
    final_path: PathBuf,
    part_path: PathBuf,
    committed: bool,
}

impl PartFileGuard {
    pub fn part_path(&self) -> &Path {
        &self.part_path
    }

    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// 完整接收并关闭文件句柄后，原子重命名为最终路径。
    pub fn commit(mut self) -> std::io::Result<PathBuf> {
        std::fs::rename(&self.part_path, &self.final_path)?;
        self.committed = true;
        Ok(self.final_path.clone())
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if !self.committed && self.part_path.exists() {
            let _ = std::fs::remove_file(&self.part_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_legitimate_nested_folder_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = resolve_safe_path(dir.path(), "项目资料/2026/报告.pdf").unwrap();
        let canonical_base = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(resolved, canonical_base.join("项目资料").join("2026").join("报告.pdf"));

        // 反斜杠与 NFC 规范化也能正确保留子目录
        let nfd_name = "dir/sub/re\u{0301}sume\u{0301}.txt";
        let resolved_nfc = resolve_safe_path(dir.path(), nfd_name).unwrap();
        assert_eq!(
            resolved_nfc,
            canonical_base.join("dir").join("sub").join("résumé.txt")
        );
    }

    #[test]
    fn test_rejects_traversal_absolute_drive_and_null() {
        let dir = tempfile::tempdir().unwrap();
        let malicious = [
            "../etc/passwd",
            "a/../../etc/passwd",
            "..\\..\\Windows\\System32\\cmd.exe",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "\\\\evil-server\\share\\a.exe",
            "C:\\Windows\\evil.exe",
            "D:secret.txt",
            "good\0evil.txt",
            "",
            "   ",
        ];
        for case in malicious {
            assert!(
                resolve_safe_path(dir.path(), case).is_err(),
                "must reject malicious path: {case:?}"
            );
        }
    }

    #[test]
    fn test_sanitizes_windows_reserved_and_illegal_chars() {
        let rel = parse_safe_relative_path("folder/CON.txt").unwrap();
        assert_eq!(rel, PathBuf::from("folder").join("_.txt"));

        let rel2 = parse_safe_relative_path("a/b<c>:d?.txt").unwrap();
        assert_eq!(rel2, PathBuf::from("a").join("b_c__d_.txt"));
    }

    #[test]
    fn test_rejects_symlink_escape() {
        let save_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let link_path = save_dir.path().join("escape_link");

        let created = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(outside_dir.path(), &link_path).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_dir(outside_dir.path(), &link_path).is_ok()
            }
        };

        if !created {
            // Windows 非管理员且未开启开发者模式时可能无权创建 symlink，此时跳过操作系统限制
            eprintln!("Skipping symlink creation test due to OS privilege restriction");
            return;
        }

        let err = resolve_safe_path(save_dir.path(), "escape_link/pwned.txt").unwrap_err();
        assert!(
            matches!(err, PathSafetyError::SymlinkEscape(_)),
            "expected SymlinkEscape, got {err:?}"
        );
    }

    #[test]
    fn test_unique_dedup_and_part_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let guard1 = prepare_unique_save_path(dir.path(), "nested/doc.txt").unwrap();
        std::fs::write(guard1.part_path(), b"hello").unwrap();
        let final1 = guard1.commit().unwrap();
        assert!(final1.ends_with(Path::new("nested").join("doc.txt")));
        assert!(!part_path_for(&final1).exists());

        // 同名文件自动追加 (1)
        let guard2 = prepare_unique_save_path(dir.path(), "nested/doc.txt").unwrap();
        assert!(guard2
            .final_path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .contains("doc (1).txt"));
        std::fs::write(guard2.part_path(), b"partial").unwrap();
        let part2 = guard2.part_path().to_path_buf();
        assert!(part2.exists());

        // 未 commit 直接 drop -> 自动清理 .part
        drop(guard2);
        assert!(!part2.exists());
    }
}
