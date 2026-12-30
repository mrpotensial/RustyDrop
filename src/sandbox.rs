//! Strict canonicalized shared-folder sandbox preventing path traversal, reserved-name abuse,
//! and symlink/junction escapes outside a configured share root.

use std::fs;
use std::path::{Component, Path, PathBuf};

const RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes a single filename or folder segment for Windows safety.
pub fn sanitize_name(name: &str) -> Option<String> {
    let trimmed = name.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_control() {
            return None;
        }
        match ch {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => out.push('_'),
            _ => out.push(ch),
        }
    }
    let stem = out.split('.').next().unwrap_or(&out).to_ascii_uppercase();
    if RESERVED_NAMES.contains(&stem.as_str()) {
        out.insert(0, '_');
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Validates a client-supplied relative path (slash-separated) with zero `..` or absolute segments.
pub fn validate_rel_path(rel: &str) -> Result<PathBuf, &'static str> {
    let mut out = PathBuf::new();
    for part in rel.split('/') {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." || part.contains('\\') || part.contains(':') {
            return Err("invalid path segment");
        }
        if part.chars().any(|c| c.is_control()) {
            return Err("control character in path");
        }
        out.push(part);
    }
    if out.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err("non-relative path");
    }
    Ok(out)
}

/// Resolves an *existing* path strictly inside `root`. Refuses any symlink or escape outside `root`.
pub fn resolve_existing(root: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    let clean_rel = validate_rel_path(rel)?;
    let canon_root = fs::canonicalize(root).map_err(|_| "share root missing")?;
    let candidate = canon_root.join(&clean_rel);
    let canon_target = fs::canonicalize(&candidate).map_err(|_| "not found")?;
    if !canon_target.starts_with(&canon_root) {
        return Err("path escapes share root");
    }
    Ok(canon_target)
}

/// Resolves a *new* child path (for upload / mkdir / rename target) whose parent is strictly inside `root`.
pub fn resolve_new_child(root: &Path, parent_rel: &str, name: &str) -> Result<PathBuf, &'static str> {
    let clean_name = sanitize_name(name).ok_or("invalid file name")?;
    let parent_dir = resolve_existing(root, parent_rel)?;
    if !parent_dir.is_dir() {
        return Err("parent is not a directory");
    }
    Ok(parent_dir.join(clean_name))
}

/// Picks a non-colliding sibling path by appending ` (2)`, ` (3)`, ... before the extension.
pub fn unique_path(dest: &Path) -> PathBuf {
    if !dest.exists() {
        return dest.to_path_buf();
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = dest.extension().and_then(|e| e.to_str());
    for n in 2..1000 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({n}).{e}"),
            None => format!("{stem} ({n})"),
        };
        let p = parent.join(candidate_name);
        if !p.exists() {
            return p;
        }
    }
    parent.join(format!("{stem}-{}.bin", crate::security::random_hex(4)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_and_drive_prefixes() {
        assert!(validate_rel_path("../secret.txt").is_err());
        assert!(validate_rel_path("a/../../b").is_err());
        assert!(validate_rel_path("C:/Windows/System32").is_err());
        assert!(validate_rel_path(r"foo\bar").is_err());
        assert_eq!(validate_rel_path("docs/report.pdf").unwrap(), PathBuf::from("docs").join("report.pdf"));
    }

    #[test]
    fn sanitizes_windows_reserved_names_and_bad_chars() {
        assert_eq!(sanitize_name("CON.txt").as_deref(), Some("_CON.txt"));
        assert_eq!(sanitize_name("a<b>c:d.pdf").as_deref(), Some("a_b_c_d.pdf"));
        assert_eq!(sanitize_name(".."), None);
    }

    #[test]
    fn resolve_existing_blocks_escape_outside_root() {
        let root = std::env::temp_dir().join("rustydrop_sandbox_test");
        let _ = fs::create_dir_all(&root);
        let ok_file = root.join("hello.txt");
        let _ = fs::write(&ok_file, "hi");
        assert!(resolve_existing(&root, "hello.txt").is_ok());
        assert!(resolve_existing(&root, "../hello.txt").is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
