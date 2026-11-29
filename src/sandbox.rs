use crate::config::Root;
use std::fs;
use std::path::{Component, Path, PathBuf};

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves `input` inside one of the approved `roots`, preventing `..` and symlink escapes.
pub fn resolve_safe_path(roots: &[Root], input: &str, must_exist: bool) -> Result<PathBuf, String> {
    if roots.is_empty() {
        return Err("No approved roots configured. Run `local-mcp add-root <path>`.".into());
    }
    if input.trim().is_empty() {
        return Err("Path is required.".into());
    }

    let mut canonical_roots: Vec<(String, PathBuf)> = Vec::new();
    for r in roots {
        if let Ok(real) = fs::canonicalize(&r.path) {
            canonical_roots.push((r.name.clone(), real));
        }
    }
    if canonical_roots.is_empty() {
        return Err("None of the configured root directories exist on disk.".into());
    }

    let raw_path = Path::new(input);
    let candidate = if raw_path.is_absolute() {
        normalize_lexical(raw_path)
    } else {
        let mut parts = input.split(['/', '\\']);
        let first = parts.next().unwrap_or("");
        if let Some((_, root_real)) = canonical_roots.iter().find(|(name, _)| name == first) {
            let rest: PathBuf = parts.collect();
            normalize_lexical(&root_real.join(rest))
        } else {
            normalize_lexical(&canonical_roots[0].1.join(raw_path))
        }
    };

    let resolved = if must_exist {
        fs::canonicalize(&candidate).map_err(|e| format!("Path not found ({input}): {e}"))?
    } else if let Ok(real) = fs::canonicalize(&candidate) {
        real
    } else {
        let mut ancestor = candidate
            .parent()
            .ok_or_else(|| format!("Invalid path: {input}"))?
            .to_path_buf();
        let mut tail = vec![candidate
            .file_name()
            .ok_or_else(|| format!("Invalid filename: {input}"))?
            .to_os_string()];
        loop {
            if let Ok(real_ancestor) = fs::canonicalize(&ancestor) {
                let mut full = real_ancestor;
                for seg in tail.into_iter().rev() {
                    full.push(seg);
                }
                break full;
            }
            let Some(name) = ancestor.file_name() else {
                return Err(format!("Parent directory does not exist for: {input}"));
            };
            tail.push(name.to_os_string());
            let Some(parent) = ancestor.parent() else {
                return Err(format!("Parent directory does not exist for: {input}"));
            };
            ancestor = parent.to_path_buf();
        }
    };

    let allowed = canonical_roots
        .iter()
        .any(|(_, root)| resolved == *root || resolved.starts_with(root));
    if !allowed {
        return Err(format!("Access denied: \"{input}\" is outside approved roots."));
    }

    Ok(resolved)
}

/// Largest file `read_file` will open. Bigger files are refused before any read.
pub const MAX_READ_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Pure size rule for `read_file`.
pub fn check_read_size(len: u64, limit: u64) -> Result<(), String> {
    if len > limit {
        Err(format!(
            "File is {len} bytes, over the {limit} byte limit. Use search_files, or read a line range of a smaller file."
        ))
    } else {
        Ok(())
    }
}

/// Writes `content` to `target` through a temp file in the same folder, then renames it over
/// the target. An existing file keeps its permission bits. The temp file is removed on failure.
pub fn write_atomic(target: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let dir = target
        .parent()
        .ok_or_else(|| std::io::Error::other("target has no parent folder"))?;
    let name = target
        .file_name()
        .ok_or_else(|| std::io::Error::other("target has no file name"))?
        .to_string_lossy()
        .into_owned();
    let mode = fs::metadata(target).ok().map(|m| m.permissions().mode() & 0o7777);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.local-mcp-{}-{n}.tmp", std::process::id()));

    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        if let Some(bits) = mode {
            fs::set_permissions(&tmp, fs::Permissions::from_mode(bits))?;
        }
        fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("local-mcp-sandbox-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_size_rule() {
        assert!(check_read_size(10, 10).is_ok());
        assert!(check_read_size(11, 10).is_err());
        let msg = check_read_size(MAX_READ_FILE_BYTES + 1, MAX_READ_FILE_BYTES).unwrap_err();
        assert!(msg.contains("search_files"));
    }

    #[test]
    fn atomic_write_replaces_file_and_keeps_mode() {
        let dir = temp_dir("atomic");
        let target = dir.join("a.txt");
        fs::write(&target, "old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

        write_atomic(&target, b"new content").unwrap();

        assert_eq!(fs::read_to_string(&target).unwrap(), "new content");
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn atomic_write_failure_leaves_no_temp_file() {
        let dir = temp_dir("atomic-fail");
        // The target's parent is a file path that cannot be created into: rename fails.
        let target = dir.join("missing-folder").join("x.txt");
        assert!(write_atomic(&target, b"x").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }
}
