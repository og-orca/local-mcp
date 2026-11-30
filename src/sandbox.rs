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

/// Name of the staging file next to `target`.
fn temp_path(target: &Path, n: u64) -> std::io::Result<PathBuf> {
    let dir = target
        .parent()
        .ok_or_else(|| std::io::Error::other("target has no parent folder"))?;
    let name = target
        .file_name()
        .ok_or_else(|| std::io::Error::other("target has no file name"))?
        .to_string_lossy();
    Ok(dir.join(format!(".{name}.local-mcp-{}-{n}.tmp", std::process::id())))
}

/// Creates `tmp` (new, 0600 before the first data byte), writes and syncs `content`, calls
/// `before_final_mode`, sets the final mode and renames over `target`. Only a temp file this
/// call created is removed on failure; a pre-existing file at that name is never touched.
fn stage_and_rename(
    target: &Path,
    content: &[u8],
    tmp: PathBuf,
    before_final_mode: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let existing = fs::metadata(target).ok().map(|m| m.permissions().mode() & 0o7777);
    // Created with 0666 so the kernel applies the process umask; no umask() call is needed.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o666)
        .open(&tmp)?;
    // From here the file is ours.
    let result = (|| {
        // Learn the umask-adjusted mode, then close the file to everyone else before any data.
        let created = file.metadata()?.permissions().mode() & 0o7777;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let mode = existing.unwrap_or(created);
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        before_final_mode(&tmp)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Writes `content` to `target` through a temp file in the same folder, then renames it over
/// the target. The temp file is 0600 while staged. An existing file keeps its permission bits
/// (a new file gets the mode the process umask gives it). The temp file is removed on failure.
pub fn write_atomic(target: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic_with(target, content, |_| {})
}

/// `write_atomic` with a hook that sees the finished temp file before its final mode is set.
pub fn write_atomic_with(
    target: &Path,
    content: &[u8],
    hook: impl FnOnce(&Path),
) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = temp_path(target, COUNTER.fetch_add(1, Ordering::Relaxed))?;
    stage_and_rename(target, content, tmp, |p| {
        hook(p);
        Ok(())
    })
}

/// Reads a UTF-8 text file through one opened handle. The handle must be a regular file
/// (a FIFO or device is refused; the open is non-blocking so a FIFO cannot hang the worker).
/// At most `limit + 1` bytes are read, so a file that grows after any size check stays bounded.
pub fn read_text_capped(path: &Path, limit: u64) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file.", path.display()));
    }
    check_read_size(meta.len(), limit)?;
    let mut buf = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    check_read_size(buf.len() as u64, limit)?;
    String::from_utf8(buf).map_err(|_| "File is not valid UTF-8 text.".to_string())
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
    fn temp_file_is_0600_while_staged_and_gets_final_mode_before_rename() {
        let dir = temp_dir("atomic-mode");
        let target = dir.join("secret.txt");
        fs::write(&target, "old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        // A permissive umask must not widen the staged file.
        let mut seen = None;
        write_atomic_with(&target, b"new", |tmp| {
            seen = Some(fs::metadata(tmp).unwrap().permissions().mode() & 0o7777);
            assert_eq!(fs::read(tmp).unwrap(), b"new");
        })
        .unwrap();
        assert_eq!(seen, Some(0o600));

        // An existing 0644 file ends 0644, but was 0600 while staged.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let mut staged = None;
        write_atomic_with(&target, b"again", |tmp| {
            staged = Some(fs::metadata(tmp).unwrap().permissions().mode() & 0o7777);
        })
        .unwrap();
        assert_eq!(staged, Some(0o600));
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o7777, 0o644);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Child half of the umask tests: runs only when the parent re-invokes this binary.
    #[test]
    fn umask_child() {
        let Ok(spec) = std::env::var("LOCAL_MCP_UMASK_CHILD") else {
            return;
        };
        let (mask, dir) = spec.split_once(':').unwrap();
        unsafe { libc::umask(u32::from_str_radix(mask, 8).unwrap() as libc::mode_t) };
        let target = PathBuf::from(dir).join("new.txt");
        write_atomic(&target, b"data").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        println!("umask-child-mode={mode:o}");
    }

    /// Runs `umask_child` in a fresh process, so this process keeps its own umask.
    fn mode_of_new_file_under_umask(mask: &str) -> String {
        let dir = temp_dir(&format!("umask-{mask}"));
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "sandbox::tests::umask_child", "--nocapture"])
            .env("LOCAL_MCP_UMASK_CHILD", format!("{mask}:{}", dir.display()))
            .output()
            .unwrap();
        assert!(out.status.success());
        fs::remove_dir_all(&dir).unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("umask-child-mode=").map(str::to_string))
            .expect("child did not run")
    }

    #[test]
    fn a_new_file_follows_the_process_umask() {
        assert_eq!(mode_of_new_file_under_umask("077"), "600");
        assert_eq!(mode_of_new_file_under_umask("022"), "644");
    }

    #[test]
    fn failed_write_removes_only_its_own_temp_file() {
        let dir = temp_dir("atomic-own-tmp");
        let target = dir.join("a.txt");
        // The hook fails after the temp file exists: that file must be removed.
        let tmp = temp_path(&target, 1).unwrap();
        let mut tmp_seen = None;
        let res = stage_and_rename(&target, b"y", tmp, |tmp| {
            assert!(tmp.exists());
            tmp_seen = Some(tmp.to_path_buf());
            Err(std::io::Error::other("boom"))
        });
        assert!(res.is_err());
        assert!(!tmp_seen.unwrap().exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_temp_name_that_already_exists_is_not_deleted() {
        let dir = temp_dir("atomic-clash");
        let target = dir.join("a.txt");
        let clash = temp_path(&target, 424242).unwrap();
        fs::write(&clash, "someone else").unwrap();
        let res = stage_and_rename(&target, b"x", clash.clone(), |_| Ok(()));
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&clash).unwrap(), "someone else");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn capped_read_returns_text_and_refuses_over_the_limit() {
        let dir = temp_dir("capped");
        let f = dir.join("t.txt");
        fs::write(&f, "hello").unwrap();
        assert_eq!(read_text_capped(&f, 10).unwrap(), "hello");
        assert!(read_text_capped(&f, 4).unwrap_err().contains("search_files"));
        fs::write(&f, [0xff, 0xfe]).unwrap();
        assert!(read_text_capped(&f, 10).unwrap_err().contains("UTF-8"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn capped_read_refuses_a_fifo_without_blocking() {
        let dir = temp_dir("fifo");
        let fifo = dir.join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let err = read_text_capped(&fifo, 100).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn capped_read_stops_at_limit_plus_one_for_a_sparse_file() {
        let dir = temp_dir("sparse");
        let f = dir.join("big.bin");
        fs::File::create(&f).unwrap().set_len(MAX_READ_FILE_BYTES + 10).unwrap();
        let err = read_text_capped(&f, MAX_READ_FILE_BYTES).unwrap_err();
        assert!(err.contains("search_files"));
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
