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
