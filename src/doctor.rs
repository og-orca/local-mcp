use crate::config::{api_key_file, config_file, find_api_key, home_dir, is_valid_tunnel_id, load_config, Config};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PLIST_LABEL: &str = "com.local-mcp-bridge";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub level: Level,
    pub name: &'static str,
    pub detail: String,
}

impl Check {
    fn ok(name: &'static str, detail: impl Into<String>) -> Self {
        Self { level: Level::Ok, name, detail: detail.into() }
    }
    fn warn(name: &'static str, detail: impl Into<String>) -> Self {
        Self { level: Level::Warn, name, detail: detail.into() }
    }
    fn fail(name: &'static str, detail: impl Into<String>) -> Self {
        Self { level: Level::Fail, name, detail: detail.into() }
    }
}

/// One output line: a status tag, the check name, then the detail.
pub fn format_line(c: &Check) -> String {
    let tag = match c.level {
        Level::Ok => "OK",
        Level::Warn => "WARN",
        Level::Fail => "FAIL",
    };
    format!("{tag:<4} {}: {}", c.name, c.detail)
}

/// Exit code rule: 1 when any check failed, else 0. Warnings do not fail.
pub fn exit_code(checks: &[Check]) -> i32 {
    if checks.iter().any(|c| c.level == Level::Fail) {
        1
    } else {
        0
    }
}

/// Pure rule: another plugin's config holds our tunnel id.
pub fn shares_tunnel_id(text: &str, tunnel_id: &str) -> bool {
    !tunnel_id.is_empty() && text.contains(tunnel_id)
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| {
            fs::metadata(p)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        })
}

fn quiet_success(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Missing file is a FAIL: `setup` has not run. A present file must also parse.
fn config_check(exists: bool, loaded: Result<Config, String>) -> (Config, Check) {
    let path = config_file().display().to_string();
    if !exists {
        return (
            Config::default(),
            Check::fail("config", format!("missing ({path}); run local-mcp setup")),
        );
    }
    match loaded {
        Ok(cfg) => (cfg, Check::ok("config", format!("readable ({path})"))),
        Err(e) => (Config::default(), Check::fail("config", e)),
    }
}

fn check_config() -> (Config, Check) {
    config_check(config_file().exists(), load_config())
}

fn check_tunnel_id(cfg: &Config) -> Check {
    if is_valid_tunnel_id(&cfg.tunnel_id) {
        Check::ok("tunnel id", "valid format")
    } else if cfg.tunnel_id.is_empty() {
        Check::fail("tunnel id", "missing; run local-mcp setup")
    } else {
        Check::fail("tunnel id", "invalid format (expected tunnel_ + 32 hex chars)")
    }
}

fn check_api_key() -> Vec<Check> {
    let mut out = Vec::new();
    match find_api_key() {
        Ok(Some((source, _))) => out.push(Check::ok(
            "API key",
            format!("present (source: {})", source.label()),
        )),
        Ok(None) => out.push(Check::fail("API key", "missing; run local-mcp set-key")),
        Err(e) => out.push(Check::fail("API key", e)),
    }
    if api_key_file().exists() {
        out.push(Check::warn(
            "legacy key file",
            format!("{} still exists; run local-mcp set-key to move it", api_key_file().display()),
        ));
    }
    out
}

fn check_tunnel_binary(cfg: &Config) -> Check {
    let p = Path::new(&cfg.tunnel_binary);
    match fs::metadata(p) {
        Ok(m) if m.is_file() && m.permissions().mode() & 0o111 != 0 => {
            Check::ok("tunnel binary", format!("executable ({})", p.display()))
        }
        Ok(_) => Check::fail("tunnel binary", format!("not an executable file: {}", p.display())),
        Err(_) => Check::fail("tunnel binary", format!("not found: {}", p.display())),
    }
}

fn check_roots(cfg: &Config) -> Check {
    if cfg.roots.is_empty() {
        return Check::fail("roots", "none approved; run local-mcp add-root <path>");
    }
    let missing: Vec<&str> = cfg
        .roots
        .iter()
        .filter(|r| !Path::new(&r.path).is_dir())
        .map(|r| r.name.as_str())
        .collect();
    if missing.is_empty() {
        Check::ok("roots", format!("{} approved, all exist", cfg.roots.len()))
    } else {
        Check::fail("roots", format!("missing on disk: {}", missing.join(", ")))
    }
}

fn check_tool(name: &'static str, required: bool) -> Check {
    match find_on_path(name) {
        Some(p) => Check::ok(name, format!("found ({})", p.display())),
        None if required => Check::fail(name, "not on PATH"),
        None => Check::warn(name, "not on PATH"),
    }
}

fn check_gh_auth() -> Check {
    if find_on_path("gh").is_none() {
        return Check::warn("gh auth", "skipped, gh not installed");
    }
    if quiet_success("gh", &["auth", "status"]) {
        Check::ok("gh auth", "signed in")
    } else {
        Check::warn("gh auth", "not signed in; run gh auth login")
    }
}

fn check_launch_agent() -> Option<Check> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let plist = home_dir()
        .join("Library/LaunchAgents")
        .join(format!("{PLIST_LABEL}.plist"));
    if !plist.exists() {
        return Some(Check::warn("LaunchAgent", "not installed; run local-mcp install-service"));
    }
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{PLIST_LABEL}");
    if quiet_success("launchctl", &["print", &target]) {
        Some(Check::ok("LaunchAgent", "installed and loaded"))
    } else {
        Some(Check::warn("LaunchAgent", "installed but not loaded; run local-mcp install-service"))
    }
}

/// Reads Chat On Steroids' config.json only. Never writes it, never reads secrets.bin.
fn check_chat_on_steroids(tunnel_id: &str) -> Check {
    let path = home_dir().join("Library/Application Support/chat-on-steroids/config.json");
    if !path.exists() {
        return Check::ok("shared tunnel", "Chat On Steroids not configured");
    }
    match fs::read_to_string(&path) {
        Ok(text) if shares_tunnel_id(&text, tunnel_id) => Check::fail(
            "shared tunnel",
            "tunnel id shared with Chat On Steroids; each plugin needs its own tunnel id",
        ),
        Ok(_) => Check::ok("shared tunnel", "no tunnel id clash with Chat On Steroids"),
        Err(e) => Check::warn("shared tunnel", format!("could not read config: {e}")),
    }
}

/// Runs every check, prints one line each, and returns the exit code.
pub fn run() -> i32 {
    let (cfg, config_check) = check_config();
    let mut checks = vec![config_check, check_tunnel_id(&cfg)];
    checks.extend(check_api_key());
    checks.push(check_tunnel_binary(&cfg));
    checks.push(check_roots(&cfg));
    checks.push(check_tool("rg", true));
    checks.push(check_tool("gh", false));
    checks.push(check_gh_auth());
    if let Some(c) = check_launch_agent() {
        checks.push(c);
    }
    checks.push(check_chat_on_steroids(&cfg.tunnel_id));

    for c in &checks {
        println!("{}", format_line(c));
    }
    exit_code(&checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_start_with_status_then_name_and_detail() {
        let line = format_line(&Check::fail("roots", "none approved"));
        assert_eq!(line, "FAIL roots: none approved");
        assert!(format_line(&Check::ok("config", "readable")).starts_with("OK   config:"));
        assert!(format_line(&Check::warn("gh auth", "x")).starts_with("WARN gh auth:"));
    }

    #[test]
    fn missing_config_file_is_a_fail_and_present_file_is_judged_on_parse() {
        let (_, missing) = config_check(false, Ok(Config::default()));
        assert_eq!(missing.level, Level::Fail);
        assert!(missing.detail.contains("missing"));
        assert!(missing.detail.contains("local-mcp setup"));
        assert_eq!(exit_code(&[missing]), 1);

        let (_, ok) = config_check(true, Ok(Config::default()));
        assert_eq!(ok.level, Level::Ok);

        let (_, bad) = config_check(true, Err("Invalid config.json: x".into()));
        assert_eq!(bad.level, Level::Fail);
    }

    #[test]
    fn only_a_fail_makes_exit_code_1() {
        let warn_only = vec![Check::ok("a", ""), Check::warn("b", "")];
        assert_eq!(exit_code(&warn_only), 0);
        let with_fail = vec![Check::ok("a", ""), Check::fail("b", "")];
        assert_eq!(exit_code(&with_fail), 1);
        assert_eq!(exit_code(&[]), 0);
    }

    #[test]
    fn detects_tunnel_id_clash_in_other_plugin_config() {
        let id = format!("tunnel_{}", "a".repeat(32));
        let text = format!(r#"{{"tunnelId":"{id}"}}"#);
        assert!(shares_tunnel_id(&text, &id));
        assert!(!shares_tunnel_id(r#"{"tunnelId":"tunnel_other"}"#, &id));
        assert!(!shares_tunnel_id(&text, ""));
    }
}
