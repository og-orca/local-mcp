use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const KC_SERVICE: &str = "local-mcp";
const KC_ACCOUNT: &str = "openai-api-key";
const SECURITY_BIN: &str = "/usr/bin/security";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Root {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default)]
    pub tunnel_id: String,
    #[serde(default)]
    pub roots: Vec<Root>,
    #[serde(default = "default_tunnel_binary")]
    pub tunnel_binary: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_true")]
    pub keep_awake: bool,
}

fn default_true() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tunnel_id: String::new(),
            roots: Vec::new(),
            tunnel_binary: default_tunnel_binary(),
            read_only: false,
            keep_awake: true,
        }
    }
}

pub fn home_dir() -> PathBuf {
    PathBuf::from(env::var("HOME").expect("HOME not set"))
}

pub fn config_dir() -> PathBuf {
    home_dir().join(".config").join("local-mcp-bridge")
}

pub fn config_file() -> PathBuf {
    config_dir().join("config.json")
}

/// Legacy key file. Only read for migration into the Keychain, or on non-macOS systems.
pub fn api_key_file() -> PathBuf {
    config_dir().join("api-key")
}

pub fn default_tunnel_binary() -> String {
    home_dir()
        .join(".local")
        .join("bin")
        .join("tunnel-client")
        .to_string_lossy()
        .into_owned()
}

pub fn is_valid_tunnel_id(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("tunnel_") else {
        return false;
    };
    hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn ensure_config_dir() -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create config dir: {e}"))?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(())
}

pub fn load_config() -> Result<Config, String> {
    let path = config_file();
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let mut cfg: Config =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid config.json: {e}"))?;
            if cfg.tunnel_binary.is_empty() {
                cfg.tunnel_binary = default_tunnel_binary();
            }
            Ok(cfg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("Failed to read {}: {e}", path.display())),
    }
}

pub fn save_config(cfg: &Config) -> Result<(), String> {
    ensure_config_dir()?;
    let path = config_file();
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())? + "\n";
    fs::write(&path, json).map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

// ---------------------------------------------------------------------------
// API key storage: env -> macOS Keychain -> legacy file
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Env,
    Keychain,
    File,
}

impl KeySource {
    pub fn label(self) -> &'static str {
        match self {
            KeySource::Env => "env",
            KeySource::Keychain => "keychain",
            KeySource::File => "file",
        }
    }
}

/// Pure precedence rule: the first non-blank candidate wins.
pub fn pick_key(
    env_key: Option<&str>,
    keychain_key: Option<&str>,
    file_key: Option<&str>,
) -> Option<(KeySource, String)> {
    let candidates = [
        (KeySource::Env, env_key),
        (KeySource::Keychain, keychain_key),
        (KeySource::File, file_key),
    ];
    candidates.into_iter().find_map(|(src, val)| {
        let v = val?.trim();
        (!v.is_empty()).then(|| (src, v.to_string()))
    })
}

/// Pure migration rule: copy the legacy file into the Keychain only when the file exists
/// and the Keychain is empty. An existing Keychain entry always wins.
pub fn should_migrate(file_present: bool, keychain_has_key: bool) -> bool {
    file_present && !keychain_has_key
}

/// The macOS login Keychain. Always passed explicitly, so no other default keychain is used.
fn keychain_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("Keychains")
        .join("login.keychain-db")
}

/// Pure check: the keychain file and the `security` tool both exist.
pub fn keychain_ready(keychain: &Path, security: &Path) -> bool {
    keychain.is_file() && security.is_file()
}

/// Quotes one argument for `security -i`, escaping `"` and `\`.
fn quote_arg(s: &str) -> String {
    let escaped: String = s
        .chars()
        .flat_map(|c| match c {
            '"' | '\\' => vec!['\\', c],
            other => vec![other],
        })
        .collect();
    format!("\"{escaped}\"")
}

/// Builds the `security -i` command line that stores the key. The key travels on stdin only,
/// never on argv. Keys with whitespace or control characters are refused.
pub fn keychain_add_line(key: &str, keychain: &Path) -> Result<String, String> {
    if key.is_empty() || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("API key has whitespace or control characters.".into());
    }
    Ok(format!(
        "add-generic-password -U -s {KC_SERVICE} -a {KC_ACCOUNT} -w {} {}",
        quote_arg(key),
        quote_arg(&keychain.to_string_lossy())
    ))
}

/// Keychain use: macOS, not a test build, `security` present, and the login keychain file exists.
fn keychain_platform() -> bool {
    cfg!(target_os = "macos") && !cfg!(test) && Path::new(SECURITY_BIN).exists()
}

fn keychain_available() -> bool {
    cfg!(target_os = "macos")
        && !cfg!(test)
        && keychain_ready(&keychain_path(), Path::new(SECURITY_BIN))
}

fn keychain_read() -> Result<Option<String>, String> {
    let keychain = keychain_path();
    let out = Command::new(SECURITY_BIN)
        .args(["find-generic-password", "-s", KC_SERVICE, "-a", KC_ACCOUNT, "-w"])
        .arg(&keychain)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("Failed to run security: {e}"))?;
    if !out.status.success() {
        // Exit code 44 means "not found". Other failures are treated as "no key".
        return Ok(None);
    }
    let key = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((!key.is_empty()).then_some(key))
}

fn keychain_write(key: &str) -> Result<(), String> {
    let line = keychain_add_line(key, &keychain_path())?;
    let mut child = Command::new(SECURITY_BIN)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to run security: {e}"))?;
    {
        let mut stdin = child.stdin.take().ok_or("security stdin unavailable")?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|e| format!("Failed to send key to security: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("security did not finish: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("Failed to store the API key in the macOS Keychain.".into())
    }
}

fn write_key_file(dir: &Path, key: &str) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("Failed to create config dir: {e}"))?;
    let path = dir.join("api-key");
    fs::write(&path, format!("{}\n", key.trim()))
        .map_err(|e| format!("Failed to write api-key: {e}"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Failed to chmod api-key: {e}"))
}

fn read_key_file(dir: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(dir.join("api-key")) {
        Ok(raw) => Ok(Some(raw.trim().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Failed to read api-key: {e}")),
    }
}

/// Finds the API key and says where it came from. Never returns it in a message.
pub fn find_api_key() -> Result<Option<(KeySource, String)>, String> {
    let env_key = env::var("CONTROL_PLANE_API_KEY").ok();
    // The env var wins outright, so the Keychain is not touched when it is set.
    if let Some(found) = pick_key(env_key.as_deref(), None, None) {
        return Ok(Some(found));
    }
    let keychain = if keychain_available() {
        keychain_read()?
    } else {
        None
    };
    let file = read_key_file(&config_dir())?;
    Ok(pick_key(None, keychain.as_deref(), file.as_deref()))
}

pub fn load_api_key() -> Result<String, String> {
    Ok(find_api_key()?.map(|(_, key)| key).unwrap_or_default())
}

/// Stores the key in the Keychain (macOS) or in the 0600 file (other systems).
pub fn save_api_key(key: &str) -> Result<(), String> {
    let key = key.trim();
    if keychain_platform() {
        let keychain = keychain_path();
        if !keychain.is_file() {
            return Err(format!("macOS login Keychain not found at {}", keychain.display()));
        }
        keychain_write(key)?;
        let _ = fs::remove_file(api_key_file());
        Ok(())
    } else {
        ensure_config_dir()?;
        write_key_file(&config_dir(), key)
    }
}

/// Moves a legacy key file into the Keychain. Returns a one-line message when it did.
pub fn migrate_legacy_key() -> Result<Option<String>, String> {
    if !keychain_available() {
        return Ok(None);
    }
    let path = api_key_file();
    if !path.exists() {
        return Ok(None);
    }
    let keychain_has_key = keychain_read()?.is_some();
    if !should_migrate(true, keychain_has_key) {
        return Ok(None);
    }
    let Some(key) = read_key_file(&config_dir())?.filter(|k| !k.is_empty()) else {
        return Ok(None);
    };
    keychain_write(&key)?;
    fs::remove_file(&path).map_err(|e| format!("Stored key but could not remove old file: {e}"))?;
    Ok(Some(format!(
        "[local-mcp] Moved the OpenAI API key from {} to the macOS Keychain.",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("local-mcp-config-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn tunnel_id_must_be_prefix_and_32_hex() {
        assert!(is_valid_tunnel_id(&format!("tunnel_{}", "a".repeat(32))));
        assert!(!is_valid_tunnel_id(&format!("tunnel_{}", "g".repeat(32))));
        assert!(!is_valid_tunnel_id(&format!("tunnel_{}", "a".repeat(31))));
        assert!(!is_valid_tunnel_id(""));
    }

    #[test]
    fn key_precedence_is_env_then_keychain_then_file() {
        assert_eq!(
            pick_key(Some("e"), Some("k"), Some("f")),
            Some((KeySource::Env, "e".to_string()))
        );
        assert_eq!(
            pick_key(None, Some("k"), Some("f")),
            Some((KeySource::Keychain, "k".to_string()))
        );
        assert_eq!(
            pick_key(None, None, Some("f")),
            Some((KeySource::File, "f".to_string()))
        );
        assert_eq!(pick_key(None, None, None), None);
    }

    #[test]
    fn blank_candidates_are_skipped() {
        assert_eq!(
            pick_key(Some("  "), Some(" k \n"), None),
            Some((KeySource::Keychain, "k".to_string()))
        );
        assert_eq!(pick_key(Some(""), Some("   "), Some("")), None);
    }

    #[test]
    fn migration_only_when_file_exists_and_keychain_empty() {
        assert!(should_migrate(true, false));
        assert!(!should_migrate(true, true));
        assert!(!should_migrate(false, false));
        assert!(!should_migrate(false, true));
    }

    #[test]
    fn keychain_line_carries_service_account_key_and_explicit_keychain() {
        let kc = Path::new("/home/u/Library/Keychains/login.keychain-db");
        let line = keychain_add_line("sk-abc_123", kc).unwrap();
        assert_eq!(
            line,
            "add-generic-password -U -s local-mcp -a openai-api-key -w \"sk-abc_123\" \"/home/u/Library/Keychains/login.keychain-db\""
        );
    }

    #[test]
    fn keychain_line_escapes_quotes_and_backslashes() {
        let line = keychain_add_line("a\"b\\c", Path::new("/k")).unwrap();
        assert!(line.contains("-w \"a\\\"b\\\\c\" \"/k\""));
    }

    #[test]
    fn keychain_line_rejects_whitespace_and_empty() {
        let kc = Path::new("/k");
        assert!(keychain_add_line("a b", kc).is_err());
        assert!(keychain_add_line("a\nb", kc).is_err());
        assert!(keychain_add_line("", kc).is_err());
    }

    #[test]
    fn keychain_is_ready_only_when_file_and_security_exist() {
        let dir = temp_dir("kc-ready");
        fs::create_dir_all(&dir).unwrap();
        let kc = dir.join("login.keychain-db");
        let sec = dir.join("security");
        assert!(!keychain_ready(&kc, &sec));
        fs::write(&kc, b"").unwrap();
        assert!(!keychain_ready(&kc, &sec));
        fs::write(&sec, b"").unwrap();
        assert!(keychain_ready(&kc, &sec));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_key_file_round_trip_uses_mode_600() {
        let dir = temp_dir("keyfile");
        write_key_file(&dir, "  sk-test-key  ").unwrap();
        assert_eq!(read_key_file(&dir).unwrap().as_deref(), Some("sk-test-key"));
        let mode = fs::metadata(dir.join("api-key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_key_file_reads_as_none() {
        let dir = temp_dir("nokeyfile");
        assert_eq!(read_key_file(&dir).unwrap(), None);
    }

    #[test]
    fn config_defaults_keep_awake_on_when_field_missing() {
        let cfg: Config = serde_json::from_str(r#"{"tunnelId":"tunnel_x","roots":[]}"#).unwrap();
        assert!(cfg.keep_awake);
        let off: Config = serde_json::from_str(r#"{"keepAwake":false}"#).unwrap();
        assert!(!off.keep_awake);
    }
}
