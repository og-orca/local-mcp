use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tunnel_id: String::new(),
            roots: Vec::new(),
            tunnel_binary: default_tunnel_binary(),
            read_only: false,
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

pub fn load_api_key() -> Result<String, String> {
    if let Ok(val) = env::var("CONTROL_PLANE_API_KEY") {
        let trimmed = val.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    match fs::read_to_string(api_key_file()) {
        Ok(raw) => Ok(raw.trim().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("Failed to read api-key: {e}")),
    }
}

pub fn save_api_key(key: &str) -> Result<(), String> {
    ensure_config_dir()?;
    let path = api_key_file();
    fs::write(&path, format!("{}\n", key.trim()))
        .map_err(|e| format!("Failed to write api-key: {e}"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Failed to chmod api-key: {e}"))?;
    Ok(())
}
