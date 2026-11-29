mod config;
mod doctor;
mod exec;
mod mcp;
mod sandbox;
mod secrets;
mod watchdog;

use crate::config::{
    api_key_file, config_file, home_dir, is_valid_tunnel_id, load_api_key, load_config,
    migrate_legacy_key, save_api_key, save_config, Root,
};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const PLIST_LABEL: &str = "com.local-mcp-bridge";

fn plist_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{PLIST_LABEL}.plist"))
}

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

/// Where the key lives now, for messages. Never the key itself.
fn key_location() -> String {
    if cfg!(target_os = "macos") {
        "the macOS Keychain (service local-mcp, account openai-api-key)".into()
    } else {
        api_key_file().display().to_string()
    }
}

fn usage() {
    println!(
        "local-mcp (Rust) — ultra-lightweight headless MCP server + OpenAI Secure MCP Tunnel

Commands:
  local-mcp setup                     Interactive setup (API key, Tunnel ID, roots)
  local-mcp set-key [KEY]             Save OpenAI Restricted API key (macOS Keychain)
  local-mcp start [--local-only] [--read-only]
                                      Run MCP server + OpenAI tunnel-client (restarts it if it stops)
  local-mcp doctor                    Check config, key, tools and service; exit 1 on any FAIL
  local-mcp roots                     List approved project folders
  local-mcp add-root <path> [name]    Approve a project folder
  local-mcp remove-root <name>        Remove an approved folder
  local-mcp install-service           Install and load the macOS LaunchAgent (auto-start at login)
  local-mcp uninstall-service         Unload and remove the macOS LaunchAgent"
    );
}

fn prompt(label: &str) -> Result<String, String> {
    print!("{label}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().to_string())
}

fn cmd_setup() -> Result<(), String> {
    let mut cfg = load_config()?;
    let existing_key = load_api_key()?;
    println!("OpenAI Tunnels:  https://platform.openai.com/settings/organization/tunnels");
    println!("OpenAI API keys: https://platform.openai.com/settings/organization/api-keys (Restricted: Tunnels Read + Use)\n");
    let tid_hint = if cfg.tunnel_id.is_empty() {
        "tunnel_..."
    } else {
        &cfg.tunnel_id
    };
    let tid = prompt(&format!("OpenAI Tunnel ID [{tid_hint}]: "))?;
    if !tid.is_empty() {
        if !is_valid_tunnel_id(&tid) {
            return Err("Invalid Tunnel ID (expected tunnel_ + 32 hex chars).".into());
        }
        cfg.tunnel_id = tid;
    }

    let key_hint = if existing_key.is_empty() {
        "paste Restricted API key"
    } else {
        "already saved, press Enter to keep"
    };
    let key = prompt(&format!("OpenAI Restricted API key ({key_hint}): "))?;
    if !key.is_empty() {
        save_api_key(&key)?;
        println!("Saved API key to {}.", key_location());
    }

    if cfg.roots.is_empty() {
        let root_in = prompt("Approved project folder path: ")?;
        if !root_in.is_empty() {
            let abs = fs::canonicalize(Path::new(&root_in))
                .map_err(|e| format!("Invalid folder: {e}"))?;
            let name = abs
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_else(|| "project".into());
            cfg.roots.push(Root {
                name,
                path: abs.to_string_lossy().into_owned(),
            });
        }
    }

    save_config(&cfg)?;
    println!("Saved config to {}", config_file().display());
    Ok(())
}

fn cmd_set_key(arg: Option<&str>) -> Result<(), String> {
    let key = match arg {
        Some(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => {
            println!("Create a Restricted API key (Tunnels: Read + Use):");
            println!("  https://platform.openai.com/settings/organization/api-keys");
            prompt("Paste OpenAI Restricted API key: ")?
        }
    };
    if key.is_empty() {
        return Err("API key cannot be empty.".into());
    }
    save_api_key(&key)?;
    println!("Saved API key to {}.", key_location());
    Ok(())
}

/// Copies tunnel-client's stdout and stderr to our stdout, keeping the lines that matter.
fn pipe_client_logs(child: &mut Child) {
    fn log_pipe<R: io::Read + Send + 'static>(stream: Option<R>) {
        if let Some(s) = stream {
            thread::spawn(move || {
                for line in BufReader::new(s).lines().map_while(Result::ok) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                        let lvl = v.get("level").and_then(|x| x.as_str()).unwrap_or("info");
                        let msg = v.get("msg").and_then(|x| x.as_str()).unwrap_or(&line);
                        if lvl.eq_ignore_ascii_case("error")
                            || lvl.eq_ignore_ascii_case("warn")
                            || msg.contains("ready")
                            || msg.contains("connect")
                            || msg.contains("poll")
                            || msg.contains("start")
                        {
                            let err_detail = v
                                .get("error")
                                .or_else(|| v.get("err"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("");
                            let status = v
                                .get("status_code")
                                .or_else(|| v.get("status"))
                                .and_then(|x| x.as_i64());
                            match (status, err_detail.is_empty()) {
                                (Some(code), false) => println!(
                                    "[tunnel-client {}] {msg} (HTTP {code}: {err_detail})",
                                    lvl.to_uppercase()
                                ),
                                (Some(code), true) => println!(
                                    "[tunnel-client {}] {msg} (HTTP {code})",
                                    lvl.to_uppercase()
                                ),
                                (None, false) => println!(
                                    "[tunnel-client {}] {msg}: {err_detail}",
                                    lvl.to_uppercase()
                                ),
                                (None, true) => {
                                    println!("[tunnel-client {}] {msg}", lvl.to_uppercase())
                                }
                            }
                        }
                    } else if !line.trim().is_empty() {
                        println!("[tunnel-client] {line}");
                    }
                }
            });
        }
    }
    log_pipe(child.stdout.take());
    log_pipe(child.stderr.take());
}

/// Stops the HTTP thread, waits for it, and returns the message. The stop flag must be set
/// before the join, or the join never returns.
fn abort_start(stop: &AtomicBool, handle: thread::JoinHandle<()>, msg: String) -> String {
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    msg
}

fn cmd_start(flags: &[String]) -> Result<(), String> {
    let local_only = flags.iter().any(|f| f == "--local-only");
    let read_only_flag = flags.iter().any(|f| f == "--read-only");
    let cfg = load_config()?;
    let read_only = read_only_flag || cfg.read_only;

    if cfg.roots.is_empty() {
        return Err("No approved roots configured. Run `local-mcp add-root <path>`.".into());
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_sig = Arc::clone(&stop);
    ctrlc::set_handler(move || {
        stop_sig.store(true, Ordering::SeqCst);
    })
    .map_err(|e| format!("Failed to set signal handler: {e}"))?;

    let keep_awake = cfg.keep_awake && cfg!(target_os = "macos");
    let running = mcp::start_http_server(cfg.roots.clone(), read_only, Arc::clone(&stop), keep_awake)?;
    let root_names: Vec<&str> = cfg.roots.iter().map(|r| r.name.as_str()).collect();
    println!(
        "[local-mcp] Rust MCP listening on 127.0.0.1:{} (roots: {}, readOnly: {})",
        running.port,
        root_names.join(", "),
        read_only
    );

    if local_only {
        println!("[local-mcp] Local-only mode. URL: {}", running.local_url);
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(150));
        }
        let _ = running.handle.join();
        return Ok(());
    }

    if !is_valid_tunnel_id(&cfg.tunnel_id) {
        let msg = format!(
            "Invalid or missing tunnelId in {}. Run `local-mcp setup`.",
            config_file().display()
        );
        return Err(abort_start(&stop, running.handle, msg));
    }
    let api_key = match load_api_key() {
        Ok(k) if !k.is_empty() => k,
        Ok(_) => {
            let msg = "Missing OpenAI Restricted API key. Run `local-mcp set-key`.".to_string();
            return Err(abort_start(&stop, running.handle, msg));
        }
        Err(e) => return Err(abort_start(&stop, running.handle, e)),
    };

    let health_file = env::temp_dir().join(format!("local-mcp-health-{}.url", std::process::id()));
    let mcp_url = format!("url={},channel=main", running.local_url);
    let spawn = || -> Result<Child, String> {
        let mut child = Command::new(&cfg.tunnel_binary)
            .args([
                "run",
                "--control-plane.tunnel-id",
                &cfg.tunnel_id,
                "--health.listen-addr",
                "127.0.0.1:0",
                "--health.url-file",
                &health_file.to_string_lossy(),
                "--log.format",
                "json",
                "--log.level",
                "info",
            ])
            .env("CONTROL_PLANE_API_KEY", &api_key)
            .env("MCP_SERVER_URL", &mcp_url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start tunnel-client ({}): {e}", cfg.tunnel_binary))?;
        pipe_client_logs(&mut child);
        Ok(child)
    };

    let result = watchdog::supervise(spawn, &health_file, &stop);
    stop.store(true, Ordering::SeqCst);
    let _ = fs::remove_file(&health_file);
    let _ = running.handle.join();
    result
}

fn launchctl(args: &[&str]) -> Result<bool, String> {
    let status = Command::new("launchctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("Failed to run launchctl: {e}"))?;
    Ok(status.success())
}

/// Plist text. Restart throttle 10 s; interactive so it gets normal scheduling.
pub fn plist_xml(exe: &Path, log_dir: &Path, home: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{PLIST_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>start</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardOutPath</key>
  <string>{}</string>
  <key>StandardErrorPath</key>
  <string>{}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:{}/.local/bin</string>
  </dict>
</dict>
</plist>
"#,
        exe.display(),
        log_dir.join("stdout.log").display(),
        log_dir.join("stderr.log").display(),
        home.display()
    )
}

fn cmd_install_service() -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let log_dir = home_dir().join("Library").join("Logs").join("local-mcp-bridge");
    fs::create_dir_all(&log_dir).map_err(|e| e.to_string())?;
    let plist = plist_path();
    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&plist, plist_xml(&exe, &log_dir, &home_dir())).map_err(|e| e.to_string())?;

    let domain = format!("gui/{}", uid());
    let service = format!("{domain}/{PLIST_LABEL}");
    let plist_str = plist.to_string_lossy().into_owned();
    // Replace any running copy. Failure here just means nothing was loaded.
    let _ = launchctl(&["bootout", &service]);
    if !launchctl(&["bootstrap", &domain, &plist_str])? {
        return Err(format!("launchctl bootstrap failed; check {}", plist.display()));
    }
    println!("Installed and loaded LaunchAgent: {}", plist.display());
    Ok(())
}

fn cmd_uninstall_service() -> Result<(), String> {
    let service = format!("gui/{}/{PLIST_LABEL}", uid());
    let _ = launchctl(&["bootout", &service]);
    let p = plist_path();
    let _ = fs::remove_file(&p);
    println!("Unloaded and removed {}", p.display());
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let command = args.first().map(String::as_str);

    // Move a legacy key file into the Keychain once. Prints one line only when it moves.
    if matches!(command, Some("setup" | "set-key" | "start" | "doctor")) {
        match migrate_legacy_key() {
            Ok(Some(msg)) => println!("{msg}"),
            Ok(None) => {}
            Err(e) => eprintln!("[local-mcp] key migration failed: {e}"),
        }
    }

    if command == Some("doctor") {
        std::process::exit(doctor::run());
    }

    let res = match command {
        Some("setup") => cmd_setup(),
        Some("set-key") => cmd_set_key(args.get(1).map(String::as_str)),
        Some("start") => cmd_start(&args[1..]),
        Some("roots") => load_config().map(|cfg| {
            println!(
                "{}",
                serde_json::to_string_pretty(&cfg.roots).unwrap_or_else(|_| "[]".into())
            );
        }),
        Some("add-root") => match args.get(1) {
            Some(target) => fs::canonicalize(Path::new(target))
                .map_err(|e| format!("Invalid path: {e}"))
                .and_then(|abs| {
                    let name = args
                        .get(2)
                        .cloned()
                        .unwrap_or_else(|| {
                            abs.file_name()
                                .map(|n| n.to_string_lossy().to_lowercase())
                                .unwrap_or_else(|| "project".into())
                        });
                    let mut cfg = load_config()?;
                    let abs_str = abs.to_string_lossy().into_owned();
                    cfg.roots.retain(|r| r.name != name && r.path != abs_str);
                    cfg.roots.push(Root {
                        name: name.clone(),
                        path: abs_str.clone(),
                    });
                    save_config(&cfg)?;
                    println!("Added root \"{name}\" -> {abs_str}");
                    Ok(())
                }),
            None => Err("Usage: local-mcp add-root <path> [name]".into()),
        },
        Some("remove-root") => match args.get(1) {
            Some(name) => load_config().and_then(|mut cfg| {
                cfg.roots.retain(|r| r.name != *name);
                save_config(&cfg)?;
                println!("Removed root \"{name}\"");
                Ok(())
            }),
            None => Err("Usage: local-mcp remove-root <name>".into()),
        },
        Some("install-service") => cmd_install_service(),
        Some("uninstall-service") => cmd_uninstall_service(),
        Some("-h" | "--help") | None => {
            usage();
            Ok(())
        }
        Some(other) => {
            usage();
            Err(format!("Unknown command: {other}"))
        }
    };

    if let Err(err) = res {
        eprintln!("[local-mcp] Error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_has_throttle_interactive_and_label() {
        let xml = plist_xml(
            Path::new("/bin/local-mcp"),
            Path::new("/logs"),
            Path::new("/home/u"),
        );
        assert!(xml.contains("<key>ThrottleInterval</key>\n  <integer>10</integer>"));
        assert!(xml.contains("<key>ProcessType</key>\n  <string>Interactive</string>"));
        assert!(xml.contains("<string>com.local-mcp-bridge</string>"));
        assert!(xml.contains("<string>/bin/local-mcp</string>"));
    }
}
