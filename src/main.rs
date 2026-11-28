mod config;
mod mcp;
mod sandbox;

use crate::config::{
    api_key_file, config_file, home_dir, is_valid_tunnel_id, load_api_key, load_config,
    save_api_key, save_config, Root,
};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

fn usage() {
    println!(
        "local-mcp (Rust) — ultra-lightweight headless MCP server + OpenAI Secure MCP Tunnel

Commands:
  local-mcp setup                     Interactive setup (API key, Tunnel ID, roots)
  local-mcp set-key [KEY]             Save OpenAI Restricted API key (chmod 600)
  local-mcp start [--local-only] [--read-only]
                                      Run MCP server + OpenAI tunnel-client
  local-mcp roots                     List approved project folders
  local-mcp add-root <path> [name]    Approve a project folder
  local-mcp remove-root <name>        Remove an approved folder
  local-mcp install-service           Install macOS LaunchAgent (auto-start at login)
  local-mcp uninstall-service         Remove macOS LaunchAgent"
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
    println!("API key file: {}", api_key_file().display());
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
    println!("Saved API key to {} (mode 600).", api_key_file().display());
    Ok(())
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

    let running = mcp::start_http_server(cfg.roots.clone(), read_only, Arc::clone(&stop))?;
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
        stop.store(true, Ordering::SeqCst);
        let _ = running.handle.join();
        return Err(format!(
            "Invalid or missing tunnelId in {}. Run `local-mcp setup`.",
            config_file().display()
        ));
    }
    let api_key = load_api_key()?;
    if api_key.is_empty() {
        stop.store(true, Ordering::SeqCst);
        let _ = running.handle.join();
        return Err("Missing OpenAI Restricted API key. Run `local-mcp set-key`.".into());
    }

    let health_file = env::temp_dir().join(format!("local-mcp-health-{}.url", std::process::id()));
    let _ = fs::remove_file(&health_file);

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
        .env(
            "MCP_SERVER_URL",
            format!("url={},channel=main", running.local_url),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start tunnel-client ({}): {e}", cfg.tunnel_binary))?;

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

    while !stop.load(Ordering::Relaxed) {
        if let Ok(Some(status)) = child.try_wait() {
            eprintln!("[local-mcp] tunnel-client exited with {status}");
            stop.store(true, Ordering::SeqCst);
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(&health_file);
    let _ = running.handle.join();
    Ok(())
}

fn cmd_install_service() -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let log_dir = home_dir().join("Library").join("Logs").join("local-mcp-bridge");
    fs::create_dir_all(&log_dir).map_err(|e| e.to_string())?;
    let plist = plist_path();
    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let content = format!(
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
        home_dir().display()
    );
    fs::write(&plist, content).map_err(|e| e.to_string())?;
    println!("Wrote LaunchAgent: {}", plist.display());
    println!(
        "Start now with:\n  launchctl unload \"{}\" 2>/dev/null; launchctl load -w \"{}\"",
        plist.display(),
        plist.display()
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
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
        Some("uninstall-service") => {
            let p = plist_path();
            let _ = fs::remove_file(&p);
            println!(
                "Removed {}. If running: launchctl remove {PLIST_LABEL}",
                p.display()
            );
            Ok(())
        }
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
