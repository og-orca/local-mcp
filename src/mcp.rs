use crate::config::Root;
use crate::sandbox::resolve_safe_path;
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server, StatusCode};

const MAX_READ_BYTES: usize = 128 * 1024;
const MAX_CMD_OUTPUT: usize = 64 * 1024;

fn random_hex_16() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn tool_ok(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_err(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": true
    })
}

fn list_tools(read_only: bool) -> Value {
    let mut tools = vec![
        json!({
            "name": "list_roots",
            "description": "List approved local project folders.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "list_dir",
            "description": "List files and folders inside an approved directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path (absolute, root-name/rel, or relative to first root)." }
                }
            }
        }),
        json!({
            "name": "read_file",
            "description": "Read a UTF-8 text file inside an approved root (optional 1-based line range).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "search_files",
            "description": "Search text/regex in files inside an approved directory using ripgrep.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "path": { "type": "string" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "required": ["query"]
            }
        }),
    ];

    if !read_only {
        tools.push(json!({
            "name": "write_file",
            "description": "Create or overwrite a text file inside an approved root.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"]
            }
        }));
        tools.push(json!({
            "name": "edit_file",
            "description": "Replace an exact substring in a file inside an approved root.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "old_text": { "type": "string" },
                    "new_text": { "type": "string" },
                    "replace_all": { "type": "boolean" }
                },
                "required": ["path", "old_text", "new_text"]
            }
        }));
        tools.push(json!({
            "name": "run_command",
            "description": "Run a shell command in an approved project directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 120000 }
                },
                "required": ["command"]
            }
        }));
    }

    json!({ "tools": tools })
}

fn read_capped(mut reader: impl Read, limit: usize) -> String {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = reader.read(&mut chunk) {
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(out.len());
        if remaining > 0 {
            out.extend_from_slice(&chunk[..n.min(remaining)]);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn call_tool(roots: &[Root], read_only: bool, name: &str, args: &Value) -> Value {
    match name {
        "list_roots" => tool_ok(serde_json::to_string_pretty(roots).unwrap_or_else(|_| "[]".into())),

        "list_dir" => {
            let input = args
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_else(|| roots.first().map(|r| r.path.as_str()).unwrap_or(""));
            let target = match resolve_safe_path(roots, input, true) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            let entries = match fs::read_dir(&target) {
                Ok(rd) => rd,
                Err(e) => return tool_err(e.to_string()),
            };
            let mut items: Vec<(bool, String)> = Vec::new();
            for entry in entries.flatten() {
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                let name = entry.file_name().to_string_lossy().into_owned();
                items.push((is_dir, name));
            }
            items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let out: Vec<String> = items
                .into_iter()
                .take(300)
                .map(|(is_dir, n)| if is_dir { format!("{n}/") } else { n })
                .collect();
            tool_ok(if out.is_empty() {
                "(empty)".into()
            } else {
                out.join("\n")
            })
        }

        "read_file" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return tool_err("Missing required argument: path".into());
            };
            let target = match resolve_safe_path(roots, path_str, true) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            let raw = match fs::read_to_string(&target) {
                Ok(s) => s,
                Err(e) => return tool_err(e.to_string()),
            };
            let lines: Vec<&str> = raw.lines().collect();
            let start = args
                .get("start_line")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .max(1) as usize;
            let end = args
                .get("end_line")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(lines.len())
                .min(lines.len());

            let mut out = String::new();
            if start <= end && start >= 1 {
                for (idx, line) in lines[start - 1..end].iter().enumerate() {
                    let entry = format!("{}: {line}\n", start + idx);
                    if out.len() + entry.len() > MAX_READ_BYTES {
                        out.push_str("... (truncated; pass start_line/end_line)\n");
                        break;
                    }
                    out.push_str(&entry);
                }
            }
            tool_ok(out.trim_end_matches('\n').to_string())
        }

        "search_files" => {
            let Some(query) = args.get("query").and_then(Value::as_str) else {
                return tool_err("Missing required argument: query".into());
            };
            let input = args
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_else(|| roots.first().map(|r| r.path.as_str()).unwrap_or(""));
            let target = match resolve_safe_path(roots, input, true) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            let max_results = args
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(60)
                .clamp(1, 200) as usize;

            let output = match Command::new("rg")
                .args(["--line-number", "--no-heading", "--max-count", "20", query])
                .arg(&target)
                .output()
            {
                Ok(o) => o,
                Err(e) => return tool_err(format!("Failed to run rg: {e}")),
            };
            let code = output.status.code().unwrap_or(1);
            if code != 0 && code != 1 {
                let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return tool_err(if err.is_empty() {
                    format!("rg exited with code {code}")
                } else {
                    err
                });
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let lines: Vec<&str> = stdout.lines().take(max_results).collect();
            tool_ok(if lines.is_empty() {
                "(no matches)".into()
            } else {
                lines.join("\n")
            })
        }

        "write_file" if !read_only => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return tool_err("Missing required argument: path".into());
            };
            let Some(content) = args.get("content").and_then(Value::as_str) else {
                return tool_err("Missing required argument: content".into());
            };
            let target = match resolve_safe_path(roots, path_str, false) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            if let Some(parent) = target.parent() {
                if let Err(e) = fs::create_dir_all(parent) {
                    return tool_err(e.to_string());
                }
            }
            match fs::write(&target, content) {
                Ok(()) => tool_ok(format!("Wrote {} bytes to {}", content.len(), target.display())),
                Err(e) => tool_err(e.to_string()),
            }
        }

        "edit_file" if !read_only => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return tool_err("Missing required argument: path".into());
            };
            let Some(old_text) = args.get("old_text").and_then(Value::as_str) else {
                return tool_err("Missing required argument: old_text".into());
            };
            let Some(new_text) = args.get("new_text").and_then(Value::as_str) else {
                return tool_err("Missing required argument: new_text".into());
            };
            let replace_all = args
                .get("replace_all")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let target = match resolve_safe_path(roots, path_str, true) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            let current = match fs::read_to_string(&target) {
                Ok(s) => s,
                Err(e) => return tool_err(e.to_string()),
            };
            if !current.contains(old_text) {
                return tool_err("old_text was not found in the file.".into());
            }
            let updated = if replace_all {
                current.replace(old_text, new_text)
            } else {
                current.replacen(old_text, new_text, 1)
            };
            match fs::write(&target, updated) {
                Ok(()) => tool_ok(format!("Updated {}", target.display())),
                Err(e) => tool_err(e.to_string()),
            }
        }

        "run_command" if !read_only => {
            let Some(command) = args.get("command").and_then(Value::as_str) else {
                return tool_err("Missing required argument: command".into());
            };
            let cwd_input = args
                .get("cwd")
                .and_then(Value::as_str)
                .unwrap_or_else(|| roots.first().map(|r| r.path.as_str()).unwrap_or(""));
            let workdir = match resolve_safe_path(roots, cwd_input, true) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(30_000)
                .clamp(1_000, 120_000);

            let mut child = match Command::new("/bin/zsh")
                .args(["-lc", command])
                .current_dir(&workdir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => return tool_err(format!("Failed to spawn shell: {e}")),
            };

            let stdout_handle = child.stdout.take().map(|out| {
                thread::spawn(move || read_capped(out, MAX_CMD_OUTPUT))
            });
            let stderr_handle = child.stderr.take().map(|err| {
                thread::spawn(move || read_capped(err, MAX_CMD_OUTPUT))
            });

            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            let mut timed_out = false;
            let status_code = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status.code().unwrap_or(1),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            timed_out = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            break -1;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break 1,
                }
            };

            let stdout = stdout_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let stderr = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();

            let mut parts = vec![if timed_out {
                "exit: TIMEOUT".to_string()
            } else {
                format!("exit: {status_code}")
            }];
            if !stdout.is_empty() {
                parts.push(format!("stdout:\n{stdout}"));
            }
            if !stderr.is_empty() {
                parts.push(format!("stderr:\n{stderr}"));
            }
            let summary = parts.join("\n\n");
            if timed_out || status_code != 0 {
                tool_err(summary)
            } else {
                tool_ok(summary)
            }
        }

        _ => tool_err(format!("Unknown or disabled tool: {name}")),
    }
}

fn handle_jsonrpc(roots: &[Root], read_only: bool, msg: &Value) -> Option<Value> {
    let id = msg.get("id");
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC notifications have no `id`
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap().clone();

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "local-mcp-rs", "version": "0.1.0" }
            }
        })),
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": list_tools(read_only)
        })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": call_tool(roots, read_only, name, &args)
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

fn json_response(status: u16, body: &Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    Response::from_data(bytes)
        .with_status_code(StatusCode(status))
        .with_header(header)
}

pub struct RunningServer {
    pub port: u16,
    pub local_url: String,
    pub handle: thread::JoinHandle<()>,
}

pub fn start_http_server(
    roots: Vec<Root>,
    read_only: bool,
    stop: Arc<AtomicBool>,
) -> Result<RunningServer, String> {
    let server = Server::http("127.0.0.1:0").map_err(|e| format!("Failed to bind HTTP: {e}"))?;
    let port = server
        .server_addr()
        .to_ip()
        .ok_or("Missing bound IP")?
        .port();
    let secret_path = format!("/mcp/{}", random_hex_16());
    let local_url = format!("http://127.0.0.1:{port}{secret_path}");

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let Ok(Some(mut req)) = server.recv_timeout(Duration::from_millis(150)) else {
                continue;
            };
            let url = req.url().split('?').next().unwrap_or("/");

            if url == "/health" && *req.method() == Method::Get {
                let _ = req.respond(json_response(
                    200,
                    &json!({ "ok": true, "roots": roots.len(), "readOnly": read_only }),
                ));
                continue;
            }

            if url != secret_path {
                let _ = req.respond(json_response(404, &json!({ "error": "not_found" })));
                continue;
            }

            if *req.method() != Method::Post {
                let _ = req.respond(json_response(405, &json!({ "error": "method_not_allowed" })));
                continue;
            }

            let mut body_str = String::new();
            if req.as_reader().read_to_string(&mut body_str).is_err() {
                let _ = req.respond(json_response(400, &json!({ "error": "read_error" })));
                continue;
            }

            let parsed: Value = match serde_json::from_str(&body_str) {
                Ok(v) => v,
                Err(_) => {
                    let _ = req.respond(json_response(400, &json!({ "error": "invalid_json" })));
                    continue;
                }
            };

            match handle_jsonrpc(&roots, read_only, &parsed) {
                Some(reply) => {
                    let _ = req.respond(json_response(200, &reply));
                }
                None => {
                    let _ = req.respond(Response::empty(StatusCode(202)));
                }
            }
        }
    });

    Ok(RunningServer {
        port,
        local_url,
        handle,
    })
}
