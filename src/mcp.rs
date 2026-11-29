use crate::config::Root;
use crate::exec::{self, format_result, is_error, KeepAwake, Manager, State};
use crate::sandbox::{self, resolve_safe_path};
use crate::secrets;
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const MAX_READ_BYTES: usize = 128 * 1024;
const MAX_CMD_OUTPUT: usize = 64 * 1024;
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_HTTP_WORKERS: usize = 16;

/// Everything a tool call needs. Shared by all worker threads.
pub struct Ctx {
    pub roots: Vec<Root>,
    pub read_only: bool,
    pub sessions: Manager,
}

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

fn session_result(id: u64, state: State, output: &str) -> Value {
    let text = format_result(id, state, output);
    if is_error(state) {
        tool_err(text)
    } else {
        tool_ok(text)
    }
}

/// Accepts "s12" or "12".
pub fn parse_session_id(raw: &str) -> Option<u64> {
    let t = raw.trim();
    t.strip_prefix('s').unwrap_or(t).parse().ok()
}

/// Pure rule for the `list_sessions` line.
pub fn session_line(id: u64, state: State, cwd: &str, command: &str) -> String {
    let short: String = command.chars().take(80).collect();
    format!(
        "s{id}  {}  {cwd}  {short}",
        crate::exec::status_text(state)
    )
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
            "description": "Read a UTF-8 text file inside an approved root (optional 1-based line range). Files over 8 MiB are refused; use search_files for those.",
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
            "description": "Search text/regex in files inside an approved directory using ripgrep. The query is always a literal pattern passed to rg with -e, so it can never act as an rg flag.",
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
            "description": "Create or overwrite a text file inside an approved root. The write is atomic.",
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
            "description": "Replace an exact substring in a file inside an approved root. The write is atomic.",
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
            "description": "Run a shell command in an approved project directory and wait for it (timeout up to 120 s). Use exec_command for anything that may take longer than 20 s.",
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
        tools.push(json!({
            "name": "exec_command",
            "description": "Start a shell command in the background (its own process group) and return after yield_ms or when it ends. Use read_output to get more output and kill_session to stop it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "yield_ms": { "type": "integer", "minimum": 250, "maximum": 30000 }
                },
                "required": ["command"]
            }
        }));
        tools.push(json!({
            "name": "read_output",
            "description": "Return output not yet returned for a session. Returns early when new output arrives or the command ends.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "wait_ms": { "type": "integer", "minimum": 0, "maximum": 30000 }
                },
                "required": ["session_id"]
            }
        }));
        tools.push(json!({
            "name": "kill_session",
            "description": "Kill a session's whole process group (SIGTERM, then SIGKILL after 2 s).",
            "inputSchema": {
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }
        }));
        tools.push(json!({
            "name": "list_sessions",
            "description": "List background command sessions: id, status, cwd and the start of the command.",
            "inputSchema": { "type": "object", "properties": {} }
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

/// Resolves the optional `cwd` argument. Defaults to the first root.
fn workdir_from(ctx: &Ctx, args: &Value) -> Result<PathBuf, String> {
    let input = args
        .get("cwd")
        .and_then(Value::as_str)
        .unwrap_or_else(|| ctx.roots.first().map(|r| r.path.as_str()).unwrap_or(""));
    resolve_safe_path(&ctx.roots, input, true)
}

fn call_tool(ctx: &Ctx, name: &str, args: &Value) -> Value {
    let roots = &ctx.roots;
    let read_only = ctx.read_only;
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
            let len = match fs::metadata(&target) {
                Ok(m) => m.len(),
                Err(e) => return tool_err(e.to_string()),
            };
            if let Err(e) = sandbox::check_read_size(len, sandbox::MAX_READ_FILE_BYTES) {
                return tool_err(e);
            }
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

            // `-e` takes the query as a pattern and `--` ends flags before the path,
            // so a query such as `--pre=...` is searched literally, never parsed as an option.
            let output = match Command::new("rg")
                .args(["--line-number", "--no-heading", "--max-count", "20", "-e", query, "--"])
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
            match sandbox::write_atomic(&target, content.as_bytes()) {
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
            match sandbox::write_atomic(&target, updated.as_bytes()) {
                Ok(()) => tool_ok(format!("Updated {}", target.display())),
                Err(e) => tool_err(e.to_string()),
            }
        }

        "run_command" if !read_only => {
            let Some(command) = args.get("command").and_then(Value::as_str) else {
                return tool_err("Missing required argument: command".into());
            };
            let workdir = match workdir_from(ctx, args) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(30_000)
                .clamp(1_000, 120_000);

            let _hold = ctx.sessions.keep_awake().hold();
            let mut child = match exec::shell_command(command, &workdir).spawn() {
                Ok(c) => c,
                Err(e) => return tool_err(format!("Failed to spawn shell: {e}")),
            };
            let pid = child.id();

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
                            exec::kill_group(pid);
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

        "exec_command" if !read_only => {
            let Some(command) = args.get("command").and_then(Value::as_str) else {
                return tool_err("Missing required argument: command".into());
            };
            let workdir = match workdir_from(ctx, args) {
                Ok(p) => p,
                Err(e) => return tool_err(e),
            };
            let yield_ms = args
                .get("yield_ms")
                .and_then(Value::as_u64)
                .unwrap_or(10_000)
                .clamp(250, 30_000);
            let session = match ctx.sessions.start(command, &workdir) {
                Ok(s) => s,
                Err(e) => return tool_err(e),
            };
            let (state, output) = session.collect(Duration::from_millis(yield_ms), false);
            session_result(session.id, state, &output)
        }

        "read_output" if !read_only => {
            let Some(raw) = args.get("session_id").and_then(Value::as_str) else {
                return tool_err("Missing required argument: session_id".into());
            };
            let Some(id) = parse_session_id(raw) else {
                return tool_err(format!("unknown session: {raw}"));
            };
            let Some(session) = ctx.sessions.get(id) else {
                return tool_err(format!("unknown session: {raw}"));
            };
            let wait_ms = args
                .get("wait_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5_000)
                .clamp(0, 30_000);
            let (state, output) = session.collect(Duration::from_millis(wait_ms), true);
            session_result(id, state, &output)
        }

        "kill_session" if !read_only => {
            let Some(raw) = args.get("session_id").and_then(Value::as_str) else {
                return tool_err("Missing required argument: session_id".into());
            };
            let Some(id) = parse_session_id(raw) else {
                return tool_err(format!("unknown session: {raw}"));
            };
            let Some(session) = ctx.sessions.get(id) else {
                return tool_err(format!("unknown session: {raw}"));
            };
            let state = session.kill();
            let (_, output) = session.collect(Duration::ZERO, false);
            session_result(id, state, &output)
        }

        "list_sessions" if !read_only => {
            let lines: Vec<String> = ctx
                .sessions
                .list()
                .iter()
                .map(|s| session_line(s.id, s.state(), &s.cwd, &s.command))
                .collect();
            tool_ok(if lines.is_empty() {
                "(no sessions)".into()
            } else {
                lines.join("\n")
            })
        }

        _ => tool_err(format!("Unknown or disabled tool: {name}")),
    }
}

fn handle_jsonrpc(ctx: &Ctx, msg: &Value) -> Option<Value> {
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
            "result": list_tools(ctx.read_only)
        })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let mut result = call_tool(ctx, name, &args);
            // The one place where tool results leave the server: mask secrets here.
            secrets::mask_result(&mut result);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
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

fn handle_request(ctx: &Ctx, secret_path: &str, mut req: Request) {
    let url = req.url().split('?').next().unwrap_or("/").to_string();

    if url == "/health" && *req.method() == Method::Get {
        let _ = req.respond(json_response(
            200,
            &json!({ "ok": true, "roots": ctx.roots.len(), "readOnly": ctx.read_only }),
        ));
        return;
    }

    if url != secret_path {
        let _ = req.respond(json_response(404, &json!({ "error": "not_found" })));
        return;
    }

    if *req.method() != Method::Post {
        let _ = req.respond(json_response(405, &json!({ "error": "method_not_allowed" })));
        return;
    }

    // Read at most one byte past the limit, so a huge body is never held in memory.
    let mut body = Vec::new();
    if req
        .as_reader()
        .take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .is_err()
    {
        let _ = req.respond(json_response(400, &json!({ "error": "read_error" })));
        return;
    }
    if body.len() > MAX_BODY_BYTES {
        let _ = req.respond(json_response(413, &json!({ "error": "payload_too_large" })));
        return;
    }

    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            let _ = req.respond(json_response(400, &json!({ "error": "invalid_json" })));
            return;
        }
    };

    match handle_jsonrpc(ctx, &parsed) {
        Some(reply) => {
            let _ = req.respond(json_response(200, &reply));
        }
        None => {
            let _ = req.respond(Response::empty(StatusCode(202)));
        }
    }
}

pub struct RunningServer {
    pub port: u16,
    pub local_url: String,
    pub handle: thread::JoinHandle<()>,
}

/// Accepts requests on one thread and serves each on its own worker thread. More than
/// `MAX_HTTP_WORKERS` requests at once get 503 `busy`.
pub fn start_http_server(
    roots: Vec<Root>,
    read_only: bool,
    stop: Arc<AtomicBool>,
    keep_awake: bool,
) -> Result<RunningServer, String> {
    let server = Server::http("127.0.0.1:0").map_err(|e| format!("Failed to bind HTTP: {e}"))?;
    let port = server
        .server_addr()
        .to_ip()
        .ok_or("Missing bound IP")?
        .port();
    let secret_path = format!("/mcp/{}", random_hex_16());
    let local_url = format!("http://127.0.0.1:{port}{secret_path}");

    let ctx = Arc::new(Ctx {
        roots,
        read_only,
        sessions: Manager::new(KeepAwake::new(keep_awake)),
    });
    let active = Arc::new(AtomicUsize::new(0));
    let secret = secret_path.clone();

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(150)) else {
                continue;
            };
            if active.load(Ordering::Acquire) >= MAX_HTTP_WORKERS {
                let _ = req.respond(json_response(503, &json!({ "error": "busy" })));
                continue;
            }
            active.fetch_add(1, Ordering::AcqRel);
            let ctx = Arc::clone(&ctx);
            let active = Arc::clone(&active);
            let secret = secret.clone();
            thread::spawn(move || {
                handle_request(&ctx, &secret, req);
                active.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });

    Ok(RunningServer {
        port,
        local_url,
        handle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpStream;
    use std::path::Path;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("local-mcp-mcp-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ctx_for(dir: &Path, read_only: bool) -> Ctx {
        Ctx {
            roots: vec![Root {
                name: "test".into(),
                path: dir.display().to_string(),
            }],
            read_only,
            sessions: Manager::new(KeepAwake::new(false)),
        }
    }

    fn text_of(v: &Value) -> String {
        v["content"][0]["text"].as_str().unwrap_or("").to_string()
    }

    /// Sends one raw HTTP request and returns (status line, body).
    fn http(port: u16, method: &str, path: &str, body: &[u8]) -> (String, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        let _ = s.write_all(body);
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        let status = resp.lines().next().unwrap_or("").to_string();
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }

    /// The secret path is the part of the local URL after the port.
    fn secret_path(srv: &RunningServer) -> String {
        srv.local_url
            .trim_start_matches(&format!("http://127.0.0.1:{}", srv.port))
            .to_string()
    }

    fn stop_server(stop: &AtomicBool, srv: RunningServer) {
        stop.store(true, Ordering::SeqCst);
        let _ = srv.handle.join();
    }

    fn call(ctx: &Ctx, name: &str, args: Value) -> Value {
        let msg = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
        handle_jsonrpc(ctx, &msg).unwrap()["result"].clone()
    }

    #[test]
    fn session_id_parses_with_or_without_prefix() {
        assert_eq!(parse_session_id("s12"), Some(12));
        assert_eq!(parse_session_id(" 12 "), Some(12));
        assert_eq!(parse_session_id("x1"), None);
        assert_eq!(parse_session_id(""), None);
    }

    #[test]
    fn session_line_shows_status_cwd_and_80_chars_of_command() {
        let long = "x".repeat(100);
        let line = session_line(7, State::Running, "/tmp/p", &long);
        assert_eq!(line, format!("s7  running  /tmp/p  {}", "x".repeat(80)));
    }

    #[test]
    fn search_treats_dash_query_as_literal_text() {
        let dir = temp_root("search-literal");
        fs::write(dir.join("a.txt"), "before --pre=touch /tmp/x after\nplain line\n").unwrap();
        let ctx = ctx_for(&dir, true);
        let res = call(&ctx, "search_files", json!({"query": "--pre=touch"}));
        assert_eq!(res["isError"], false);
        assert!(text_of(&res).contains("--pre=touch /tmp/x"));
        let flag_like = call(&ctx, "search_files", json!({"query": "--files"}));
        assert_eq!(text_of(&flag_like), "(no matches)");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_file_refuses_files_over_8_mib_without_reading_them() {
        let dir = temp_root("big-file");
        let f = fs::File::create(dir.join("big.bin")).unwrap();
        f.set_len(sandbox::MAX_READ_FILE_BYTES + 1).unwrap();
        let ctx = ctx_for(&dir, true);
        let res = call(&ctx, "read_file", json!({"path": "big.bin"}));
        assert_eq!(res["isError"], true);
        assert!(text_of(&res).contains("search_files"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tool_results_are_masked_before_they_leave_call_tool() {
        let dir = temp_root("mask");
        let key = format!("sk-{}", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6".to_string());
        let ctx = ctx_for(&dir, false);
        let res = call(
            &ctx,
            "run_command",
            json!({"command": format!("printf '%s' {key}")}),
        );
        let text = text_of(&res);
        assert!(!text.contains(&key));
        assert!(text.contains("[OpenAI key hidden by local-mcp]"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exec_session_yields_then_read_output_then_kill() {
        let dir = temp_root("exec");
        let ctx = ctx_for(&dir, false);
        let started = Instant::now();
        let first = call(
            &ctx,
            "exec_command",
            json!({"command": "printf one; sleep 30", "yield_ms": 300}),
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        let text = text_of(&first);
        assert!(text.starts_with("session: s1\nstatus: running\noutput:\n"));
        assert!(text.contains("one"));
        assert_eq!(first["isError"], false);

        let killed = call(&ctx, "kill_session", json!({"session_id": "s1"}));
        assert_eq!(killed["isError"], true);
        assert!(text_of(&killed).contains("status: killed"));

        let unknown = call(&ctx, "read_output", json!({"session_id": "s99"}));
        assert_eq!(unknown["isError"], true);
        assert!(text_of(&unknown).contains("unknown session"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_only_mode_hides_session_and_write_tools() {
        let dir = temp_root("ro");
        let ctx = ctx_for(&dir, true);
        let names: Vec<String> = list_tools(true)["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        for hidden in ["exec_command", "read_output", "kill_session", "list_sessions", "run_command", "write_file"] {
            assert!(!names.contains(&hidden.to_string()), "{hidden} should be hidden");
        }
        let res = call(&ctx, "exec_command", json!({"command": "echo hi"}));
        assert_eq!(res["isError"], true);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn http_rejects_bodies_over_4_mib_with_413() {
        let dir = temp_root("http-413");
        let stop = Arc::new(AtomicBool::new(false));
        let srv = start_http_server(
            vec![Root { name: "t".into(), path: dir.display().to_string() }],
            true,
            Arc::clone(&stop),
            false,
        )
        .unwrap();
        let body = vec![b'a'; MAX_BODY_BYTES + 1];
        let (status, text) = http(srv.port, "POST", &secret_path(&srv), &body);
        assert!(status.contains("413"), "status was {status}");
        assert!(text.contains("payload_too_large"));
        stop_server(&stop, srv);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn http_reports_non_json_as_invalid_json() {
        let dir = temp_root("http-400");
        let stop = Arc::new(AtomicBool::new(false));
        let srv = start_http_server(
            vec![Root { name: "t".into(), path: dir.display().to_string() }],
            true,
            Arc::clone(&stop),
            false,
        )
        .unwrap();
        let (status, text) = http(srv.port, "POST", &secret_path(&srv), b"not json");
        assert!(status.contains("400"));
        assert!(text.contains("invalid_json"));
        stop_server(&stop, srv);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ping_answers_while_a_long_command_runs() {
        let dir = temp_root("concurrent");
        let stop = Arc::new(AtomicBool::new(false));
        let srv = start_http_server(
            vec![Root { name: "t".into(), path: dir.display().to_string() }],
            false,
            Arc::clone(&stop),
            false,
        )
        .unwrap();
        let port = srv.port;
        let path = secret_path(&srv);
        let long = thread::spawn(move || {
            let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"sleep 3"}}}"#;
            http(port, "POST", &path, body)
        });
        thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        let (status, _) = http(
            srv.port,
            "POST",
            &secret_path(&srv),
            br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        );
        assert!(status.contains("200"));
        assert!(started.elapsed() < Duration::from_secs(1));
        let _ = long.join();
        stop_server(&stop, srv);
        fs::remove_dir_all(&dir).unwrap();
    }
}
