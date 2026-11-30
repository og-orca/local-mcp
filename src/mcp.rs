use crate::config::Root;
use crate::exec::{self, format_result, is_error, KeepAwake, Manager, State};
use crate::sandbox::{self, resolve_safe_path};
use crate::secrets;
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::collections::HashMap;
use std::io::BufRead;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const MAX_READ_BYTES: usize = 128 * 1024;
const MAX_CMD_OUTPUT: usize = 64 * 1024;
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Requests served at once. More get 503 `busy`.
pub const MAX_CONNECTIONS: usize = 32;
/// Blocking tool calls at once (run_command, exec_command, search_files, waiting read_output).
pub const MAX_LONG_JOBS: usize = 16;
const SEARCH_TIMEOUT: Duration = Duration::from_secs(20);
const BUSY_LONG: &str =
    "busy: 16 long calls running; use read_output with wait_ms 0 or kill_session";

/// Everything a tool call needs. Shared by all worker threads.
pub struct Ctx {
    pub roots: Vec<Root>,
    pub read_only: bool,
    pub sessions: Manager,
    pub long_jobs: Limiter,
}

/// A counted limit. A `Permit` gives its slot back on drop, so a panic cannot leak one.
#[derive(Clone)]
pub struct Limiter {
    max: usize,
    used: Arc<AtomicUsize>,
}

pub struct Permit {
    used: Arc<AtomicUsize>,
}

impl Limiter {
    pub fn new(max: usize) -> Self {
        Self { max, used: Arc::new(AtomicUsize::new(0)) }
    }

    pub fn try_acquire(&self) -> Option<Permit> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < self.max).then_some(n + 1))
            .ok()
            .map(|_| Permit { used: Arc::clone(&self.used) })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.used.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Wait time of a `read_output` call. Zero means "return what is there now".
fn read_wait_ms(args: &Value) -> u64 {
    args.get("wait_ms").and_then(Value::as_u64).unwrap_or(5_000).clamp(0, 30_000)
}

/// Pure rule: which tool calls can block for long and so need a long-job permit.
pub fn needs_long_permit(name: &str, args: &Value) -> bool {
    match name {
        "run_command" | "exec_command" | "search_files" => true,
        "read_output" => read_wait_ms(args) > 0,
        _ => false,
    }
}

/// One mutex per canonical file path. Held for a whole read-modify-write, so two edits of one
/// file cannot both read the old text and overwrite each other.
fn path_lock(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let mut map = exec::lock(LOCKS.get_or_init(Default::default));
    // Forget locks nobody holds or waits for.
    map.retain(|_, l| Arc::strong_count(l) > 1);
    Arc::clone(map.entry(path.to_path_buf()).or_default())
}

/// Bounded copy of one pipe of `run_command`, filled by a reader thread.
#[derive(Default)]
struct Capture {
    buf: Vec<u8>,
    overflow: bool,
    eof: bool,
}

fn spawn_capture<R: Read + Send + 'static>(mut stream: R, limit: usize) -> Arc<Mutex<Capture>> {
    let cap = Arc::new(Mutex::new(Capture::default()));
    let shared = Arc::clone(&cap);
    thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            let mut g = exec::lock(&shared);
            let room = limit.saturating_sub(g.buf.len());
            g.buf.extend_from_slice(&chunk[..n.min(room)]);
            g.overflow |= n > room;
        }
        exec::lock(&shared).eof = true;
    });
    cap
}

/// Pure rule: the preview text of a capped stream. After an overflow the partial last word is
/// dropped, so a token cut by the cap is never shown in part.
fn capture_text(cap: &Capture) -> String {
    let mut text = String::from_utf8_lossy(&cap.buf).into_owned();
    if cap.overflow {
        let keep = text.rfind(char::is_whitespace).unwrap_or(0);
        text.truncate(keep);
        text.push_str("\n... (output truncated)");
    }
    text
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
            "description": "Kill a session's whole process group (SIGTERM, then SIGKILL after 2 s if any member is left). The status stays `terminating` until the group is gone.",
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

/// Resolves the optional `cwd` argument. Defaults to the first root.
fn workdir_from(ctx: &Ctx, args: &Value) -> Result<PathBuf, String> {
    let input = args
        .get("cwd")
        .and_then(Value::as_str)
        .unwrap_or_else(|| ctx.roots.first().map(|r| r.path.as_str()).unwrap_or(""));
    resolve_safe_path(&ctx.roots, input, true)
}

/// `rg` with no config file, the shell's scrubbed environment and no stdin. `-e` takes the
/// query as a pattern and `--` ends flags before the path, so a query such as `--pre=...` is
/// searched literally, never parsed as an option.
fn rg_command(query: &str, target: &Path) -> Command {
    let mut cmd = Command::new("rg");
    cmd.args([
        "--no-config",
        "--line-number",
        "--no-heading",
        "--max-columns",
        "500",
        "--max-count",
        "20",
        "-e",
        query,
        "--",
    ])
    .arg(target)
    .env_remove("RIPGREP_CONFIG_PATH")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    exec::scrub_env(&mut cmd);
    cmd
}

/// Splits an rg hit `path:line:text`.
fn parse_hit(hit: &str) -> Option<(&str, usize, &str)> {
    let mut from = 0;
    while let Some(i) = hit[from..].find(':') {
        let colon = from + i;
        let rest = &hit[colon + 1..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest[digits..].starts_with(':') {
            return Some((&hit[..colon], rest[..digits].parse().ok()?, &rest[digits + 1..]));
        }
        from = colon + 1;
    }
    None
}

/// A hit line has lost its context: the key header may be lines away. For files that mention a
/// private key, take the line from the whole masked file (masking keeps line numbers).
fn mask_hits(hits: Vec<String>) -> Vec<String> {
    let mut files: HashMap<String, Option<Vec<String>>> = HashMap::new();
    hits.into_iter()
        .map(|hit| {
            let Some((path, n, _)) = parse_hit(&hit) else { return hit };
            let masked = files.entry(path.to_string()).or_insert_with(|| {
                let text = sandbox::read_text_capped(Path::new(path), sandbox::MAX_READ_FILE_BYTES).ok()?;
                text.contains("PRIVATE KEY")
                    .then(|| secrets::mask_final(&text).lines().map(str::to_string).collect())
            });
            match masked.as_ref().and_then(|lines| lines.get(n.wrapping_sub(1))) {
                Some(line) => format!("{path}:{n}:{line}"),
                None => hit,
            }
        })
        .collect()
}

/// Runs a search command and reads its stdout line by line. After `max_results` lines the child
/// is killed. After `timeout` the child is killed and an error returned.
fn run_search(mut cmd: Command, max_results: usize, timeout: Duration) -> Result<Vec<String>, String> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run search: {e}"))?;
    let stdout = child.stdout.take().ok_or("search stdout unavailable")?;
    let stderr = child.stderr.take().ok_or("search stderr unavailable")?;
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).split(b'\n').map_while(Result::ok) {
            if tx.send(String::from_utf8_lossy(&line).into_owned()).is_err() {
                break;
            }
        }
    });
    let err_text = spawn_capture(stderr, 4096);

    let deadline = Instant::now() + timeout;
    let mut lines = Vec::new();
    loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => {
                lines.push(line);
                if lines.len() >= max_results {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(lines);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Search timed out after {} s. Use a narrower query or path.", timeout.as_secs()));
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let code = child.wait().map_err(|e| e.to_string())?.code().unwrap_or(1);
    if code != 0 && code != 1 {
        let err = capture_text(&exec::lock(&err_text)).trim().to_string();
        return Err(if err.is_empty() { format!("rg exited with code {code}") } else { err });
    }
    Ok(lines)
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
            // Mask the whole file first, then slice: a range that starts inside a key block
            // shows the marker, never a piece of the key.
            let raw = match sandbox::read_text_capped(&target, sandbox::MAX_READ_FILE_BYTES) {
                Ok(text) => secrets::mask_final(&text),
                Err(e) => return tool_err(e),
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

            match run_search(rg_command(query, &target), max_results, SEARCH_TIMEOUT) {
                Ok(lines) if lines.is_empty() => tool_ok("(no matches)".into()),
                Ok(lines) => tool_ok(mask_hits(lines).join("\n")),
                Err(e) => tool_err(e),
            }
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
            if let Some(parent) = target.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return tool_err(e.to_string());
            }
            let file_lock = path_lock(&target);
            let _guard = exec::lock(&file_lock);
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
            // The lock covers the read, the change and the rename.
            let file_lock = path_lock(&target);
            let _guard = exec::lock(&file_lock);
            let current = match sandbox::read_text_capped(&target, sandbox::MAX_READ_FILE_BYTES) {
                Ok(s) => s,
                Err(e) => return tool_err(e),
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
            let stdout = child.stdout.take().map(|o| spawn_capture(o, MAX_CMD_OUTPUT));
            let stderr = child.stderr.take().map(|e| spawn_capture(e, MAX_CMD_OUTPUT));

            let started = Instant::now();
            let deadline = started + Duration::from_millis(timeout_ms);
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

            // Wait for the pipe readers, but never past timeout + 2 s, and never longer than
            // the drain grace after the exit: a descendant may keep the pipes open.
            let drain_until =
                (Instant::now() + exec::DRAIN_GRACE).min(deadline + Duration::from_secs(2));
            let eof = |c: &Option<Arc<Mutex<Capture>>>| {
                c.as_ref().is_none_or(|c| exec::lock(c).eof)
            };
            let mut incomplete = false;
            while !(eof(&stdout) && eof(&stderr)) {
                if Instant::now() >= drain_until {
                    incomplete = true;
                    // The leader is reaped, so the group id is ours only while members live.
                    if exec::group_exists(pid) {
                        exec::kill_group(pid);
                    }
                    let settle = Instant::now() + Duration::from_millis(500);
                    while !(eof(&stdout) && eof(&stderr)) && Instant::now() < settle {
                        thread::sleep(Duration::from_millis(10));
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let text_of_capture = |c: Option<Arc<Mutex<Capture>>>| {
                c.map(|c| capture_text(&exec::lock(&c))).unwrap_or_default()
            };
            let stdout = text_of_capture(stdout);
            let stderr = text_of_capture(stderr);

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
            if incomplete {
                parts.push(
                    "note: output may be incomplete: a child process still held the pipe and was killed."
                        .to_string(),
                );
            }
            // The whole text is final here, so an unterminated key block masks to the end.
            let summary = secrets::mask_final(&parts.join("\n\n"));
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
            let wait_ms = read_wait_ms(args);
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
            // Blocking calls take a long-job permit, released when this call ends (or panics).
            let _permit = if needs_long_permit(name, &args) {
                match ctx.long_jobs.try_acquire() {
                    Some(p) => Some(p),
                    None => {
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": tool_err(BUSY_LONG.into())
                        }));
                    }
                }
            } else {
                None
            };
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
/// `MAX_CONNECTIONS` requests at once get 503 `busy`. Blocking tool calls are limited
/// separately (`MAX_LONG_JOBS`), so control calls still get through.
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
        long_jobs: Limiter::new(MAX_LONG_JOBS),
    });
    let connections = Limiter::new(MAX_CONNECTIONS);
    let secret = secret_path.clone();

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(150)) else {
                continue;
            };
            let Some(permit) = connections.try_acquire() else {
                let _ = req.respond(json_response(503, &json!({ "error": "busy" })));
                continue;
            };
            let ctx = Arc::clone(&ctx);
            let secret = secret.clone();
            thread::spawn(move || {
                let _permit = permit;
                handle_request(&ctx, &secret, req);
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
            long_jobs: Limiter::new(MAX_LONG_JOBS),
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
        let key = format!("sk-{}", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6");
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
            json!({"command": "printf 'one\\n'; sleep 30", "yield_ms": 300}),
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

    // ---- item 7: permits -------------------------------------------------------------

    #[test]
    fn limiter_hands_out_max_permits_and_drop_returns_them() {
        let l = Limiter::new(2);
        let a = l.try_acquire().unwrap();
        let _b = l.try_acquire().unwrap();
        assert!(l.try_acquire().is_none());
        drop(a);
        assert!(l.try_acquire().is_some());
    }

    #[test]
    fn a_panic_while_holding_a_permit_does_not_leak_it() {
        let l = Limiter::new(1);
        let permit = l.try_acquire().unwrap();
        let t = thread::spawn(move || {
            let _p = permit;
            panic!("worker died");
        });
        assert!(t.join().is_err());
        assert!(l.try_acquire().is_some());
    }

    #[test]
    fn only_blocking_tools_need_a_long_job_permit() {
        for (name, args, long) in [
            ("run_command", json!({}), true),
            ("exec_command", json!({}), true),
            ("search_files", json!({}), true),
            ("read_output", json!({}), true), // default wait is 5 s
            ("read_output", json!({"wait_ms": 100}), true),
            ("read_output", json!({"wait_ms": 0}), false),
            ("kill_session", json!({}), false),
            ("list_sessions", json!({}), false),
            ("list_roots", json!({}), false),
            ("read_file", json!({}), false),
        ] {
            assert_eq!(needs_long_permit(name, &args), long, "{name} {args}");
        }
    }

    fn rpc(ctx: &Ctx, id: u64, method: &str, params: Value) -> Value {
        let msg = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        handle_jsonrpc(ctx, &msg).unwrap()
    }

    #[test]
    fn control_calls_answer_while_all_long_job_slots_are_busy() {
        let dir = temp_root("slots");
        let ctx = Arc::new(ctx_for(&dir, false));
        let session = call(&ctx, "exec_command", json!({"command": "sleep 30", "yield_ms": 250}));
        assert!(text_of(&session).contains("session: s1"));

        let mut long = Vec::new();
        for _ in 0..MAX_LONG_JOBS {
            let ctx = Arc::clone(&ctx);
            long.push(thread::spawn(move || {
                call(&ctx, "run_command", json!({"command": "sleep 3"}))
            }));
        }
        thread::sleep(Duration::from_millis(500));

        let started = Instant::now();
        let busy = call(&ctx, "run_command", json!({"command": "true"}));
        assert_eq!(busy["isError"], true);
        assert!(text_of(&busy).starts_with("busy: 16 long calls running"));
        let blocked_poll = call(&ctx, "read_output", json!({"session_id": "s1"}));
        assert!(text_of(&blocked_poll).starts_with("busy:"));

        let pong = rpc(&ctx, 9, "ping", json!({}));
        assert_eq!(pong["result"], json!({}));
        let list = call(&ctx, "list_sessions", json!({}));
        assert!(text_of(&list).contains("s1  running"));
        let quick = call(&ctx, "read_output", json!({"session_id": "s1", "wait_ms": 0}));
        assert_eq!(quick["isError"], false);
        let killed = call(&ctx, "kill_session", json!({"session_id": "s1"}));
        assert!(text_of(&killed).contains("status: killed"));
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());

        for t in long {
            assert_eq!(t.join().unwrap()["isError"], false);
        }
        // The slots are free again.
        assert_eq!(call(&ctx, "run_command", json!({"command": "true"}))["isError"], false);
        fs::remove_dir_all(&dir).unwrap();
    }

    // ---- item 4: concurrent edits ----------------------------------------------------

    #[test]
    fn two_concurrent_edits_of_one_file_both_survive() {
        let dir = temp_root("edits");
        let ctx = Arc::new(ctx_for(&dir, false));
        for round in 0..40 {
            let name = format!("f{round}.txt");
            let filler = "padding line\n".repeat(20_000);
            fs::write(dir.join(&name), format!("AAA\n{filler}BBB\n")).unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for (old, new) in [("AAA", "one"), ("BBB", "two")] {
                let (ctx, barrier, name) = (Arc::clone(&ctx), Arc::clone(&barrier), name.clone());
                handles.push(thread::spawn(move || {
                    barrier.wait();
                    call(&ctx, "edit_file", json!({"path": name, "old_text": old, "new_text": new}))
                }));
            }
            for h in handles {
                assert_eq!(h.join().unwrap()["isError"], false);
            }
            let text = fs::read_to_string(dir.join(&name)).unwrap();
            assert!(text.starts_with("one\n") && text.ends_with("two\n"), "round {round} lost an edit");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    // ---- item 5: bounded reads and searches ------------------------------------------

    fn mkfifo(path: &Path) {
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    #[test]
    fn read_and_edit_refuse_a_fifo_instead_of_blocking() {
        let dir = temp_root("fifo");
        mkfifo(&dir.join("pipe"));
        let ctx = ctx_for(&dir, false);
        let started = Instant::now();
        let read = call(&ctx, "read_file", json!({"path": "pipe"}));
        assert_eq!(read["isError"], true);
        assert!(text_of(&read).contains("not a regular file"));
        let edit = call(&ctx, "edit_file", json!({"path": "pipe", "old_text": "a", "new_text": "b"}));
        assert_eq!(edit["isError"], true);
        assert!(text_of(&edit).contains("not a regular file"));
        assert!(started.elapsed() < Duration::from_secs(2));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn edit_file_refuses_a_file_over_8_mib() {
        let dir = temp_root("big-edit");
        fs::File::create(dir.join("big.txt"))
            .unwrap()
            .set_len(sandbox::MAX_READ_FILE_BYTES + 1)
            .unwrap();
        let ctx = ctx_for(&dir, false);
        let res = call(&ctx, "edit_file", json!({"path": "big.txt", "old_text": "a", "new_text": "b"}));
        assert_eq!(res["isError"], true);
        assert!(text_of(&res).contains("byte limit"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn search_stops_after_max_results_lines_and_kills_the_child() {
        let started = Instant::now();
        let mut cmd = Command::new("yes");
        cmd.arg("match");
        let lines = run_search(cmd, 5, Duration::from_secs(10)).unwrap();
        assert_eq!(lines, vec!["match"; 5]);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn search_times_out_and_kills_a_silent_child() {
        let started = Instant::now();
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let err = run_search(cmd, 5, Duration::from_millis(400)).unwrap_err();
        assert!(err.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn search_reports_rg_errors() {
        let dir = temp_root("search-err");
        let ctx = ctx_for(&dir, true);
        let res = call(&ctx, "search_files", json!({"query": "("}));
        assert_eq!(res["isError"], true);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_body_only_search_hit_inside_a_key_block_is_masked() {
        let dir = temp_root("search-pem");
        fs::write(
            dir.join("k.pem"),
            "head\n-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34Gk\nQUJDREVG\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        let ctx = ctx_for(&dir, true);
        let text = text_of(&call(&ctx, "search_files", json!({"query": "MIIBOg"})));
        assert!(text.contains(":3:"), "{text}");
        assert!(!text.contains("MIIBOg"), "{text}");
        assert!(text.contains("[private key line hidden by local-mcp]"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hit_lines_parse_into_path_line_and_text() {
        assert_eq!(parse_hit("/a/b.txt:12:some: text"), Some(("/a/b.txt", 12, "some: text")));
        assert_eq!(parse_hit("no hit here"), None);
    }

    #[test]
    fn search_returns_at_most_max_results_lines() {
        let dir = temp_root("search-max");
        fs::write(dir.join("a.txt"), "hit\n".repeat(50)).unwrap();
        let ctx = ctx_for(&dir, true);
        let res = call(&ctx, "search_files", json!({"query": "hit", "max_results": 3}));
        assert_eq!(text_of(&res).lines().count(), 3);
        fs::remove_dir_all(&dir).unwrap();
    }

    // ---- item 6: rg environment -------------------------------------------------------

    #[test]
    fn rg_runs_without_config_and_without_the_config_variable() {
        let cmd = rg_command("q", Path::new("/tmp"));
        let args: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(args.contains(&"--no-config".to_string()));
        assert!(args.contains(&"--max-columns".to_string()));
        let removed = cmd
            .get_envs()
            .any(|(k, v)| k == "RIPGREP_CONFIG_PATH" && v.is_none());
        assert!(removed);
    }

    #[test]
    fn a_ripgrep_config_with_a_pre_command_never_runs() {
        let dir = temp_root("rg-config");
        let marker = dir.join("marker");
        let script = dir.join("pre.sh");
        fs::write(&script, format!("#!/bin/sh\ntouch '{}'\ncat \"$1\"\n", marker.display())).unwrap();
        fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let config = dir.join("rg.conf");
        fs::write(&config, format!("--pre={}\n", script.display())).unwrap();
        fs::write(dir.join("data.txt"), "needle\n").unwrap();

        // SAFETY: only rg children read this variable, and our rg calls remove it.
        unsafe { std::env::set_var("RIPGREP_CONFIG_PATH", &config) };
        let ctx = ctx_for(&dir, true);
        let res = call(&ctx, "search_files", json!({"query": "needle"}));
        unsafe { std::env::remove_var("RIPGREP_CONFIG_PATH") };

        assert!(text_of(&res).contains("needle"), "{}", text_of(&res));
        assert!(!marker.exists(), "the --pre script from the rg config ran");
        fs::remove_dir_all(&dir).unwrap();
    }

    // ---- item 3: masking --------------------------------------------------------------

    #[test]
    fn read_file_masks_the_whole_file_before_slicing_lines() {
        let dir = temp_root("read-mask");
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34Gk\nxFhD90vcNLYLInFEX6Ppy1\n-----END RSA PRIVATE KEY-----";
        fs::write(dir.join("k.txt"), format!("one\n{pem}\nafter\n")).unwrap();
        let ctx = ctx_for(&dir, true);
        // The range starts inside the block: the marker shows, the key lines do not.
        let res = call(&ctx, "read_file", json!({"path": "k.txt", "start_line": 3}));
        let text = text_of(&res);
        assert!(!text.contains("MIIB") && !text.contains("xFhD"), "{text}");
        let all = text_of(&call(&ctx, "read_file", json!({"path": "k.txt"})));
        assert!(all.contains("[private key hidden by local-mcp]") && all.contains("after"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_file_keeps_line_numbers_across_a_masked_key_block() {
        let dir = temp_root("read-lines");
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34Gk\nxFhD90vcNLYLInFEX6Ppy1\nQUJDREVGRw\n-----END RSA PRIVATE KEY-----";
        fs::write(dir.join("k.txt"), format!("one\ntwo\n{pem}\nsix\nseven\n")).unwrap();
        let ctx = ctx_for(&dir, true);
        let text = text_of(&call(&ctx, "read_file", json!({"path": "k.txt", "start_line": 8})));
        assert_eq!(text, "8: six\n9: seven");
        let all = text_of(&call(&ctx, "read_file", json!({"path": "k.txt"})));
        assert_eq!(all.lines().count(), 9);
        assert!(all.contains("3: [private key hidden by local-mcp]"));
        assert!(all.contains("7: [private key line hidden by local-mcp]"));
        assert!(!all.contains("MIIB"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_file_masks_an_unterminated_key_block() {
        let dir = temp_root("read-mask-open");
        fs::write(dir.join("k.txt"), "x\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n").unwrap();
        let ctx = ctx_for(&dir, true);
        let text = text_of(&call(&ctx, "read_file", json!({"path": "k.txt"})));
        assert!(!text.contains("MIIEvQ"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exec_then_read_output_never_shows_a_split_key() {
        let dir = temp_root("multi-poll");
        let ctx = ctx_for(&dir, false);
        let key = format!("sk-{}", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6");
        let (head, tail) = key.split_at(14);
        let cmd = format!("printf 'a {head}'; sleep 1; printf '{tail} b\\n'; sleep 1; echo done");
        let first = call(&ctx, "exec_command", json!({"command": cmd, "yield_ms": 300}));
        let mut all = text_of(&first);
        loop {
            assert!(!all.contains(head), "leaked a partial key: {all}");
            if all.contains("exited") {
                break;
            }
            let next = call(&ctx, "read_output", json!({"session_id": "s1", "wait_ms": 1500}));
            all.push_str(&text_of(&next));
        }
        assert!(all.contains("[OpenAI key hidden by local-mcp]"), "{all}");
        assert!(all.contains("done"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_command_preview_never_ends_in_half_a_token() {
        let dir = temp_root("preview");
        let ctx = ctx_for(&dir, false);
        // 70 KiB of words, then a key that starts before the 64 KiB cap and ends after it.
        let cmd = "yes 'abcdefg' | head -c 65520 | tr '\\n' ' '; printf 'sk-Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6 tail'".to_string();
        let res = call(&ctx, "run_command", json!({"command": cmd}));
        let text = text_of(&res);
        assert!(!text.contains("sk-Q1w2"), "partial key shown");
        assert!(text.contains("output truncated"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_command_returns_when_a_descendant_keeps_the_pipe_open() {
        let dir = temp_root("run-pipe");
        let ctx = ctx_for(&dir, false);
        let started = Instant::now();
        let res = call(&ctx, "run_command", json!({"command": "echo hi; sleep 30 &", "timeout_ms": 5000}));
        assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
        let text = text_of(&res);
        assert!(text.contains("hi") && text.contains("incomplete"), "{text}");
        assert!(text.contains("killed"), "{text}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
