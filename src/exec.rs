use crate::secrets;
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_PENDING_BYTES: usize = 256 * 1024;
pub const MAX_RUNNING: usize = 16;
pub const MAX_FINISHED: usize = 32;
pub const FINISHED_TTL_MS: u64 = 10 * 60 * 1000;
const KILL_GRACE: Duration = Duration::from_secs(2);
/// How long a session waits for pipe readers after the leader exited.
pub const DRAIN_GRACE: Duration = Duration::from_secs(2);
const TRUNCATED_MARK: &str = "... (output truncated)\n";
pub const INCOMPLETE_NOTE: &str =
    "... (output may be incomplete: a child process still holds the pipe)\n";

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Pure rules
// ---------------------------------------------------------------------------

/// Appends `data`, keeping only the last `cap` bytes. Sets `truncated` when bytes were dropped.
/// After a cut, the partial first word is dropped too, so no half token is ever shown.
pub fn append_capped(pending: &mut Vec<u8>, truncated: &mut bool, data: &[u8], cap: usize) {
    pending.extend_from_slice(data);
    if pending.len() > cap {
        let excess = pending.len() - cap;
        pending.drain(..excess);
        let skip = pending
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(pending.len());
        pending.drain(..skip);
        *truncated = true;
    }
}

/// Drains unread bytes as text. An incomplete UTF-8 sequence at the end stays in `pending`
/// until more bytes arrive, unless `flush` is set. Invalid bytes become U+FFFD.
pub fn decode_pending(pending: &mut Vec<u8>, flush: bool) -> String {
    let mut out = String::new();
    let mut at = 0;
    while at < pending.len() {
        match std::str::from_utf8(&pending[at..]) {
            Ok(text) => {
                out.push_str(text);
                at = pending.len();
            }
            Err(e) => {
                let valid = e.valid_up_to();
                out.push_str(&String::from_utf8_lossy(&pending[at..at + valid]));
                at += valid;
                match e.error_len() {
                    Some(n) => {
                        out.push('\u{fffd}');
                        at += n;
                    }
                    None if flush => {
                        out.push('\u{fffd}');
                        at = pending.len();
                    }
                    None => break,
                }
            }
        }
    }
    pending.drain(..at);
    out
}

/// What the end of a session waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drain {
    Wait,
    Complete,
    Incomplete,
}

/// Pure rule: a session is final once the leader exited and both pipe readers hit EOF, or
/// `DRAIN_GRACE` after the exit (a descendant may keep the pipe open). Never while a kill runs.
pub fn drain_decision(since_exit: Option<Duration>, readers_left: usize, terminating: bool) -> Drain {
    match since_exit {
        None => Drain::Wait,
        Some(_) if terminating => Drain::Wait,
        Some(_) if readers_left == 0 => Drain::Complete,
        Some(elapsed) if elapsed >= DRAIN_GRACE => Drain::Incomplete,
        Some(_) => Drain::Wait,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    /// A kill was requested and the process group is not gone yet. Not a terminal state.
    Terminating,
    Exited(i32),
    Killed,
}

pub fn status_text(state: State) -> String {
    match state {
        State::Running => "running".into(),
        State::Terminating => "terminating".into(),
        State::Exited(code) => format!("exited {code}"),
        State::Killed => "killed".into(),
    }
}

/// Only a non-zero exit or a kill counts as an error result.
pub fn is_error(state: State) -> bool {
    match state {
        State::Running | State::Terminating => false,
        State::Exited(code) => code != 0,
        State::Killed => true,
    }
}

/// The text shape every session tool returns.
pub fn format_result(id: u64, state: State, output: &str) -> String {
    format!(
        "session: s{id}\nstatus: {}\noutput:\n{output}",
        status_text(state)
    )
}

/// Given `(id, finished_at_ms)` pairs, returns the ids to forget: finished sessions older than
/// the TTL, and then the oldest finished ones beyond `MAX_FINISHED`. Running sessions stay.
pub fn prune_ids(entries: &[(u64, Option<u64>)], now: u64) -> Vec<u64> {
    let mut remove: Vec<u64> = entries
        .iter()
        .filter_map(|(id, fin)| {
            fin.filter(|f| now.saturating_sub(*f) >= FINISHED_TTL_MS)
                .map(|_| *id)
        })
        .collect();
    let mut finished: Vec<(u64, u64)> = entries
        .iter()
        .filter(|(id, _)| !remove.contains(id))
        .filter_map(|(id, fin)| fin.map(|f| (f, *id)))
        .collect();
    finished.sort();
    if finished.len() > MAX_FINISHED {
        let extra = finished.len() - MAX_FINISHED;
        remove.extend(finished.iter().take(extra).map(|(_, id)| *id));
    }
    remove
}

/// Keep-awake counter. `inc` reports the 0 -> 1 edge, `dec` reports the 1 -> 0 edge.
#[derive(Debug, Default)]
pub struct Counter {
    n: usize,
}

impl Counter {
    pub fn inc(&mut self) -> bool {
        self.n += 1;
        self.n == 1
    }

    pub fn dec(&mut self) -> bool {
        if self.n == 0 {
            return false;
        }
        self.n -= 1;
        self.n == 0
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.n
    }
}

/// Removes secret-looking names from a command's environment.
pub fn apply_scrub<I: IntoIterator<Item = String>>(cmd: &mut Command, names: I) {
    for name in secrets::secret_env_names(names) {
        cmd.env_remove(name);
    }
}

// ---------------------------------------------------------------------------
// Process groups and keep-awake
// ---------------------------------------------------------------------------

fn signal_group(pid: u32, sig: libc::c_int) {
    // A group id is its leader's pid. ESRCH (already gone) is ignored.
    unsafe {
        libc::killpg(pid as libc::pid_t, sig);
    }
}

/// True while any process is left in the group led by `pid` (EPERM still means it exists).
pub fn group_exists(pid: u32) -> bool {
    let rc = unsafe { libc::killpg(pid as libc::pid_t, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Force-kills a whole process group. Used by run_command on timeout.
pub fn kill_group(pid: u32) {
    signal_group(pid, libc::SIGKILL);
}

/// `/bin/zsh -lc <command>` in its own process group, stdin null, secrets removed.
pub fn shell_command(command: &str, cwd: &Path) -> Command {
    let mut cmd = Command::new("/bin/zsh");
    cmd.args(["-lc", command])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    scrub_env(&mut cmd);
    cmd
}

/// Removes secret-looking names from the current process environment as seen by `cmd`.
pub fn scrub_env(cmd: &mut Command) {
    apply_scrub(
        cmd,
        std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()),
    );
}

pub fn caffeinate_args(pid: u32) -> Vec<String> {
    vec!["-i".into(), "-w".into(), pid.to_string()]
}

/// One `caffeinate` process while at least one command runs.
pub struct KeepAwake {
    enabled: bool,
    state: Mutex<(Counter, Option<Child>)>,
}

impl KeepAwake {
    pub fn new(enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            enabled,
            state: Mutex::new((Counter::default(), None)),
        })
    }

    /// Holds the machine awake until the returned guard drops.
    pub fn hold(self: &Arc<Self>) -> Hold {
        let mut g = lock(&self.state);
        if g.0.inc() && self.enabled {
            g.1 = Command::new("/usr/bin/caffeinate")
                .args(caffeinate_args(std::process::id()))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok();
        }
        drop(g);
        Hold(Arc::clone(self))
    }

    fn release(&self) {
        let mut g = lock(&self.state);
        if g.0.dec()
            && let Some(mut child) = g.1.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[cfg(test)]
    pub fn active(&self) -> usize {
        lock(&self.state).0.count()
    }
}

pub struct Hold(Arc<KeepAwake>);

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.release();
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// Test seam: holds both pipe readers back until opened.
pub struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
}

impl Gate {
    #[cfg(test)]
    pub fn closed() -> Arc<Self> {
        Arc::new(Self { open: Mutex::new(false), cv: Condvar::new() })
    }

    #[cfg(test)]
    pub fn open(&self) {
        *lock(&self.open) = true;
        self.cv.notify_all();
    }

    fn wait(&self) {
        let mut g = lock(&self.open);
        while !*g {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct Inner {
    pending: Vec<u8>,
    truncated: bool,
    /// Leader exit code and when it was reaped.
    exit: Option<(i32, Instant)>,
    readers_left: usize,
    /// A kill was requested. Cleared of meaning once `killed` is set.
    terminating: bool,
    kill_sent: bool,
    /// The process group was seen empty (ESRCH). No signal is sent after this.
    group_gone: bool,
    killed: bool,
    /// Terminal: output drained (or given up on) and the slot released.
    done: bool,
    incomplete: bool,
    incomplete_reported: bool,
    finished_at: Option<u64>,
    hold: Option<Hold>,
}

fn state_of(inner: &Inner) -> State {
    if inner.killed {
        State::Killed
    } else if inner.terminating {
        State::Terminating
    } else if inner.done {
        State::Exited(inner.exit.map_or(-1, |(code, _)| code))
    } else {
        State::Running
    }
}

pub struct Session {
    pub id: u64,
    pub command: String,
    pub cwd: String,
    pid: u32,
    inner: Mutex<Inner>,
    cv: Condvar,
}

impl Session {
    pub fn state(&self) -> State {
        state_of(&lock(&self.inner))
    }

    /// A session holds a slot while it runs or is being terminated.
    pub fn is_running(&self) -> bool {
        matches!(self.state(), State::Running | State::Terminating)
    }

    pub fn finished_at(&self) -> Option<u64> {
        let g = lock(&self.inner);
        if g.terminating && !g.killed {
            None
        } else {
            g.finished_at
        }
    }

    /// Waits until the session is final, `wait` passes, or (when `on_output`) new output
    /// arrives. Then returns the state and the masked, not yet returned output.
    pub fn collect(&self, wait: Duration, on_output: bool) -> (State, String) {
        let deadline = Instant::now() + wait;
        let mut g = lock(&self.inner);
        loop {
            let now = Instant::now();
            if g.done || (on_output && !g.pending.is_empty()) || now >= deadline {
                break;
            }
            let (next, _) = self
                .cv
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            g = next;
        }
        let inner = &mut *g;
        let last = inner.done;
        // `pending` holds text the readers already redacted, so a cut cannot lose key context.
        let text = decode_pending(&mut inner.pending, last);
        let mut out = String::new();
        if std::mem::take(&mut inner.truncated) {
            out.push_str(TRUNCATED_MARK);
        }
        out.push_str(&text);
        if last && inner.incomplete && !inner.incomplete_reported {
            inner.incomplete_reported = true;
            out.push_str(INCOMPLETE_NOTE);
        }
        (state_of(inner), out)
    }

    /// Marks the session terminal. Returns the keep-awake hold; drop it outside the lock.
    fn finish(g: &mut Inner, incomplete: bool) -> Option<Hold> {
        if !g.done {
            g.done = true;
            g.incomplete = incomplete;
            g.finished_at = Some(now_ms());
        }
        g.hold.take()
    }

    /// Sends `sig` to the group, only while the group is known to exist. The caller holds the
    /// session lock, so a signal never races with the waiter that confirms the group is gone.
    fn signal_locked(&self, g: &mut Inner, sig: libc::c_int) -> bool {
        if g.group_gone {
            return false;
        }
        if !group_exists(self.pid) {
            g.group_gone = true;
            return false;
        }
        signal_group(self.pid, sig);
        true
    }

    fn poll_group_gone(&self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            {
                let mut g = lock(&self.inner);
                if g.group_gone || !group_exists(self.pid) {
                    g.group_gone = true;
                    return true;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// SIGTERM to the group, then SIGKILL when the group (not just the leader) is still there
    /// after the grace period. The session is `Terminating` until the group is gone, then
    /// `Killed`; the slot and the keep-awake hold are released only at that point.
    pub fn kill(&self) -> State {
        {
            let mut g = lock(&self.inner);
            if g.killed {
                return State::Killed;
            }
            if !g.terminating {
                if g.group_gone {
                    // Nothing left to signal: the session just finishes draining.
                    drop(g);
                    self.wait_done(DRAIN_GRACE + Duration::from_millis(500));
                    return self.state();
                }
                g.terminating = true;
                self.signal_locked(&mut g, libc::SIGTERM);
            }
        }
        let mut gone = self.poll_group_gone(KILL_GRACE);
        if !gone {
            {
                let mut g = lock(&self.inner);
                if !g.kill_sent {
                    g.kill_sent = true;
                    self.signal_locked(&mut g, libc::SIGKILL);
                }
            }
            gone = self.poll_group_gone(Duration::from_secs(2));
        }
        if gone {
            self.finish_killed();
        }
        self.state()
    }

    /// The group is gone: let the readers reach EOF, then publish `Killed` and free the slot.
    fn finish_killed(&self) {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut g = lock(&self.inner);
        while g.readers_left > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next, _) = self
                .cv
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            g = next;
        }
        let incomplete = g.readers_left > 0;
        g.killed = true;
        let hold = Self::finish(&mut g, incomplete);
        drop(g);
        drop(hold);
        self.cv.notify_all();
    }

    fn wait_done(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut g = lock(&self.inner);
        while !g.done {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .cv
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            g = next;
        }
        true
    }
}

fn spawn_reader<R: Read + Send + 'static>(session: Arc<Session>, mut stream: R, gate: Option<Arc<Gate>>) {
    thread::spawn(move || {
        if let Some(gate) = gate {
            gate.wait();
        }
        // Each pipe is redacted on arrival, before the lossy ring buffer, with its own state.
        let mut redactor = secrets::Redactor::default();
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        let publish = |text: String| {
            if text.is_empty() {
                return;
            }
            let mut g = lock(&session.inner);
            let inner = &mut *g;
            append_capped(&mut inner.pending, &mut inner.truncated, text.as_bytes(), MAX_PENDING_BYTES);
            drop(g);
            session.cv.notify_all();
        };
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    let text = decode_pending(&mut raw, false);
                    publish(redactor.push(&text, false));
                }
            }
        }
        let text = decode_pending(&mut raw, true);
        publish(redactor.push(&text, true));
        lock(&session.inner).readers_left -= 1;
        session.cv.notify_all();
    });
}

/// Reaps the leader, then publishes the final state once the readers are done (see
/// `drain_decision`). While a kill runs, the kill owns the final state.
fn spawn_waiter(session: Arc<Session>, mut child: Child) {
    thread::spawn(move || {
        let code = child.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
        let mut g = lock(&session.inner);
        g.exit = Some((code, Instant::now()));
        if !group_exists(session.pid) {
            g.group_gone = true;
        }
        session.cv.notify_all();
        loop {
            if g.done {
                break;
            }
            let since = g.exit.map(|(_, at)| at.elapsed());
            let verdict = drain_decision(since, g.readers_left, g.terminating);
            if verdict != Drain::Wait {
                let hold = Session::finish(&mut g, verdict == Drain::Incomplete);
                drop(g);
                drop(hold);
                break;
            }
            let (next, _) = session
                .cv
                .wait_timeout(g, Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner());
            g = next;
        }
        session.cv.notify_all();
    });
}

/// Owns every background session. Concurrency limits and pruning live here.
pub struct Manager {
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    next_id: AtomicU64,
    keep_awake: Arc<KeepAwake>,
}

impl Manager {
    pub fn new(keep_awake: Arc<KeepAwake>) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            keep_awake,
        }
    }

    pub fn keep_awake(&self) -> &Arc<KeepAwake> {
        &self.keep_awake
    }

    /// Starts a session. The map lock is held across the check and the insert, so the running
    /// limit cannot be passed by two starts at once.
    pub fn start(&self, command: &str, cwd: &Path) -> Result<Arc<Session>, String> {
        self.start_gated(command, cwd, None)
    }

    /// `start` with an optional gate that holds the pipe readers back (tests).
    pub fn start_gated(
        &self,
        command: &str,
        cwd: &Path,
        gate: Option<Arc<Gate>>,
    ) -> Result<Arc<Session>, String> {
        let mut map = lock(&self.sessions);
        prune_locked(&mut map);
        let running = map.values().filter(|s| s.is_running()).count();
        if running >= MAX_RUNNING {
            return Err(format!(
                "Too many running sessions ({MAX_RUNNING}). Kill or wait for one first."
            ));
        }

        let mut child = shell_command(command, cwd)
            .spawn()
            .map_err(|e| format!("Failed to start shell: {e}"))?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let session = Arc::new(Session {
            id,
            command: command.to_string(),
            cwd: cwd.display().to_string(),
            pid: child.id(),
            inner: Mutex::new(Inner {
                pending: Vec::new(),
                truncated: false,
                exit: None,
                readers_left: usize::from(stdout.is_some()) + usize::from(stderr.is_some()),
                terminating: false,
                kill_sent: false,
                group_gone: false,
                killed: false,
                done: false,
                incomplete: false,
                incomplete_reported: false,
                finished_at: None,
                hold: Some(self.keep_awake.hold()),
            }),
            cv: Condvar::new(),
        });
        map.insert(id, Arc::clone(&session));
        drop(map);

        if let Some(out) = stdout {
            spawn_reader(Arc::clone(&session), out, gate.clone());
        }
        if let Some(err) = stderr {
            spawn_reader(Arc::clone(&session), err, gate);
        }
        spawn_waiter(Arc::clone(&session), child);
        Ok(session)
    }

    pub fn get(&self, id: u64) -> Option<Arc<Session>> {
        lock(&self.sessions).get(&id).cloned()
    }

    pub fn list(&self) -> Vec<Arc<Session>> {
        let mut map = lock(&self.sessions);
        prune_locked(&mut map);
        let mut out: Vec<Arc<Session>> = map.values().cloned().collect();
        out.sort_by_key(|s| s.id);
        out
    }
}

fn prune_locked(map: &mut HashMap<u64, Arc<Session>>) {
    let entries: Vec<(u64, Option<u64>)> = map
        .values()
        .map(|s| (s.id, s.finished_at()))
        .collect();
    for id in prune_ids(&entries, now_ms()) {
        map.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_manager() -> Manager {
        Manager::new(KeepAwake::new(false))
    }

    #[test]
    fn append_keeps_the_tail_and_drops_the_partial_first_word() {
        let mut pending = Vec::new();
        let mut truncated = false;
        append_capped(&mut pending, &mut truncated, b"aaaa bbbb cccc", 9);
        // The cut leaves "bb cccc"; the partial word "bb" goes too.
        assert_eq!(pending, b" cccc");
        assert!(truncated);
    }

    #[test]
    fn append_without_overflow_changes_nothing() {
        let mut pending = Vec::new();
        let mut truncated = false;
        append_capped(&mut pending, &mut truncated, b"abc def", 100);
        assert_eq!(pending, b"abc def");
        assert!(!truncated);
    }

    #[test]
    fn decode_keeps_an_incomplete_utf8_tail_until_flushed() {
        let mut pending = "a\u{e9}".as_bytes()[..2].to_vec(); // "a" + first byte of e-acute
        assert_eq!(decode_pending(&mut pending, false), "a");
        pending.push("\u{e9}".as_bytes()[1]);
        assert_eq!(decode_pending(&mut pending, false), "\u{e9}");
        let mut cut = vec![0xc3];
        assert_eq!(decode_pending(&mut cut, true), "\u{fffd}");
        assert!(cut.is_empty());
    }

    #[test]
    fn drain_waits_for_readers_up_to_two_seconds_after_exit() {
        let s = Duration::from_secs;
        assert_eq!(drain_decision(None, 0, false), Drain::Wait);
        assert_eq!(drain_decision(Some(s(0)), 0, false), Drain::Complete);
        assert_eq!(drain_decision(Some(s(1)), 2, false), Drain::Wait);
        assert_eq!(drain_decision(Some(s(2)), 1, false), Drain::Incomplete);
        assert_eq!(drain_decision(Some(s(5)), 0, true), Drain::Wait);
    }

    #[test]
    fn terminating_is_not_terminal_and_not_an_error() {
        assert_eq!(status_text(State::Terminating), "terminating");
        assert!(!is_error(State::Terminating));
    }

    #[test]
    fn result_shape_and_error_rule() {
        assert_eq!(
            format_result(3, State::Exited(0), "hi"),
            "session: s3\nstatus: exited 0\noutput:\nhi"
        );
        assert_eq!(format_result(4, State::Running, ""), "session: s4\nstatus: running\noutput:\n");
        assert!(!is_error(State::Running));
        assert!(!is_error(State::Exited(0)));
        assert!(is_error(State::Exited(2)));
        assert!(is_error(State::Killed));
    }

    #[test]
    fn prune_drops_old_finished_and_keeps_running() {
        let now = 10 * FINISHED_TTL_MS;
        let entries = vec![
            (1, Some(now - FINISHED_TTL_MS)),     // exactly at TTL: drop
            (2, Some(now - FINISHED_TTL_MS + 1)), // younger: keep
            (3, None),                             // running: keep
        ];
        assert_eq!(prune_ids(&entries, now), vec![1]);
    }

    #[test]
    fn prune_keeps_at_most_32_finished_oldest_go_first() {
        let now = 1_000;
        let entries: Vec<(u64, Option<u64>)> = (1..=34).map(|i| (i, Some(now - 100 + i))).collect();
        let removed = prune_ids(&entries, now);
        assert_eq!(removed, vec![1, 2]);
    }

    #[test]
    fn counter_reports_first_inc_and_last_dec() {
        let mut c = Counter::default();
        assert!(c.inc());
        assert!(!c.inc());
        assert_eq!(c.count(), 2);
        assert!(!c.dec());
        assert!(c.dec());
        assert!(!c.dec());
        assert_eq!(c.count(), 0);
    }

    #[test]
    fn caffeinate_is_idle_sleep_guard_for_our_pid() {
        assert_eq!(caffeinate_args(42), vec!["-i", "-w", "42"]);
    }

    #[test]
    fn scrub_removes_secret_names_and_keeps_others() {
        let mut cmd = Command::new("/bin/zsh");
        apply_scrub(
            &mut cmd,
            vec!["CONTROL_PLANE_API_KEY".to_string(), "PATH".to_string()],
        );
        let envs: Vec<(String, bool)> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.is_none()))
            .collect();
        assert!(envs.contains(&("CONTROL_PLANE_API_KEY".to_string(), true)));
        assert!(!envs.iter().any(|(k, _)| k == "PATH"));
    }

    #[test]
    fn hold_counts_and_releases_without_caffeinate_when_disabled() {
        let ka = KeepAwake::new(false);
        let a = ka.hold();
        let b = ka.hold();
        assert_eq!(ka.active(), 2);
        drop(a);
        assert_eq!(ka.active(), 1);
        drop(b);
        assert_eq!(ka.active(), 0);
    }

    #[test]
    fn session_returns_output_and_exit_code() {
        let m = fresh_manager();
        let s = m.start("printf hello; exit 3", &std::env::temp_dir()).unwrap();
        let (state, out) = s.collect(Duration::from_secs(10), false);
        assert_eq!(state, State::Exited(3));
        assert!(out.contains("hello"));
        assert!(is_error(state));
    }

    #[test]
    fn kill_ends_a_long_command_as_killed() {
        let m = fresh_manager();
        let s = m.start("sleep 30", &std::env::temp_dir()).unwrap();
        let started = Instant::now();
        assert_eq!(s.kill(), State::Killed);
        assert!(started.elapsed() < Duration::from_secs(8));
        assert_eq!(s.state(), State::Killed);
    }

    #[test]
    fn seventeenth_running_session_is_refused() {
        let m = fresh_manager();
        let dir = std::env::temp_dir();
        let mut ids = Vec::new();
        for _ in 0..MAX_RUNNING {
            ids.push(m.start("sleep 20", &dir).unwrap());
        }
        let err = m.start("sleep 20", &dir).err().expect("limit reached");
        assert!(err.contains("Too many running sessions"));
        for s in ids {
            s.kill();
        }
    }

    fn group_alive(s: &Session) -> bool {
        group_exists(s.pid)
    }

    #[test]
    fn final_bytes_survive_a_reader_that_drains_after_the_leader_exited() {
        let m = fresh_manager();
        let gate = Gate::closed();
        let s = m
            .start_gated("printf last-bytes", &std::env::temp_dir(), Some(Arc::clone(&gate)))
            .unwrap();
        // Wait until the leader has exited while both readers are still gated.
        let t0 = Instant::now();
        while lock(&s.inner).exit.is_none() {
            assert!(t0.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(10));
        }
        let (state, early) = s.collect(Duration::from_millis(200), false);
        assert_eq!(state, State::Running, "no terminal state before the readers finish");
        assert_eq!(early, "");
        gate.open();
        let (state, out) = s.collect(Duration::from_secs(10), false);
        assert_eq!(state, State::Exited(0));
        assert!(out.contains("last-bytes"), "output was {out:?}");
        assert!(!out.contains("incomplete"));
    }

    #[test]
    fn a_descendant_holding_the_pipe_ends_the_session_as_incomplete_after_two_seconds() {
        let m = fresh_manager();
        let s = m.start("echo first; sleep 30 &", &std::env::temp_dir()).unwrap();
        let started = Instant::now();
        let (state, out) = s.collect(Duration::from_secs(10), false);
        let waited = started.elapsed();
        assert_eq!(state, State::Exited(0));
        assert!(out.contains("first"));
        assert!(out.contains("output may be incomplete: a child process still holds the pipe"));
        assert!(waited >= Duration::from_millis(1500) && waited < Duration::from_secs(6), "{waited:?}");
        // The leftover sleep is still ours to clean up: kill reaches it.
        assert!(group_alive(&s));
        assert_eq!(s.kill(), State::Killed);
        assert!(!group_alive(&s));
    }

    #[test]
    fn kill_escalates_when_a_member_ignores_sigterm_and_outlives_the_leader() {
        let m = fresh_manager();
        let dir = std::env::temp_dir();
        let s = m.start("(trap '' TERM; exec sleep 30) & wait", &dir).unwrap();
        thread::sleep(Duration::from_millis(400)); // let the subshell install its trap
        let killer = {
            let s = Arc::clone(&s);
            thread::spawn(move || s.kill())
        };
        thread::sleep(Duration::from_millis(700));
        // SIGTERM took the leader, but the group lives: not terminal, slot and hold kept.
        assert_eq!(s.state(), State::Terminating);
        assert!(s.is_running());
        assert_eq!(m.keep_awake().active(), 1);
        assert!(group_alive(&s));
        let started = Instant::now();
        assert_eq!(killer.join().unwrap(), State::Killed);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!group_alive(&s), "SIGKILL must remove the whole group");
        assert_eq!(m.keep_awake().active(), 0);
        assert!(!s.is_running());
    }

    #[test]
    fn kill_on_a_finished_session_with_no_group_sends_nothing() {
        let m = fresh_manager();
        let s = m.start("true", &std::env::temp_dir()).unwrap();
        let (state, _) = s.collect(Duration::from_secs(10), false);
        assert_eq!(state, State::Exited(0));
        assert!(!group_alive(&s));
        assert_eq!(s.kill(), State::Exited(0));
    }

    #[test]
    fn multi_poll_output_never_shows_a_split_secret() {
        let m = fresh_manager();
        let key = format!("sk-{}", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6");
        let (head, tail) = key.split_at(10);
        let cmd = format!("printf 'start {head}'; sleep 0.6; printf '{tail} end\\n'");
        let s = m.start(&cmd, &std::env::temp_dir()).unwrap();
        let mut all = String::new();
        loop {
            let (state, out) = s.collect(Duration::from_millis(200), false);
            assert!(!out.contains(head), "leaked a partial key: {out:?}");
            all.push_str(&out);
            if state != State::Running {
                break;
            }
        }
        assert_eq!(all, "start [OpenAI key hidden by local-mcp] end\n");
    }

    /// Runs `cmd`, collecting only after it has fully exited, and returns every response.
    fn run_to_end(cmd: &str) -> String {
        let m = fresh_manager();
        let s = m.start(cmd, &std::env::temp_dir()).unwrap();
        let mut all = String::new();
        loop {
            let (state, out) = s.collect(Duration::from_secs(10), false);
            all.push_str(&out);
            if state != State::Running {
                return all;
            }
        }
    }

    fn temp_file(tag: &str, text: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("local-mcp-exec-{tag}-{}", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn a_ring_buffer_cut_right_after_the_begin_line_never_shows_the_key_body() {
        let begin = "-----BEGIN RSA PRIVATE KEY-----\n";
        let rest = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1\nQUJDREVGR0hJSktM\n-----END RSA PRIVATE KEY-----\n";
        let pem = format!("{begin}{rest}");
        // Several filler sizes put the cut at, before and after the end of the BEGIN line.
        for delta in [-40i64, -1, 0, 1, 40] {
            let filler = (MAX_PENDING_BYTES as i64 - rest.len() as i64 + delta) as usize;
            // One file: the key, then exactly `filler` bytes of ordinary lines.
            let lines = "x".repeat(79) + "\n";
            let text = format!("{pem}{}", &lines.repeat(filler / 80 + 1)[..filler]);
            let pem_file = temp_file("pem", &text);
            let all = run_to_end(&format!("cat '{}'", pem_file.display()));
            std::fs::remove_file(&pem_file).unwrap();
            assert!(!all.contains("MIIBOg") && !all.contains("QUJDRE"), "delta {delta}: body shown");
        }
    }

    #[test]
    fn a_key_larger_than_the_ring_buffer_is_hidden_across_the_gap() {
        let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n".repeat(9_000); // ~330 KiB
        let pem_file = temp_file(
            "bigpem",
            &format!("before\n-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\nafter\n"),
        );
        let all = run_to_end(&format!("cat '{}'", pem_file.display()));
        std::fs::remove_file(&pem_file).unwrap();
        assert!(!all.contains("QUJDRE"), "key body shown");
        assert!(all.contains("after"));
    }
}
