use crate::secrets;
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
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
const TRUNCATED_MARK: &str = "... (output truncated)\n";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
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
pub fn append_capped(pending: &mut Vec<u8>, truncated: &mut bool, data: &[u8], cap: usize) {
    pending.extend_from_slice(data);
    if pending.len() > cap {
        let excess = pending.len() - cap;
        pending.drain(..excess);
        *truncated = true;
    }
}

/// Drains unread output as text. A marker line leads the text when bytes were dropped.
pub fn take_text(pending: &mut Vec<u8>, truncated: &mut bool) -> String {
    let mut out = String::new();
    if std::mem::take(truncated) {
        out.push_str(TRUNCATED_MARK);
    }
    out.push_str(&String::from_utf8_lossy(pending));
    pending.clear();
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Running,
    Exited(i32),
    Killed,
}

pub fn status_text(state: State) -> String {
    match state {
        State::Running => "running".into(),
        State::Exited(code) => format!("exited {code}"),
        State::Killed => "killed".into(),
    }
}

/// Only a non-zero exit or a kill counts as an error result.
pub fn is_error(state: State) -> bool {
    match state {
        State::Running => false,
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
    apply_scrub(
        &mut cmd,
        std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()),
    );
    cmd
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
        if g.0.dec() {
            if let Some(mut child) = g.1.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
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

struct Inner {
    pending: Vec<u8>,
    truncated: bool,
    exit: Option<i32>,
    kill_requested: bool,
    finished_at: Option<u64>,
}

fn state_of(inner: &Inner) -> State {
    if inner.kill_requested {
        State::Killed
    } else if let Some(code) = inner.exit {
        State::Exited(code)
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

    pub fn is_running(&self) -> bool {
        self.state() == State::Running
    }

    pub fn finished_at(&self) -> Option<u64> {
        lock(&self.inner).finished_at
    }

    /// Waits until the command ends, `wait` passes, or (when `on_output`) new output arrives.
    /// Then drains the unread output.
    pub fn collect(&self, wait: Duration, on_output: bool) -> (State, String) {
        let deadline = Instant::now() + wait;
        let mut g = lock(&self.inner);
        loop {
            let now = Instant::now();
            if g.exit.is_some() || (on_output && !g.pending.is_empty()) || now >= deadline {
                break;
            }
            let (next, _) = self
                .cv
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            g = next;
        }
        let text = {
            let inner = &mut *g;
            take_text(&mut inner.pending, &mut inner.truncated)
        };
        (state_of(&g), text)
    }

    fn wait_done(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut g = lock(&self.inner);
        while g.exit.is_none() {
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

    /// SIGTERM to the group, SIGKILL after the grace period. Returns the final state.
    pub fn kill(&self) -> State {
        {
            let mut g = lock(&self.inner);
            if g.exit.is_some() {
                return state_of(&g);
            }
            g.kill_requested = true;
        }
        signal_group(self.pid, libc::SIGTERM);
        if !self.wait_done(KILL_GRACE) {
            signal_group(self.pid, libc::SIGKILL);
            self.wait_done(Duration::from_secs(1));
        }
        self.state()
    }
}

fn spawn_reader<R: Read + Send + 'static>(session: Arc<Session>, mut stream: R) {
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    {
                        let mut g = lock(&session.inner);
                        let inner = &mut *g;
                        append_capped(
                            &mut inner.pending,
                            &mut inner.truncated,
                            &buf[..n],
                            MAX_PENDING_BYTES,
                        );
                    }
                    session.cv.notify_all();
                }
            }
        }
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
        let session = Arc::new(Session {
            id,
            command: command.to_string(),
            cwd: cwd.display().to_string(),
            pid: child.id(),
            inner: Mutex::new(Inner {
                pending: Vec::new(),
                truncated: false,
                exit: None,
                kill_requested: false,
                finished_at: None,
            }),
            cv: Condvar::new(),
        });
        map.insert(id, Arc::clone(&session));
        drop(map);

        if let Some(out) = child.stdout.take() {
            spawn_reader(Arc::clone(&session), out);
        }
        if let Some(err) = child.stderr.take() {
            spawn_reader(Arc::clone(&session), err);
        }
        let hold = self.keep_awake.hold();
        let waiter = Arc::clone(&session);
        thread::spawn(move || {
            let _hold = hold;
            let code = child.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
            {
                let mut g = lock(&waiter.inner);
                g.exit = Some(code);
                g.finished_at = Some(now_ms());
            }
            waiter.cv.notify_all();
        });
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
    fn append_keeps_only_the_tail_and_flags_truncation() {
        let mut pending = Vec::new();
        let mut truncated = false;
        append_capped(&mut pending, &mut truncated, b"abcdef", 4);
        assert_eq!(pending, b"cdef");
        assert!(truncated);
    }

    #[test]
    fn take_text_marks_truncation_once_then_clears() {
        let mut pending = b"tail".to_vec();
        let mut truncated = true;
        let first = take_text(&mut pending, &mut truncated);
        assert_eq!(first, "... (output truncated)\ntail");
        let second = take_text(&mut pending, &mut truncated);
        assert_eq!(second, "");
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
}
