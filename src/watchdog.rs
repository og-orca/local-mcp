use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const READY_EVERY: Duration = Duration::from_secs(15);
const METRICS_EVERY: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const RUN_RESET: Duration = Duration::from_secs(60);
const WAKE_JUMP: Duration = Duration::from_secs(30);
const STALE_AFTER_SECS: f64 = 95.0;
const TICK: Duration = Duration::from_millis(150);
const POLL_METRIC: &str = "commands_poll_last_successful_timestamp_seconds";

/// Restart wait: 2, 4, 8, 16, 32, then 60 s forever. Attempt 0 is treated as attempt 1.
pub fn backoff(attempt: u32) -> Duration {
    let k = attempt.max(1);
    let secs = 2u64.saturating_mul(1u64 << (k - 1).min(20));
    Duration::from_secs(secs.min(60))
}

/// The attempt counter starts again once a client has run for a full minute.
pub fn should_reset(ran: Duration) -> bool {
    ran >= RUN_RESET
}

/// True when the wall clock moved forward more than 30 s since the previous tick.
/// A stalled process (sleep, SIGSTOP, frozen machine) shows up this way. A backwards
/// clock step is passed in as zero by the caller and never counts.
pub fn slept(wall_delta: Duration) -> bool {
    wall_delta > WAKE_JUMP
}

/// Sums every sample of one metric name. Labels are ignored. Comments and longer names are skipped.
pub fn parse_metric_sum(body: &str, name: &str) -> Option<f64> {
    let mut total = 0.0;
    let mut found = false;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let metric: &str = line
            .split(|c: char| c == '{' || c.is_whitespace())
            .next()
            .unwrap_or("");
        if metric != name {
            continue;
        }
        if let Some(value) = line.split_whitespace().last().and_then(|v| v.parse::<f64>().ok()) {
            total += value;
            found = true;
        }
    }
    found.then_some(total)
}

#[derive(Debug, PartialEq)]
pub enum PollEvent {
    Nothing,
    Stale(u64),
    Recovered,
}

/// `value` is the last successful poll time in unix seconds; 0 means no poll yet.
pub fn poll_event(value: f64, now_unix: f64, warned: bool) -> PollEvent {
    if value <= 0.0 {
        return PollEvent::Nothing;
    }
    let age = now_unix - value;
    if age > STALE_AFTER_SECS && !warned {
        PollEvent::Stale(age as u64)
    } else if age <= STALE_AFTER_SECS && warned {
        PollEvent::Recovered
    } else {
        PollEvent::Nothing
    }
}

/// A health base URL that points at 127.0.0.1, split into `host:port` and a path prefix.
#[derive(Debug, PartialEq)]
pub struct Base {
    pub addr: String,
    pub prefix: String,
}

pub fn parse_base(text: &str) -> Result<Base, String> {
    let t = text.trim();
    let rest = t
        .strip_prefix("http://")
        .ok_or("health URL must start with http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let port_str = host_port
        .strip_prefix("127.0.0.1:")
        .ok_or("health URL must point at 127.0.0.1")?;
    port_str
        .parse::<u16>()
        .map_err(|_| "health URL has no valid port".to_string())?;
    Ok(Base {
        addr: host_port.to_string(),
        prefix: path.to_string(),
    })
}

/// Minimal HTTP/1.1 GET over std TCP with timeouts. Returns (status code, body).
pub fn http_get(base: &Base, path: &str, timeout: Duration) -> Result<(u16, String), String> {
    let addr: SocketAddr = base
        .addr
        .parse()
        .map_err(|e| format!("bad health address: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let req = format!(
        "GET {}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        base.prefix, base.addr
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status_line = text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or("malformed HTTP response")?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Ok((code, body))
}

fn read_base(health_file: &Path) -> Result<Base, String> {
    let raw = fs::read_to_string(health_file)
        .map_err(|_| "health URL file not written yet".to_string())?;
    parse_base(&raw)
}

fn check_ready(health_file: &Path) -> Result<(), String> {
    let base = read_base(health_file)?;
    let (code, _) = http_get(&base, "/readyz", HTTP_TIMEOUT)?;
    if code == 200 {
        Ok(())
    } else {
        Err(format!("HTTP {code}"))
    }
}

fn check_metrics(health_file: &Path, warned: &mut bool) -> Result<(), String> {
    let base = read_base(health_file)?;
    let (code, body) = http_get(&base, "/metrics", HTTP_TIMEOUT)?;
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    let Some(value) = parse_metric_sum(&body, POLL_METRIC) else {
        return Ok(());
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    match poll_event(value, now, *warned) {
        PollEvent::Stale(age) => {
            println!("[local-mcp] no successful poll to OpenAI for {age}s");
            *warned = true;
        }
        PollEvent::Recovered => {
            println!("[local-mcp] OpenAI poll OK again");
            *warned = false;
        }
        PollEvent::Nothing => {}
    }
    Ok(())
}

enum Run {
    Stopped,
    Exited(String),
    NotReady,
}

/// Watches one running tunnel-client until it exits, fails its health checks, or we stop.
fn run_child(child: &mut Child, health_file: &Path, stop: &AtomicBool) -> Run {
    let mut ready_fails = 0u32;
    let mut next_ready = Instant::now() + READY_EVERY;
    let mut next_metrics = Instant::now() + METRICS_EVERY;
    let mut poll_warned = false;
    let mut last = SystemTime::now();

    loop {
        if stop.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Run::Stopped;
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Run::Exited(status.to_string());
        }

        let now_i = Instant::now();
        let now_w = SystemTime::now();
        // Err means the clock stepped backwards: that counts as no wake.
        let wall = now_w.duration_since(last).unwrap_or_default();
        last = now_w;
        if slept(wall) {
            println!("[local-mcp] wake from sleep detected");
            next_ready = now_i;
        }

        if now_i >= next_ready {
            next_ready = now_i + READY_EVERY;
            match check_ready(health_file) {
                Ok(()) => ready_fails = 0,
                Err(e) => {
                    ready_fails += 1;
                    println!("[local-mcp] tunnel-client readyz failed: {e}");
                    if ready_fails >= 2 {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Run::NotReady;
                    }
                }
            }
        }

        if now_i >= next_metrics {
            next_metrics = now_i + METRICS_EVERY;
            let _ = check_metrics(health_file, &mut poll_warned);
        }

        thread::sleep(TICK);
    }
}

fn sleep_unless_stopped(wait: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        thread::sleep(TICK);
    }
    !stop.load(Ordering::Relaxed)
}

/// Keeps tunnel-client running until `stop` is set. Restarts use `backoff`.
pub fn supervise(
    mut spawn: impl FnMut() -> Result<Child, String>,
    health_file: &Path,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut attempts: u32 = 0;
    while !stop.load(Ordering::Relaxed) {
        let _ = fs::remove_file(health_file);
        let started = Instant::now();
        let reason = match spawn() {
            Err(e) => format!("failed to start ({e})"),
            Ok(mut child) => match run_child(&mut child, health_file, stop) {
                Run::Stopped => return Ok(()),
                Run::Exited(status) => format!("exited ({status})"),
                Run::NotReady => "exited (not ready)".to_string(),
            },
        };
        if should_reset(started.elapsed()) {
            attempts = 0;
        }
        attempts += 1;
        let wait = backoff(attempts);
        println!(
            "[local-mcp] tunnel-client {reason}; restart in {}s (attempt {attempts})",
            wait.as_secs()
        );
        if !sleep_unless_stopped(wait, stop) {
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn backoff_schedule_is_2_4_8_16_32_then_60() {
        let secs: Vec<u64> = (1..=8).map(|k| backoff(k).as_secs()).collect();
        assert_eq!(secs, vec![2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(backoff(0).as_secs(), 2);
        assert_eq!(backoff(u32::MAX).as_secs(), 60);
    }

    #[test]
    fn attempt_counter_resets_only_after_a_minute() {
        assert!(!should_reset(Duration::from_secs(59)));
        assert!(should_reset(Duration::from_secs(60)));
    }

    #[test]
    fn sleep_is_a_forward_wall_clock_jump_beyond_30s() {
        assert!(slept(Duration::from_secs(40)));
        assert!(!slept(Duration::from_secs(30)));
        assert!(!slept(Duration::from_millis(150)));
        assert!(!slept(Duration::ZERO));
    }

    #[test]
    fn metrics_sum_ignores_labels_comments_and_longer_names() {
        let body = "\
# HELP commands_poll_last_successful_timestamp_seconds Last poll.
# TYPE commands_poll_last_successful_timestamp_seconds gauge
commands_poll_last_successful_timestamp_seconds{tunnel=\"a\"} 1700000000
commands_poll_last_successful_timestamp_seconds{tunnel=\"b\"} 5
commands_poll_last_successful_timestamp_seconds_total 99
other_metric 3
";
        assert_eq!(
            parse_metric_sum(body, "commands_poll_last_successful_timestamp_seconds"),
            Some(1_700_000_005.0)
        );
        assert_eq!(parse_metric_sum(body, "missing_metric"), None);
    }

    #[test]
    fn poll_events_warn_once_and_announce_recovery() {
        let now = 1_000.0;
        assert_eq!(poll_event(0.0, now, false), PollEvent::Nothing);
        assert_eq!(poll_event(now - 60.0, now, false), PollEvent::Nothing);
        assert_eq!(poll_event(now - 120.0, now, false), PollEvent::Stale(120));
        assert_eq!(poll_event(now - 120.0, now, true), PollEvent::Nothing);
        assert_eq!(poll_event(now - 10.0, now, true), PollEvent::Recovered);
        assert_eq!(poll_event(now - 10.0, now, false), PollEvent::Nothing);
    }

    #[test]
    fn health_base_must_be_loopback_http() {
        assert_eq!(
            parse_base("http://127.0.0.1:4321\n").unwrap(),
            Base { addr: "127.0.0.1:4321".into(), prefix: "".into() }
        );
        assert_eq!(
            parse_base("http://127.0.0.1:4321/h/").unwrap(),
            Base { addr: "127.0.0.1:4321".into(), prefix: "/h".into() }
        );
        assert!(parse_base("http://example.com:80").is_err());
        assert!(parse_base("https://127.0.0.1:1").is_err());
        assert!(parse_base("http://127.0.0.1:notaport").is_err());
    }

    #[test]
    fn http_get_reads_status_and_body_from_a_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req.starts_with("GET /h/readyz HTTP/1.1"));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
        });
        let base = Base { addr: format!("127.0.0.1:{port}"), prefix: "/h".into() };
        let (code, body) = http_get(&base, "/readyz", Duration::from_secs(3)).unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, "ok");
        server.join().unwrap();
    }

    #[test]
    fn http_get_times_out_instead_of_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept but never answer.
        let server = thread::spawn(move || {
            let (_sock, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(1500));
        });
        let base = Base { addr: format!("127.0.0.1:{port}"), prefix: "".into() };
        let started = Instant::now();
        assert!(http_get(&base, "/readyz", Duration::from_millis(300)).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        server.join().unwrap();
    }
}
