use regex_lite::Regex;
use serde_json::Value;
use std::sync::OnceLock;

/// One masking rule: a kind label and a pattern. `accept` can reject a match.
struct Rule {
    kind: &'static str,
    /// A match always contains one of these, so a text without any skips the regex.
    anchors: &'static [&'static str],
    re: Regex,
    accept: fn(&str) -> bool,
}

fn any_match(_: &str) -> bool {
    true
}

/// `sk-` keys, but not `sk-ant-` ones (those belong to the Anthropic rule).
fn not_anthropic(m: &str) -> bool {
    !m.starts_with("sk-ant-")
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let r = |kind, anchors, pat: &str, accept| Rule {
            kind,
            anchors,
            re: Regex::new(pat).expect("valid secret pattern"),
            accept,
        };
        vec![
            r(
                "private key", &["PRIVATE KEY"],
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                any_match,
            ),
            r(
                "JSON Web Token", &["eyJ"],
                r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
                any_match,
            ),
            r(
                "Anthropic key", &["sk-ant-"], r"sk-ant-[A-Za-z0-9_-]{32,}", any_match),
            r(
                "OpenAI key", &["sk-"],
                r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}",
                not_anthropic,
            ),
            r("GitHub token", &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], r"gh[pousr]_[A-Za-z0-9]{36,}", any_match),
            r("GitHub token", &["github_pat_"], r"github_pat_[A-Za-z0-9_]{60,}", any_match),
            r(
                "AWS access key", &["AKIA", "ASIA"], r"(?:AKIA|ASIA)[0-9A-Z]{16}", any_match),
            r(
                "Stripe key", &["sk_", "rk_"], r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}", any_match),
            r(
                "Slack token", &["xox"], r"xox[abprs]-[A-Za-z0-9-]{10,}", any_match),
            r(
                "Google API key", &["AIza"], r"AIza[0-9A-Za-z_-]{35}", any_match),
        ]
    })
}

const PEM_LINE_MARKER: &str = "[private key line hidden by local-mcp]";

/// Replacement for a hidden match. A match over several lines keeps its line count: the first
/// line holds `marker`, every further line holds the per-line marker.
fn hidden(marker: &str, matched: &str) -> String {
    let mut out = marker.to_string();
    for _ in matched.matches('\n') {
        out.push('\n');
        out.push_str(PEM_LINE_MARKER);
    }
    out
}

/// Replaces every secret-shaped token in `text` with `[<kind> hidden by local-mcp]`.
/// Ordinary text, git hashes and UUIDs pass through unchanged.
pub fn mask(text: &str) -> String {
    let mut out = text.to_string();
    for rule in rules() {
        if !rule.anchors.iter().any(|a| out.contains(a)) {
            continue;
        }
        let mut next = String::with_capacity(out.len());
        let mut last = 0;
        for m in rule.re.find_iter(&out) {
            if !(rule.accept)(m.as_str()) {
                continue;
            }
            next.push_str(&out[last..m.start()]);
            next.push_str(&hidden(&format!("[{} hidden by local-mcp]", rule.kind), m.as_str()));
            last = m.end();
        }
        next.push_str(&out[last..]);
        out = next;
    }
    out
}

const PEM_MARKER: &str = "[private key hidden by local-mcp]";

/// A still-running stream holds back its last word: secret tokens contain no whitespace, so
/// whitespace ends them. A word longer than this is held only by its last bytes.
pub const MAX_WORD_HOLD_BYTES: usize = 8 * 1024;
/// An unterminated private key block is held at most this long, then replaced by the marker.
pub const MAX_HELD_PEM_BYTES: usize = 64 * 1024;
/// While swallowing the rest of an oversized key, keep this much to spot a split END line.
const END_LOOKBEHIND_CHARS: usize = 64;

fn pem_regexes() -> &'static (Regex, Regex) {
    static RES: OnceLock<(Regex, Regex)> = OnceLock::new();
    RES.get_or_init(|| {
        (
            Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("valid pem begin"),
            Regex::new(r"-----END [A-Z0-9 ]*PRIVATE KEY-----").expect("valid pem end"),
        )
    })
}

/// Start of a `BEGIN ... PRIVATE KEY` line that has no END line after it.
fn unterminated_pem_start(text: &str) -> Option<usize> {
    if !text.contains("-----BEGIN") {
        return None;
    }
    let (begin, end) = pem_regexes();
    let last_end = end.find_iter(text).last().map_or(0, |m| m.end());
    begin.find_iter(text).map(|m| m.start()).find(|&s| s >= last_end)
}

/// `mask` for the end of a session: an unterminated private key block masks to the end.
pub fn mask_final(text: &str) -> String {
    let mut out = mask(text);
    if let Some(p) = unterminated_pem_start(&out) {
        let rest = out.split_off(p);
        out.push_str(&hidden(PEM_MARKER, &rest));
    }
    out
}

/// Byte index where the held-back tail of a still-running stream starts: the start of the
/// last whitespace-delimited word (the whole text when it has no whitespace, within a cap).
fn hold_start(text: &str) -> usize {
    let word_start = text
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_whitespace())
        .map_or(0, |(i, c)| i + c.len_utf8());
    let mut floor = text.len().saturating_sub(MAX_WORD_HOLD_BYTES);
    while !text.is_char_boundary(floor) {
        floor += 1;
    }
    word_start.max(floor)
}

/// Start of a `-----` run in the tail of the current line. A `BEGIN ... PRIVATE KEY` header has
/// spaces in it, so it can be cut at a space; the line is held until it is finished.
fn header_in_progress(text: &str) -> Option<usize> {
    let line_start = text.rfind('\n').map_or(0, |i| i + 1);
    let mut from = text.len().saturating_sub(128).max(line_start);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    text[from..].find("-----").map(|i| from + i)
}

/// Moves `hold` back to the start of any complete secret-shaped match that spans it, so the
/// emitted prefix never ends inside a secret.
fn move_before_spanning_match(text: &str, mut hold: usize) -> usize {
    loop {
        let before = hold;
        for rule in rules() {
            if !rule.anchors.iter().any(|a| text.contains(a)) {
                continue;
            }
            for m in rule.re.find_iter(text) {
                if m.start() < hold && m.end() > hold {
                    hold = m.start();
                }
            }
        }
        if hold == before {
            return hold;
        }
    }
}

/// Start of the last `n` chars of `text`.
fn last_chars_start(text: &str, n: usize) -> usize {
    text.char_indices().rev().nth(n.saturating_sub(1)).map_or(0, |(i, _)| i)
}

/// Masks one session's output across polls. Raw text that could still turn out to be part of a
/// secret stays in `carry` until more text arrives or the session ends.
#[derive(Default)]
pub struct Redactor {
    carry: String,
    swallowing: bool,
}

impl Redactor {
    /// Returns the text that is safe to show. `last` marks the end of the session: everything
    /// is flushed and masked.
    pub fn push(&mut self, new: &str, last: bool) -> String {
        let mut text = std::mem::take(&mut self.carry);
        text.push_str(new);
        let mut swallowed = String::new();

        if self.swallowing {
            // The rest of an oversized key is dropped up to its END line.
            match pem_regexes().1.find(&text) {
                Some(m) => {
                    let lines = hidden("", &text[..m.end()]);
                    text = text[m.end()..].to_string();
                    self.swallowing = false;
                    swallowed = lines;
                }
                None => {
                    let keep = if last { text.len() } else { last_chars_start(&text, END_LOOKBEHIND_CHARS) };
                    let lines = hidden("", &text[..keep]);
                    if !last {
                        self.carry = text[keep..].to_string();
                    }
                    return lines;
                }
            }
        }
        if last {
            return swallowed + &mask_final(&text);
        }

        // Text from an unterminated key header on stays held; only the part before it is scanned.
        let pem = unterminated_pem_start(&text);
        if let Some(p) = pem
            && text.len() - p > MAX_HELD_PEM_BYTES
        {
            let keep = last_chars_start(&text, END_LOOKBEHIND_CHARS).max(p);
            let mut out = swallowed + &mask(&text[..p]);
            out.push_str(&hidden(PEM_MARKER, &text[p..keep]));
            self.swallowing = true;
            self.carry = text[keep..].to_string();
            return out;
        }
        let work = &text[..pem.unwrap_or(text.len())];
        let mut hold = hold_start(work);
        if let Some(h) = header_in_progress(work) {
            hold = hold.min(h);
        }
        hold = move_before_spanning_match(work, hold);
        self.carry = text[hold..].to_string();
        swallowed + &mask(&text[..hold])
    }

    /// Ends the stream: masks and returns whatever is still held.
    #[cfg(test)]
    pub fn flush(&mut self) -> String {
        let out = self.push("", true);
        self.swallowing = false;
        out
    }
}

/// Applies `mask` to every `content[i].text` of a tool result. The file on disk is never touched.
pub fn mask_result(result: &mut Value) {
    let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    for item in items {
        if let Some(text) = item.get_mut("text")
            && let Some(s) = text.as_str()
        {
            let masked = mask(s);
            *text = Value::String(masked);
        }
    }
}

/// True when an environment variable name looks like it holds a secret.
pub fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_uppercase();
    ["API_KEY", "SECRET", "TOKEN", "PASSWORD"]
        .iter()
        .any(|needle| upper.contains(needle))
}

/// Names of variables to remove from a child process environment.
pub fn secret_env_names<I: IntoIterator<Item = String>>(names: I) -> Vec<String> {
    names.into_iter().filter(|n| is_secret_env_name(n)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn a_key(prefix: &str, n: usize) -> String {
        format!("{prefix}{}", &"a1B2".repeat(n / 4 + 1)[..n])
    }

    #[test]
    fn masks_anthropic_key() {
        let key = a_key("sk-ant-", 40);
        let out = mask(&format!("key={key} end"));
        assert_eq!(out, "key=[Anthropic key hidden by local-mcp] end");
    }

    #[test]
    fn short_anthropic_shape_is_not_masked_as_anthropic() {
        // 20 chars after the prefix is below the 32 minimum.
        let text = "sk-ant-abcdefghij0123456789";
        assert_eq!(mask(text), text);
    }

    #[test]
    fn masks_openai_key_including_project_prefix() {
        let plain = a_key("sk-", 40);
        let proj = a_key("sk-proj-", 40);
        assert_eq!(mask(&plain), "[OpenAI key hidden by local-mcp]");
        assert_eq!(mask(&proj), "[OpenAI key hidden by local-mcp]");
    }

    #[test]
    fn sk_ant_with_32_body_chars_is_not_an_openai_key() {
        // "sk-ant-" + 28 chars: the OpenAI body would be 32 chars, but the text is Anthropic-shaped.
        let text = format!("sk-ant-{}", "x".repeat(28));
        assert_eq!(mask(&text), text);
    }

    #[test]
    fn masks_github_tokens() {
        let classic = format!("ghp_{}", "A".repeat(36));
        let fine = format!("github_pat_{}", "B_".repeat(30));
        assert_eq!(mask(&classic), "[GitHub token hidden by local-mcp]");
        assert_eq!(mask(&fine), "[GitHub token hidden by local-mcp]");
    }

    #[test]
    fn masks_aws_stripe_slack_google() {
        assert_eq!(mask("AKIAABCDEFGHIJKLMNOP"), "[AWS access key hidden by local-mcp]");
        assert_eq!(mask("ASIA0123456789ABCDEF"), "[AWS access key hidden by local-mcp]");
        assert_eq!(
            mask(&format!("sk_live_{}", "z9".repeat(12))),
            "[Stripe key hidden by local-mcp]"
        );
        assert_eq!(
            mask("xoxb-1234567890-abcdef"),
            "[Slack token hidden by local-mcp]"
        );
        assert_eq!(
            mask(&format!("AIza{}", "Q".repeat(35))),
            "[Google API key hidden by local-mcp]"
        );
    }

    #[test]
    fn masks_jwt_and_private_key_block() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijKLMNOP";
        assert_eq!(mask(jwt), "[JSON Web Token hidden by local-mcp]");
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----";
        assert_eq!(
            mask(pem),
            "[private key hidden by local-mcp]\n[private key line hidden by local-mcp]\n[private key line hidden by local-mcp]"
        );
    }

    #[test]
    fn ordinary_text_hashes_and_uuids_stay_unchanged() {
        let text = "commit 3f786850e387550fdab836ed7e6dc881de23001b\n\
                    id 123e4567-e89b-12d3-a456-426614174000 sk-short";
        assert_eq!(mask(text), text);
    }

    #[test]
    fn mask_result_changes_text_items_only() {
        let key = a_key("sk-", 40);
        let mut result = json!({
            "content": [{ "type": "text", "text": format!("token {key}") }],
            "isError": false
        });
        mask_result(&mut result);
        assert_eq!(
            result["content"][0]["text"],
            "token [OpenAI key hidden by local-mcp]"
        );
        assert_eq!(result["isError"], false);
    }

    fn synthetic_pem() -> String {
        format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n{}\n-----END RSA PRIVATE KEY-----",
            "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu",
            "KUpRKfFLfRYC9AIKjbJTWit"
        )
    }

    /// Feeds `a` then `b` (the second call ends the session) and returns the whole output.
    fn two_polls(a: &str, b: &str) -> (String, String) {
        let mut r = Redactor::default();
        let first = r.push(a, false);
        let second = r.push(b, true);
        (first, second)
    }

    #[test]
    fn a_token_split_at_every_byte_boundary_is_never_emitted() {
        let key = a_key("sk-", 40);
        let whole = format!("{}{key}{}", "x ".repeat(300), " tail".repeat(100));
        let expected = mask(&whole);
        assert!(!expected.contains(&key));
        for i in 0..=whole.len() {
            if !whole.is_char_boundary(i) {
                continue;
            }
            let (a, b) = two_polls(&whole[..i], &whole[i..]);
            assert!(!a.contains(&key[..12]) && !b.contains(&key[..12]), "split {i}");
            assert_eq!(format!("{a}{b}"), expected, "split {i}");
        }
    }

    #[test]
    fn a_pem_block_split_at_every_byte_boundary_is_never_emitted() {
        let pem = synthetic_pem();
        let whole = format!("{}\n{pem}\n{}", "line\n".repeat(60), "after\n".repeat(60));
        let expected = mask(&whole);
        for i in 0..=whole.len() {
            let (a, b) = two_polls(&whole[..i], &whole[i..]);
            assert!(!a.contains("MIIBOg") && !b.contains("MIIBOg"), "split {i}");
            assert_eq!(format!("{a}{b}"), expected, "split {i}");
        }
    }

    #[test]
    fn a_long_jwt_is_held_back_whole() {
        let jwt = format!("eyJ{}.eyJ{}.{}", "a".repeat(300), "b".repeat(300), "c".repeat(300));
        let whole = format!("start {jwt} end {}", "z ".repeat(200));
        let expected = mask(&whole);
        assert!(expected.contains("[JSON Web Token hidden by local-mcp]"));
        for cut in [20, 100, 250, 400, 700, 900] {
            let (a, b) = two_polls(&whole[..cut], &whole[cut..]);
            assert_eq!(format!("{a}{b}"), expected, "cut {cut}");
        }
    }

    #[test]
    fn running_output_holds_back_only_the_unfinished_word() {
        let mut r = Redactor::default();
        assert_eq!(r.push("hello wor", false), "hello ");
        assert_eq!(r.push("ld\nnext li", false), "world\nnext ");
        assert_eq!(r.push("ne\n", false), "line\n");
        assert_eq!(r.push("tail", false), "");
        assert_eq!(r.flush(), "tail");
    }

    #[test]
    fn unterminated_pem_masks_to_the_end_on_flush() {
        let mut r = Redactor::default();
        let a = r.push("log\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq", false);
        let b = r.push("\nmore base64\n", true);
        let all = format!("{a}{b}");
        assert_eq!(
            all,
            format!("log\n[private key hidden by local-mcp]{}", "\n[private key line hidden by local-mcp]".repeat(3))
        );
    }

    #[test]
    fn oversized_pem_is_replaced_and_the_rest_is_swallowed_until_its_end() {
        let mut r = Redactor::default();
        let body = "QUJD".repeat(MAX_HELD_PEM_BYTES / 4 + 100);
        let a = r.push(&format!("-----BEGIN PRIVATE KEY-----\n{body}"), false);
        assert!(a.contains("[private key hidden by local-mcp]"));
        let b = r.push("MORE\nBASE64\n-----END PRIVATE KEY-----\nafter\n", false);
        let c = r.push("", true);
        let lines = "\n[private key line hidden by local-mcp]".repeat(2);
        assert_eq!(format!("{b}{c}"), format!("{lines}\nafter\n"));
    }

    #[test]
    fn masking_never_changes_the_number_of_lines() {
        let pem = synthetic_pem();
        let whole = format!("a\n{pem}\nb\n-----BEGIN PRIVATE KEY-----\nx\ny");
        assert_eq!(mask(&whole).lines().count(), whole.lines().count());
        assert_eq!(mask_final(&whole).lines().count(), whole.lines().count());
        let mut r = Redactor::default();
        let mid = whole.len() / 2;
        let streamed = r.push(&whole[..mid], false) + &r.push(&whole[mid..], true);
        assert_eq!(streamed, mask_final(&whole));
    }

    #[test]
    fn mask_final_masks_an_unterminated_pem() {
        assert_eq!(
            mask_final("a\n-----BEGIN EC PRIVATE KEY-----\nabc"),
            "a\n[private key hidden by local-mcp]\n[private key line hidden by local-mcp]"
        );
    }

    #[test]
    fn env_filter_matches_secret_names_only() {
        assert!(is_secret_env_name("CONTROL_PLANE_API_KEY"));
        assert!(is_secret_env_name("github_token"));
        assert!(is_secret_env_name("DB_PASSWORD"));
        assert!(is_secret_env_name("MY_SECRET_VALUE"));
        assert!(!is_secret_env_name("PATH"));
        assert!(!is_secret_env_name("HOME"));
        let names = secret_env_names(vec![
            "PATH".to_string(),
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "HOME".to_string(),
        ]);
        assert_eq!(names, vec!["AWS_SECRET_ACCESS_KEY".to_string()]);
    }
}
