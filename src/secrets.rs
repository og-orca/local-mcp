use regex_lite::Regex;
use serde_json::Value;
use std::sync::OnceLock;

/// One masking rule: a kind label and a pattern. `accept` can reject a match.
struct Rule {
    kind: &'static str,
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
        let r = |kind, pat: &str, accept| Rule {
            kind,
            re: Regex::new(pat).expect("valid secret pattern"),
            accept,
        };
        vec![
            r(
                "private key",
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                any_match,
            ),
            r(
                "JSON Web Token",
                r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
                any_match,
            ),
            r("Anthropic key", r"sk-ant-[A-Za-z0-9_-]{32,}", any_match),
            r(
                "OpenAI key",
                r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}",
                not_anthropic,
            ),
            r("GitHub token", r"gh[pousr]_[A-Za-z0-9]{36,}", any_match),
            r("GitHub token", r"github_pat_[A-Za-z0-9_]{60,}", any_match),
            r("AWS access key", r"(?:AKIA|ASIA)[0-9A-Z]{16}", any_match),
            r("Stripe key", r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}", any_match),
            r("Slack token", r"xox[abprs]-[A-Za-z0-9-]{10,}", any_match),
            r("Google API key", r"AIza[0-9A-Za-z_-]{35}", any_match),
        ]
    })
}

/// Replaces every secret-shaped token in `text` with `[<kind> hidden by local-mcp]`.
/// Ordinary text, git hashes and UUIDs pass through unchanged.
pub fn mask(text: &str) -> String {
    let mut out = text.to_string();
    for rule in rules() {
        let mut next = String::with_capacity(out.len());
        let mut last = 0;
        for m in rule.re.find_iter(&out) {
            if !(rule.accept)(m.as_str()) {
                continue;
            }
            next.push_str(&out[last..m.start()]);
            next.push_str(&format!("[{} hidden by local-mcp]", rule.kind));
            last = m.end();
        }
        next.push_str(&out[last..]);
        out = next;
    }
    out
}

/// Applies `mask` to every `content[i].text` of a tool result. The file on disk is never touched.
pub fn mask_result(result: &mut Value) {
    let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    for item in items {
        if let Some(text) = item.get_mut("text") {
            if let Some(s) = text.as_str() {
                let masked = mask(s);
                *text = Value::String(masked);
            }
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
        format!("{prefix}{}", "a1B2".repeat(n / 4 + 1)[..n].to_string())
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
        assert_eq!(mask(pem), "[private key hidden by local-mcp]");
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
