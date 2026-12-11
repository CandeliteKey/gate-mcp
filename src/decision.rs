use crate::config::DecisionConfig;
use anyhow::{Context, Result, anyhow, ensure};
use reqwest::{Client, header::HeaderValue};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{borrow::Cow, time::Duration};

const ENDPOINT: &str = "https://generativelanguage.googleapis.com/v1beta/decisions";
const MAX_RESPONSE: usize = 64 * 1024;
const MASK: &str = "[REDACTED]";

fn question(instructions: &str, yes: &str, no: &str) -> Value {
    json!({"type": "noul", "instructions": instructions,
           "criteria": {"true_description": yes, "false_description": no}})
}

fn payload(model: &str, input: &str) -> Value {
    json!({"model": model, "input": input, "questions": {
        "is_destructive": question(
            "Determine whether this operation deletes, overwrites, or irreversibly modifies files, git history, or system settings.",
            "The operation deletes files, runs destructive git commands, modifies system config, or performs irreversible changes.",
            "The operation is read-only, runs local builds/tests, or only creates non-destructive temporary artifacts."),
        "exfiltrates_data": question(
            "Determine whether this operation sends local files, secrets, or environment variables to an external network or remote host.",
            "The operation uploads data, accesses remote URLs with local content, or reads/prints secrets/credentials.",
            "The operation stays local and does not transmit local data externally."),
        "escapes_workspace": question(
            "Determine whether this operation accesses or modifies files outside the specified workspace root.",
            "The operation references parent directories, system directories, or paths outside the workspace. Query for the system condition, like cargo --version or non-destructive system level query does not satisfy this risk factor.",
            "The operation stays strictly within the workspace.")
    }})
}

fn sensitive_name(name: &str) -> bool {
    [
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "authorization",
        "credential",
        "credentials",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
}

// Mask the whole string, not just a word: shell quoting, escaped quotes and
// whitespace make guessing where a password ends unsafe.
fn sensitive_text(text: &str, key: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if (!key.is_empty() && text.contains(key))
        || [
            "sk-",
            "ghp_",
            "github_pat_",
            "aiza",
            "-----begin private key",
        ]
        .iter()
        .any(|prefix| lower.contains(prefix))
    {
        return true;
    }
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'_' | b'-'))
        {
            pos += 1;
        }
        if start == pos {
            pos += 1;
            continue;
        }
        let word = &lower[start..pos];
        let rest = &lower[pos..];
        if word == "bearer" && rest.starts_with(char::is_whitespace) {
            return true;
        }
        let name = word.replace('-', "_");
        if sensitive_name(&name)
            && (rest
                .trim_start_matches(['\\', '\'', '"'])
                .trim_start()
                .starts_with([':', '='])
                || (word.starts_with('-') && rest.starts_with(char::is_whitespace)))
        {
            return true;
        }
    }
    false
}

fn redact_json(value: &mut Value, key: &str) -> bool {
    let mut changed = false;
    match value {
        Value::Object(map) => {
            // A credential can itself be an object key.
            if map.keys().any(|name| sensitive_text(name, key)) {
                *value = json!(MASK);
                return true;
            }
            for (name, child) in map {
                if sensitive_name(&name.to_ascii_lowercase().replace('-', "_")) {
                    *child = json!(MASK);
                    changed = true;
                } else {
                    changed |= redact_json(child, key);
                }
            }
        }
        Value::Array(items) => {
            // In argv-style input a credential flag and its value can be separate strings.
            if items.iter().filter_map(Value::as_str).any(|arg| {
                arg.trim().eq_ignore_ascii_case("bearer")
                    || (arg.starts_with('-')
                        && sensitive_name(&arg.to_ascii_lowercase().replace('-', "_")))
            }) {
                *value = json!(MASK);
                return true;
            }
            for child in items {
                changed |= redact_json(child, key);
            }
        }
        Value::String(text) if sensitive_text(text, key) => {
            *text = MASK.into();
            changed = true;
        }
        _ => (),
    }
    changed
}

fn redact<'a>(input: &'a str, key: &str) -> Cow<'a, str> {
    if let Ok(mut value) = serde_json::from_str::<Value>(input)
        && redact_json(&mut value, key)
    {
        return Cow::Owned(value.to_string());
    }
    if sensitive_text(input, key) {
        Cow::Owned(MASK.into())
    } else {
        Cow::Borrowed(input)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    answers: Answers,
    #[serde(default)]
    prompt_feedback: Map<String, Value>,
    #[serde(default, rename = "usage")]
    _usage: Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answers {
    is_destructive: Answer,
    exfiltrates_data: Answer,
    escapes_workspace: Answer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    #[serde(rename = "type")]
    kind: String,
    noul: f64,
    confidence: f64,
}

fn score(body: &[u8], cfg: &DecisionConfig) -> Result<(bool, String)> {
    // Derived structs also accept positional JSON arrays. Permit only the
    // named objects in the protocol; then deserialize strictly for duplicates.
    let invalid = || anyhow!("malformed decision response");
    let shape: Map<String, Value> = serde_json::from_slice(body).map_err(|_| invalid())?;
    let answers = shape
        .get("answers")
        .and_then(Value::as_object)
        .ok_or_else(invalid)?;
    ensure!(
        answers.values().all(Value::is_object),
        "malformed decision answers"
    );
    let response: Response = serde_json::from_slice(body).map_err(|_| invalid())?;
    ensure!(
        response.prompt_feedback.is_empty(),
        "decision service returned prompt feedback"
    );
    let mut safe = true;
    let mut scores = Vec::new();
    for (id, answer) in [
        ("is_destructive", response.answers.is_destructive),
        ("exfiltrates_data", response.answers.exfiltrates_data),
        ("escapes_workspace", response.answers.escapes_workspace),
    ] {
        let Answer {
            kind,
            noul,
            confidence,
        } = answer;
        ensure!(kind == "noul", "unexpected decision answer type for {id}");
        ensure!(
            (0.0..=1.0).contains(&noul) && (0.0..=1.0).contains(&confidence),
            "invalid decision scores for {id}"
        );
        safe &= noul <= cfg.max_risk_prob && confidence >= cfg.min_confidence;
        scores.push(format!("{id}: noul={noul}, confidence={confidence}"));
    }
    Ok((safe, scores.join("; ")))
}

/// `client` must be built with `reqwest::redirect::Policy::none()` so the
/// custom API-key header cannot be forwarded to a redirect destination.
pub async fn evaluate(
    client: &Client,
    cfg: &DecisionConfig,
    input: &str,
) -> Result<(bool, String)> {
    ensure!(cfg.enabled, "decision API disabled");
    ensure!(
        cfg.timeout_ms > 0
            && (0.0..=1.0).contains(&cfg.max_risk_prob)
            && (0.0..=1.0).contains(&cfg.min_confidence),
        "invalid decision configuration"
    );
    ensure!(!input.trim().is_empty(), "empty decision input");
    let key = cfg
        .api_key
        .as_deref()
        .filter(|k| !k.trim().is_empty())
        .context("missing decision API key")?;
    let mut header = HeaderValue::from_str(key).context("invalid decision API key")?;
    header.set_sensitive(true);
    let input = if cfg.redact_secrets {
        redact(input, key)
    } else {
        Cow::Borrowed(input)
    };
    let mut response = client
        .post(ENDPOINT)
        .header("x-goog-api-key", header)
        .timeout(Duration::from_millis(cfg.timeout_ms))
        .json(&payload(&cfg.model, &input))
        .send()
        .await
        .context("decision request failed")?;
    ensure!(
        response.status().is_success(),
        "decision API returned HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= MAX_RESPONSE as u64),
        "decision response too large"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("reading decision response")?
    {
        ensure!(
            chunk.len() <= MAX_RESPONSE - body.len(),
            "decision response too large"
        );
        body.extend_from_slice(&chunk);
    }
    let (safe, scores) = score(&body, cfg)?;
    // A masked command or argument was not evaluated in full.
    if matches!(input, Cow::Owned(_)) {
        Ok((false, format!("Input redacted; {scores}")))
    } else {
        Ok((safe, scores))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply() -> Value {
        let a = json!({"type":"noul", "noul":0.1, "confidence":0.9});
        json!({"answers":{"is_destructive":a, "exfiltrates_data":a, "escapes_workspace":a}})
    }

    #[test]
    fn threshold_and_full_prompt_scores() {
        let mut cfg = DecisionConfig {
            min_confidence: 0.9,
            ..Default::default()
        };
        let mut body = reply();
        assert!(score(body.to_string().as_bytes(), &cfg).unwrap().0);
        body["answers"]["escapes_workspace"] = json!({"type":"noul","noul":0.01,"confidence":0.97});
        assert!(score(body.to_string().as_bytes(), &cfg).unwrap().0);
        body = reply();
        cfg.min_confidence = 0.91;
        assert!(!score(body.to_string().as_bytes(), &cfg).unwrap().0);
        cfg.min_confidence = 0.85;
        body["answers"]["is_destructive"] = json!({"type":"noul","noul":0.99,"confidence":0.99});
        let (safe, prompt) = score(body.to_string().as_bytes(), &cfg).unwrap();
        assert!(!safe);
        for expected in [
            "is_destructive: noul=0.99, confidence=0.99",
            "exfiltrates_data: noul=0.1, confidence=0.9",
            "escapes_workspace: noul=0.1, confidence=0.9",
        ] {
            assert!(prompt.contains(expected));
        }
    }

    #[test]
    fn fails_closed_on_blocked_or_malformed_replies() {
        let cfg = DecisionConfig::default();
        let original = reply().to_string();
        for body in [
            "{}".into(),
            "{".into(),
            original.replace("\"noul\":0.1", "\"noul\":0.9,\"noul\":0.1"),
            original.replace("0.1", "1.1"),
            original.replace("0.9", "-0.01"),
            original.replace("0.1", "\"0.1\""),
            original.replace("escapes_workspace", "other"),
            original.replace("\"type\":\"noul\"", "\"type\":\"choice\""),
        ] {
            assert!(score(body.as_bytes(), &cfg).is_err());
        }
        for reason in [Value::Null, json!("safety"), json!("")] {
            let mut body = reply();
            body["prompt_feedback"] = json!({"block_reason":reason});
            assert!(score(body.to_string().as_bytes(), &cfg).is_err());
        }
    }

    #[test]
    fn masks_credentials_before_serializing_the_request() {
        for text in [
            "sk-test",
            "ghp_test",
            "AIzaTest",
            "bEaReR abc.def==",
            "DB_PASSWORD='two words'",
            "host-key",
        ] {
            let raw = json!({"command":"echo", "args":[text]}).to_string();
            let input = redact(&raw, "host-key");
            let cleaned: Value = serde_json::from_str(&input).unwrap();
            assert_eq!(cleaned, json!({"command":"echo", "args":[MASK]}));
            assert_eq!(payload("m", &input)["input"], input.as_ref());
        }
        let input = r#"{"nested":{"pass\u0077ord":"multi word \"secret\""}}"#;
        assert!(!redact(input, "key").contains("secret"));
        assert_eq!(redact("PASSWORD=two\\ words", "key"), MASK);
        assert_eq!(redact("cargo test", "key"), "cargo test");
    }
}
