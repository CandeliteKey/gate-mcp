use anyhow::{Context, Result, ensure};
use reqwest::{Client, RequestBuilder, StatusCode, header, redirect};
use serde_json::{Value, json};
use std::{env, fs, path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
    time::timeout,
};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(10);
const VERSION: &str = "2025-06-18";

struct TempDir(PathBuf);

impl TempDir {
    fn create() -> Result<Self> {
        let path = env::temp_dir().join(format!("gate-mcp-test-{}", Uuid::new_v4()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn json_ok(request: RequestBuilder) -> Result<Value> {
    let response = request.send().await?;
    ensure!(
        response.status() == StatusCode::OK,
        "expected HTTP 200, got {}",
        response.status()
    );
    Ok(response.json().await?)
}

struct Mcp<'a> {
    client: Client,
    endpoint: String,
    token: &'a str,
}

impl Mcp<'_> {
    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let response = json_ok(
            self.client
                .post(&self.endpoint)
                .bearer_auth(self.token)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("MCP-Protocol-Version", VERSION)
                .json(&json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params})),
        )
        .await
        .with_context(|| format!("POST {method}"))?;
        ensure!(
            response["jsonrpc"] == "2.0" && response["id"] == 1 && response.get("error").is_none(),
            "invalid {method} reply"
        );
        response
            .get("result")
            .cloned()
            .context("missing RPC result")
    }

    async fn call(&self, name: &str, arguments: Value, expect_error: bool) -> Result<String> {
        let result = self
            .rpc("tools/call", json!({"name":name, "arguments":arguments}))
            .await?;
        ensure!(
            result["isError"] == expect_error,
            "unexpected {name} outcome (expected isError={expect_error})"
        );
        let item = &result["content"][0];
        ensure!(item["type"] == "text", "expected {name} text result");
        Ok(item["text"].as_str().context("missing text")?.to_owned())
    }
}

async fn exercise(port: u16, token: &str) -> Result<()> {
    let origin = format!("http://127.0.0.1:{port}");
    let mcp = Mcp {
        client: Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(WAIT)
            .build()?,
        endpoint: format!("{origin}/mcp"),
        token,
    };
    let get = |path: &str| mcp.client.get(format!("{origin}{path}"));
    ensure!(
        json_ok(get("/health")).await?["status"] == "ok",
        "unhealthy gateway"
    );

    let denied = mcp.client.post(&mcp.endpoint).send().await?;
    ensure!(
        denied.status() == StatusCode::UNAUTHORIZED,
        "missing bearer token should return 401"
    );
    let resource_path = "/.well-known/oauth-protected-resource";
    let challenge = denied
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .context("missing bearer challenge")?
        .to_str()?;
    ensure!(
        challenge == format!("Bearer resource_metadata=\"{origin}{resource_path}\""),
        "invalid resource metadata challenge"
    );
    let resource = json_ok(get(resource_path)).await?;
    ensure!(
        resource["resource"] == mcp.endpoint
            && resource["authorization_servers"] == json!([origin]),
        "incorrect protected resource metadata"
    );
    let metadata = json_ok(get("/.well-known/oauth-authorization-server")).await?;
    for (key, path) in [
        ("issuer", ""),
        ("authorization_endpoint", "/authorize"),
        ("token_endpoint", "/token"),
        ("registration_endpoint", "/register"),
    ] {
        ensure!(
            metadata[key] == format!("{origin}{path}"),
            "incorrect OAuth {key}"
        );
    }

    let init = mcp.rpc("initialize", json!({"protocolVersion":VERSION, "capabilities":{}, "clientInfo":{"name":"smoke", "version":"1"}})).await?;
    ensure!(
        init["protocolVersion"] == VERSION && init["capabilities"]["tools"].is_object(),
        "initialize did not negotiate tools"
    );
    let list = mcp.rpc("tools/list", json!({})).await?;
    let mut names: Vec<_> = list["tools"]
        .as_array()
        .context("missing tools")?
        .iter()
        .map(|tool| tool["name"].as_str().context("missing tool name"))
        .collect::<Result<_>>()?;
    names.sort_unstable();
    ensure!(
        names
            == [
                "call_mcp",
                "edit",
                "list_mcp_tools",
                "read",
                "run_shell",
                "write"
            ],
        "unexpected advertised tools"
    );

    let echo = "echo gateway-smoke";
    let output = mcp
        .call("run_shell", json!({"command":echo}), false)
        .await?;
    let output: Value = serde_json::from_str(&output)?;
    ensure!(
        output["exit_code"] == 0
            && output["stdout"].as_str().map(str::trim_end) == Some("gateway-smoke"),
        "echo did not produce expected output"
    );
    let manual = mcp
        .call("run_shell", json!({"command":"echo manual"}), true)
        .await?;
    ensure!(
        manual.contains("not approved"),
        "expected manual approval denial"
    );
    let outside = mcp
        .call("run_shell", json!({"command":echo, "cwd":".."}), true)
        .await?;
    ensure!(
        outside.contains("outside workspace"),
        "expected workspace boundary denial"
    );
    let summary = mcp.call("list_mcp_tools", json!({}), false).await?;
    ensure!(
        serde_json::from_str::<Value>(&summary)? == json!([]),
        "expected no upstream servers"
    );
    Ok(())
}

#[tokio::test]
async fn gateway_smoke() -> Result<()> {
    let dir = TempDir::create()?;
    fs::create_dir(dir.0.join("workspace"))?;
    let state = dir.0.join("state");
    fs::create_dir(&state)?;
    let config = dir.0.join("smoke.toml");
    let interpreter = if cfg!(windows) {
        "program = 'cmd.exe'\nargs = ['/D', '/C']"
    } else {
        "program = '/bin/sh'\nargs = ['-c']"
    };
    fs::write(
        &config,
        format!(
            r#"
[server]
host = "127.0.0.1"
port = 0
[workspace]
root = "workspace"
allow_outside_workspace = false
[shell]
{interpreter}
trust = "decision"
allow_prefixes = ["echo gateway-smoke"]
force_ask_patterns = ["manual"]
default_timeout_ms = 5000
[decision_api]
enabled = false
[tunnel]
provider = "none"
"#
        ),
    )?;

    let token = Uuid::new_v4().to_string();
    let mut command = Command::new(env!("CARGO_BIN_EXE_gate-mcp"));
    command.env_clear();
    for key in ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = command
        .current_dir(&dir.0)
        .arg("--config")
        .arg(&config)
        .arg("--state-dir")
        .arg(&state)
        .env("GATE_MCP_TOKEN", &token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    // Never forward raw child output: a broken startup path could log credentials.
    let mut lines =
        BufReader::new(child.stderr.take().context("missing stderr")?.take(8192)).lines();
    let result = async {
        let line = timeout(WAIT, lines.next_line())
            .await
            .context("startup timed out")??
            .context("gateway exited without announcing endpoint")?;
        let port: u16 = line
            .strip_prefix("MCP endpoint: http://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix("/mcp"))
            .and_then(|port| port.parse().ok())
            .context("expected loopback MCP endpoint on first stderr line")?;
        ensure!(
            port != 0 && line == format!("MCP endpoint: http://127.0.0.1:{port}/mcp"),
            "invalid endpoint announcement"
        );
        exercise(port, &token).await?;
        ensure!(
            fs::read_dir(&state)?.next().transpose()?.is_some(),
            "OAuth state directory unused"
        );
        Ok(())
    }
    .await;
    if child.try_wait()?.is_none() {
        timeout(WAIT, child.kill())
            .await
            .context("gateway teardown timed out")??;
    }
    result?;
    timeout(WAIT, async {
        while let Some(line) = lines.next_line().await? {
            ensure!(!line.contains(&token), "credential printed to stderr");
            ensure!(
                !line.starts_with("MCP endpoint:"),
                "duplicate endpoint announcement"
            );
        }
        Ok(())
    })
    .await?
}
