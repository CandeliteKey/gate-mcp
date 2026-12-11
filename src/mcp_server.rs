//! Stateless, JSON-only MCP transport. The public issuer is the authority of
//! record; a reverse proxy must preserve Host, not supply a forwarded origin.
use crate::{
    config::{Config, Trust},
    fs_tools,
    gate::Gate,
    mcp_hub::Hub,
    oauth::OAuth,
    shell,
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, Uri, uri::Authority},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
const BODY_LIMIT: usize = 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 600_000;

type Object = Map<String, Value>;
struct Tools {
    cfg: Arc<Config>,
    gate: Arc<Gate>,
    hub: Arc<Hub>,
}
struct Gateway {
    auth: Arc<OAuth>,
    tools: Tools,
}

pub fn router(cfg: Arc<Config>, auth: Arc<OAuth>, gate: Arc<Gate>, hub: Arc<Hub>) -> Router {
    Router::new()
        .route("/health", get(async || Json(json!({"status":"ok"}))))
        .route("/mcp", post(mcp))
        .with_state(Arc::new(Gateway {
            auth,
            tools: Tools { cfg, gate, hub },
        }))
}

fn single<'a>(headers: &'a HeaderMap, key: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(key).iter();
    let first = values
        .next()
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| ())?;
    if values.next().is_some() {
        Err(())
    } else {
        Ok(first)
    }
}

fn same_authority(a: &Authority, b: &Authority, scheme: &str) -> bool {
    let port = |a: &Authority| {
        // An explicitly malformed/out-of-range port must not become the default.
        let suffix = a.as_str().get(a.host().len()..)?;
        match suffix {
            "" => Some(if scheme == "https" { 443 } else { 80 }),
            _ => suffix.strip_prefix(':')?.parse::<u16>().ok(),
        }
    };
    !a.as_str().contains('@')
        && !b.as_str().contains('@')
        && a.host().eq_ignore_ascii_case(b.host())
        && port(a).is_some()
        && port(a) == port(b)
}

fn trusted_request(issuer: &str, headers: &HeaderMap, target: &Uri) -> bool {
    let Ok(issuer) = issuer.parse::<Uri>() else {
        return false;
    };
    let (Some(scheme @ ("http" | "https")), Some(expected)) =
        (issuer.scheme_str(), issuer.authority())
    else {
        return false;
    };
    let Ok(host) = single(headers, "host") else {
        return false;
    };
    if host.is_none() && target.authority().is_none() {
        return false;
    }
    if host.is_some_and(|h| {
        h.parse::<Authority>()
            .map_or(true, |a| !same_authority(&a, expected, scheme))
    }) || target
        .authority()
        .is_some_and(|a| !same_authority(a, expected, scheme))
    {
        return false;
    }
    match single(headers, "origin") {
        Ok(None) => true,
        Ok(Some(s)) => {
            // Origin is a serialized origin, not a URL with a path, credentials or query.
            let Some((proto, authority)) = s.split_once("://") else {
                return false;
            };
            proto.eq_ignore_ascii_case(scheme)
                && authority
                    .parse::<Authority>()
                    .is_ok_and(|a| same_authority(&a, expected, scheme))
        }
        Err(_) => false,
    }
}

fn json_content_type(headers: &HeaderMap) -> bool {
    let Ok(Some(value)) = single(headers, "content-type") else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim);
    parts
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case("application/json"))
        && match parts.next() {
            None => true,
            Some(p) => {
                p.split_once('=').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("charset")
                        && ["utf-8", "\"utf-8\""]
                            .iter()
                            .any(|s| v.trim().eq_ignore_ascii_case(s))
                }) && parts.next().is_none()
            }
        }
}

fn accepts_json(headers: &HeaderMap) -> bool {
    if !headers.contains_key("accept") {
        return true;
    }
    let mut best = None;
    for field in headers.get_all("accept") {
        let Ok(field) = field.to_str() else {
            return false;
        };
        for range in field.split(',') {
            let mut parts = range.split(';').map(str::trim);
            let rank = match parts.next().unwrap_or("").to_ascii_lowercase().as_str() {
                "application/json" => 2,
                "application/*" => 1,
                "*/*" => 0,
                _ => continue,
            };
            let mut q = 1.0;
            for param in parts {
                let Some((k, v)) = param.split_once('=') else {
                    return false;
                };
                if k.trim().eq_ignore_ascii_case("q") {
                    let Ok(n) = v.trim().parse::<f32>() else {
                        return false;
                    };
                    if !(0.0..=1.0).contains(&n) {
                        return false;
                    }
                    q = n;
                } else {
                    q = 0.0;
                    break;
                }
            }
            if best.is_none_or(|prior| (rank, q) > prior) {
                best = Some((rank, q));
            }
        }
    }
    best.is_some_and(|(_, q)| q > 0.0)
}

async fn mcp(State(app): State<Arc<Gateway>>, req: Request) -> Response {
    let headers = req.headers();
    if !trusted_request(app.auth.issuer(), headers, req.uri()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !app.auth.is_authorized(headers).await {
        return app.auth.unauthorized();
    }

    if !json_content_type(headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if !accepts_json(headers) {
        return StatusCode::NOT_ACCEPTABLE.into_response();
    }
    match single(headers, "mcp-protocol-version") {
        Ok(None) => (), // Stateless legacy clients default to 2025-03-26.
        Ok(Some(v)) if VERSIONS.contains(&v) => (),
        _ => return StatusCode::BAD_REQUEST.into_response(),
    }
    let Ok(body) = to_bytes(req.into_body(), BODY_LIMIT).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    dispatch(&app.tools, &body).await
}

// Distinguish an omitted member from explicit JSON null (including id:null).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    jsonrpc: String,
    #[serde(default, deserialize_with = "present")]
    id: Option<Value>,
    method: String,
    #[serde(default, deserialize_with = "present")]
    params: Option<Value>,
}
#[derive(Debug, Clone, Copy)]
enum Fault {
    Parse,
    Request,
    Method,
    Params,
    Tool(&'static str),
}
use Fault::{Params, Tool};
fn text(text: String, error: bool) -> Value {
    json!({"content":[{"type":"text","text":text}],"isError":error})
}
fn reply(id: Value, outcome: Result<Value, Fault>) -> Response {
    let (status, msg) = match outcome {
        Ok(v) => (StatusCode::OK, json!({"result":v})),
        Err(Tool(s)) => (StatusCode::OK, json!({"result":text(s.into(),true)})),
        Err(e) => {
            let (code, reason) = match e {
                Fault::Parse => (-32700, "Parse error"),
                Fault::Request => (-32600, "Invalid Request"),
                Fault::Method => (-32601, "Method not found"),
                Params => (-32602, "Invalid params"),
                Tool(_) => unreachable!(),
            };
            let status = if matches!(e, Fault::Request | Fault::Parse) {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::OK
            };
            (status, json!({"error":{"code":code,"message":reason}}))
        }
    };
    let mut msg = msg;
    msg["jsonrpc"] = json!("2.0");
    msg["id"] = id;
    (status, Json(msg)).into_response()
}

async fn dispatch(tools: &Tools, body: &[u8]) -> Response {
    // Serde also accepts positional arrays for structs. An RPC envelope must
    // be an object, even when an array happens to match the Rust field order.
    let object = body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
    let msg: Message = match object.then(|| serde_json::from_slice(body)) {
        Some(Ok(m)) => m,
        _ => {
            // A type error can occur before the decoder reaches malformed JSON
            // later in the input. Only pay for a syntax-only pass on failures.
            let fault = if serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok() {
                Fault::Request
            } else {
                Fault::Parse
            };
            return reply(Value::Null, Err(fault));
        }
    };
    if msg.jsonrpc != "2.0"
        || msg
            .id
            .as_ref()
            .is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64())
    {
        return reply(Value::Null, Err(Fault::Request));
    }
    let params = match msg.params {
        None => Object::new(),
        Some(Value::Object(o)) => o,
        _ => return reply(msg.id.unwrap_or_default(), Err(Fault::Request)),
    };
    // Never dispatch an id-less tools/call, even if its arguments are valid.
    let Some(id) = msg.id else {
        return StatusCode::ACCEPTED.into_response();
    };
    reply(id, request(tools, &msg.method, params).await)
}

fn required_str<'a>(o: &'a Object, k: &str) -> Result<&'a str, Fault> {
    o.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or(Params)
}
fn only(o: &Object, allowed: &[&str]) -> Result<(), Fault> {
    if o.keys().all(|k| allowed.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(Params)
    }
}
async fn request(tools: &Tools, method: &str, mut params: Object) -> Result<Value, Fault> {
    if params.remove("_meta").is_some_and(|v| !v.is_object()) {
        return Err(Params);
    }
    match method {
        "initialize" => {
            only(&params, &["protocolVersion", "clientInfo", "capabilities"])?;
            let v = required_str(&params, "protocolVersion")?;
            let client = params
                .get("clientInfo")
                .and_then(Value::as_object)
                .ok_or(Params)?;
            required_str(client, "name")?;
            required_str(client, "version")?;
            if !params.get("capabilities").is_some_and(Value::is_object) {
                return Err(Params);
            }
            Ok(
                json!({"protocolVersion":if VERSIONS.contains(&v) { v } else { VERSIONS[0] },"capabilities":{"tools":{}},"serverInfo":{"name":"gate-mcp","version":env!("CARGO_PKG_VERSION")}}),
            )
        }
        "tools/list" => {
            only(&params, &[])?;
            Ok(json!({"tools":definitions(&tools.cfg)}))
        }
        "tools/call" => {
            only(&params, &["name", "arguments"])?;
            let args = params.remove("arguments").unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Err(Params);
            }
            execute(tools, required_str(&params, "name")?, args).await
        }
        _ => Err(Fault::Method),
    }
}

fn definitions(cfg: &Config) -> Value {
    let name = json!({"type":"string","minLength":1,"pattern":"\\S"});
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| json!({"name":name,"description":description,"inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false}});
    json!([
        tool(
            "run_shell",
            "Run an approved command with the configured interpreter.",
            json!({"command":name,"shell":name,"cwd":name,"env":{"type":"object","additionalProperties":{"type":"string"}},"timeoutMs":{"type":"integer","minimum":1,"maximum":MAX_TIMEOUT_MS}}),
            &["command"]
        ),
        tool(
            "list_mcp_tools",
            "List configured servers without starting them, or list tools on one server.",
            json!({"server":name}),
            &[]
        ),
        tool(
            "call_mcp",
            "Call a named tool on a configured server.",
            json!({"server":name,"tool":name,"arguments":{"type":"object"}}),
            &["server", "tool"]
        ),
        tool(
            "read",
            "Read a UTF-8 text file inside the workspace with optional line offset and limit.",
            json!({"path":name,"offset":{"type":"integer","minimum":1,"default":1},"limit":{"type":"integer","default":cfg.fs.default_read_lines.clamp(1, cfg.fs.max_read_lines),"description":format!("Line count, clamped to 1 through {}.", cfg.fs.max_read_lines)}}),
            &["path"]
        ),
        tool(
            "write",
            "Create or overwrite a UTF-8 text file inside the workspace.",
            json!({"path":name,"content":{"type":"string"},"createDirs":{"type":"boolean","default":true}}),
            &["path", "content"]
        ),
        tool(
            "edit",
            "Replace exact text in an existing UTF-8 file inside the workspace.",
            json!({"path":name,"oldText":{"type":"string","minLength":1},"newText":{"type":"string"},"replaceAll":{"type":"boolean","default":false}}),
            &["path", "oldText", "newText"]
        )
    ])
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunShell {
    command: String,
    #[serde(default, deserialize_with = "present")]
    shell: Option<String>,
    #[serde(default, deserialize_with = "present")]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "present")]
    timeout_ms: Option<u64>,
}
fn decode<T: DeserializeOwned>(args: Value) -> Result<T, Fault> {
    serde_json::from_value(args).map_err(|_| Params)
}

fn read_window(cfg: &Config, o: &Object) -> Result<(usize, usize), Fault> {
    let offset = o.get("offset").map_or(Ok(1), |v| {
        v.as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n >= 1)
            .ok_or(Params)
    })?;
    let limit = match o.get("limit") {
        None => cfg.fs.default_read_lines,
        Some(v) => match v.as_u64() {
            Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
            None if v.is_i64() => 1, // Negative integers clamp to one line.
            None => return Err(Params),
        },
    };
    Ok((offset, limit.clamp(1, cfg.fs.max_read_lines)))
}

fn optional_bool(o: &Object, key: &str, default: bool) -> Result<bool, Fault> {
    o.get(key)
        .map_or(Ok(default), |v| v.as_bool().ok_or(Params))
}

fn file_result(result: anyhow::Result<Value>) -> Value {
    match result {
        Ok(v) => text(v.to_string(), false),
        Err(e) => text(e.to_string(), true),
    }
}

async fn execute(t: &Tools, name: &str, args: Value) -> Result<Value, Fault> {
    let o = args.as_object().ok_or(Params)?;
    match name {
        "run_shell" => {
            let a: RunShell = decode(args)?;
            if [Some(&a.command), a.shell.as_ref(), a.cwd.as_ref()]
                .into_iter()
                .flatten()
                .any(|s| s.trim().is_empty() || s.contains('\0'))
                || a.env
                    .iter()
                    .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
            {
                return Err(Params);
            }
            let ms = a
                .timeout_ms
                .unwrap_or(t.cfg.shell.default_timeout_ms.min(MAX_TIMEOUT_MS));
            if !(1..=MAX_TIMEOUT_MS).contains(&ms) {
                return Err(Params);
            }
            let requested = a.cwd.as_deref().map(Path::new);
            let cwd = t
                .cfg
                .workspace
                .cwd(requested)
                .map_err(|_| Tool("Working directory unavailable or outside workspace"))?;
            let shell = shell::select_shell(&t.cfg.shell, a.shell.as_deref()).map_err(|_| {
                Tool("Configured interpreter unavailable or does not match request")
            })?;
            t.gate
                .approve_shell(&t.cfg, &cwd, &shell, &a.command, &a.env, ms)
                .await
                .map_err(|_| Tool("Shell execution not approved"))?;
            if t.cfg.workspace.cwd(requested).ok().as_ref() != Some(&cwd) {
                return Err(Tool("Working directory changed after approval"));
            }
            let out = shell::run(&cwd, Duration::from_millis(ms), &a.command, &shell, &a.env)
                .await
                .map_err(|_| Tool("Shell execution failed"))?;
            Ok(text(
                serde_json::to_string(&out).map_err(|_| Tool("Cannot encode shell result"))?,
                out.timed_out,
            ))
        }
        "read" => {
            only(o, &["path", "offset", "limit"])?;
            let path = required_str(o, "path")?;
            let (offset, limit) = read_window(&t.cfg, o)?;
            Ok(file_result(
                fs_tools::read(&t.cfg, &t.gate, path, offset, limit).await,
            ))
        }
        "write" => {
            only(o, &["path", "content", "createDirs"])?;
            let path = required_str(o, "path")?;
            let content = o.get("content").and_then(Value::as_str).ok_or(Params)?;
            let create_dirs = optional_bool(o, "createDirs", true)?;
            Ok(file_result(
                fs_tools::write(&t.cfg, &t.gate, path, content, create_dirs).await,
            ))
        }
        "edit" => {
            only(o, &["path", "oldText", "newText", "replaceAll"])?;
            let path = required_str(o, "path")?;
            let old = o
                .get("oldText")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(Params)?;
            let new = o.get("newText").and_then(Value::as_str).ok_or(Params)?;
            let replace_all = optional_bool(o, "replaceAll", false)?;
            Ok(file_result(
                fs_tools::edit(&t.cfg, &t.gate, path, old, new, replace_all).await,
            ))
        }
        "list_mcp_tools" | "call_mcp" => {
            let list = name == "list_mcp_tools";
            only(
                o,
                if list {
                    &["server"]
                } else {
                    &["server", "tool", "arguments"]
                },
            )?;
            let server = if list && !o.contains_key("server") {
                None
            } else {
                Some(required_str(o, "server")?)
            };
            let trust = match server {
                None => Trust::Auto,
                Some(s) => t.cfg.mcp_servers.get(s).ok_or(Params)?.trust,
            };
            let tool = if list {
                None
            } else {
                if o.get("arguments").is_some_and(|v| !v.is_object()) {
                    return Err(Params);
                }
                Some(required_str(o, "tool")?)
            };
            t.gate
                .approve_tool(&t.cfg, trust, name, &args)
                .await
                .map_err(|_| Tool("Tool execution not approved"))?;
            match (server, tool) {
                (None, None) => Ok(text(t.hub.summary().await.to_string(), false)),
                (Some(s), None) => Ok(text(
                    json!(
                        t.hub
                            .list(s)
                            .await
                            .map_err(|_| Tool("Upstream list failed"))?
                    )
                    .to_string(),
                    false,
                )),
                (Some(s), Some(tool)) => t
                    .hub
                    .call(
                        s,
                        tool,
                        o.get("arguments").cloned().unwrap_or_else(|| json!({})),
                    )
                    .await
                    .map_err(|_| Tool("Upstream call failed")),
                _ => unreachable!(),
            }
        }
        _ => Err(Params),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        let mut cfg = Config::default();
        cfg.workspace.root = std::env::current_dir().unwrap().canonicalize().unwrap();
        cfg
    }
    fn tools(cfg: Config) -> Tools {
        let cfg = Arc::new(cfg);
        Tools {
            hub: Arc::new(Hub::new(cfg.clone())),
            cfg,
            gate: Arc::new(Gate::new().unwrap()),
        }
    }
    async fn wire(t: &Tools, body: &[u8]) -> Value {
        let r = dispatch(t, body).await;
        serde_json::from_slice(&to_bytes(r.into_body(), BODY_LIMIT).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn rpc_errors_ids_and_notifications() {
        let t = tools(config());
        for (raw, code, id) in [
            ("{", -32700, Value::Null),
            ("[]", -32600, Value::Null),
            (r#"["2.0",1,"tools/list",{}]"#, -32600, Value::Null),
            (r#"{"unknown":42,"#, -32700, Value::Null),
            (
                r#"{"jsonrpc":"1.0","method":"tools/list"}"#,
                -32600,
                Value::Null,
            ),
            (
                r#"{"jsonrpc":"2.0","id":null,"method":"tools/list"}"#,
                -32600,
                Value::Null,
            ),
            (
                r#"{"jsonrpc":"2.0","id":0.5,"method":"tools/list"}"#,
                -32600,
                Value::Null,
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}"#,
                -32600,
                Value::Null,
            ),
            (
                r#"{"jsonrpc":"2.0","id":"x","method":"nope"}"#,
                -32601,
                json!("x"),
            ),
            (
                r#"{"jsonrpc":"2.0","id":-4,"method":"initialize","params":{}}"#,
                -32602,
                json!(-4),
            ),
            (
                r#"{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"nope"}}"#,
                -32602,
                json!(0),
            ),
        ] {
            let r = wire(&t, raw.as_bytes()).await;
            assert_eq!(
                (r["error"]["code"].clone(), r["id"].clone()),
                (json!(code), id),
                "{raw}"
            );
        }
        for method in [
            "notifications/initialized",
            "notifications/unknown",
            "tools/call",
        ] {
            let r = dispatch(
                &t,
                &serde_json::to_vec(&json!({"jsonrpc":"2.0","method":method})).unwrap(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::ACCEPTED);
            assert!(to_bytes(r.into_body(), 100).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn negotiation_discovery_and_strict_arguments() {
        let t = tools(config());
        for &v in VERSIONS.iter().chain(["future"].iter()) {
            let r = wire(&t,&json!({"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":v,"capabilities":{},"clientInfo":{"name":"test","version":"1"}}}).to_string().into_bytes()).await;
            assert_eq!(
                r["result"]["protocolVersion"],
                if v == "future" { VERSIONS[0] } else { v }
            );
        }
        let r = request(&t, "tools/list", Object::new()).await.unwrap();
        let defs = r["tools"].as_array().unwrap();
        assert_eq!(
            defs.iter()
                .map(|d| d["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "run_shell",
                "list_mcp_tools",
                "call_mcp",
                "read",
                "write",
                "edit"
            ]
        );
        assert!(
            defs.iter()
                .all(|d| d["inputSchema"]["additionalProperties"] == false)
        );
        for (tool, args) in [
            ("run_shell", json!({"command":"echo","shell":null})),
            ("run_shell", json!({"command":"echo","env":{"key":2}})),
            ("run_shell", json!({"command":"echo","env":{"bad=key":"x"}})),
            (
                "run_shell",
                json!({"command":"echo","timeoutMs":MAX_TIMEOUT_MS+1}),
            ),
            ("run_shell", json!({"command":"echo","timeout_ms":1})),
            ("read", json!({})),
            ("read", json!({"path":" "})),
            ("read", json!({"path":"file", "extra":false})),
            ("read", json!({"path":"file","offset":0})),
            ("read", json!({"path":"file","offset":-1})),
            ("read", json!({"path":"file","offset":1.0})),
            ("read", json!({"path":"file","offset":null})),
            ("read", json!({"path":"file","limit":1.5})),
            ("read", json!({"path":"file","limit":"1"})),
            ("read", json!({"path":"file","limit":null})),
            ("write", json!({"path":"file"})),
            ("write", json!({"path":"file","content":42})),
            (
                "write",
                json!({"path":"file","content":"","createDirs":null}),
            ),
            ("write", json!({"path":"file","content":"","extra":false})),
            ("edit", json!({"path":"file"})),
            ("edit", json!({"path":"file","oldText":"","newText":"x"})),
            ("edit", json!({"path":"file","oldText":"x","newText":null})),
            (
                "edit",
                json!({"path":"file","oldText":"x","newText":"","replaceAll":0}),
            ),
            (
                "edit",
                json!({"path":"file","oldText":"x","newText":"","extra":false}),
            ),
            ("list_mcp_tools", json!({"server":null})),
            ("call_mcp", json!({"tool":"x"})),
            ("list_mcp_tools", json!({"extra":true})),
            ("call_mcp", json!({"server":"missing","tool":"x"})),
        ] {
            assert!(
                matches!(execute(&t, tool, args).await, Err(Params)),
                "{tool}"
            );
        }
    }

    #[tokio::test]
    async fn filesystem_calls_apply_defaults_and_clamp_integer_limits() {
        async fn call(t: &Tools, name: &str, arguments: Value) -> Value {
            let msg = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}});
            let reply = wire(t, msg.to_string().as_bytes()).await;
            reply.get("result").expect("expected a tool result").clone()
        }
        fn output(result: Value) -> Value {
            assert_eq!(result["isError"], false, "{result}");
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
        }

        let mut cfg = config();
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        cfg.workspace.root = dir.canonicalize().unwrap();
        cfg.fs.write_trust = Trust::Auto;
        cfg.fs.edit_trust = Trust::Auto;
        cfg.fs.default_read_lines = 2;
        cfg.fs.max_read_lines = 3;
        let t = tools(cfg);
        let path = "nested/notes.txt";
        let content = "a b\nc d\ne f\ng h";
        let write = call(
            &t,
            "write",
            json!({"path":path,"content":content,"createDirs":false}),
        )
        .await;
        assert_eq!(write["isError"], true);
        let write = call(&t, "write", json!({"path":path,"content":content})).await;
        assert_eq!(output(write)["created"], true);
        let read = call(&t, "read", json!({"path":path})).await;
        assert_eq!(output(read)["content"], "a b\nc d\n");
        for (limit, expected) in [(json!(-7), 1), (json!(0), 1), (json!(u64::MAX), 3)] {
            let page =
                output(call(&t, "read", json!({"path":path,"offset":2,"limit":limit})).await);
            assert_eq!(page["offset"], 2);
            assert_eq!(page["returned_lines"], expected);
        }
        let edit = call(&t, "edit", json!({"path":path,"oldText":" ","newText":""})).await;
        assert_eq!(edit["isError"], true);
        assert!(
            edit["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("matched 4 times")
        );
        let edit = call(
            &t,
            "edit",
            json!({"path":path,"oldText":" ","newText":"","replaceAll":true}),
        )
        .await;
        assert_eq!(output(edit)["replacements"], 4);
        assert_eq!(
            std::fs::read_to_string(dir.join(path)).unwrap(),
            "ab\ncd\nef\ngh"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn metadata_is_not_execution_and_policy_failures_are_tool_results() {
        let mut cfg = config();
        cfg.mcp_servers.insert(
            "sample".into(),
            crate::config::Upstream {
                trust: Trust::Ask,
                command: "must-not-be-started".into(),
                args: vec![],
                timeout_ms: None,
                env: BTreeMap::new(),
            },
        );
        let t = tools(cfg);
        let list = execute(&t, "list_mcp_tools", json!({})).await.unwrap();
        let servers: Value =
            serde_json::from_str(list["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            servers,
            json!([{"name":"sample","trust":"ask","tool_count":null}])
        );
        let mut cases = vec![("run_shell", json!({"cwd":"..","command":"echo"}))];
        // Exercise the real gate's fail-closed path without prompting a developer.
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            cases.extend([
                ("list_mcp_tools", json!({"server":"sample"})),
                ("call_mcp", json!({"server":"sample","tool":"sample"})),
            ]);
        }
        for (tool, args) in cases {
            let msg = json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":tool,"arguments":args}});
            let r = wire(&t, msg.to_string().as_bytes()).await;
            assert_eq!(r["result"]["isError"], true);
            if tool != "run_shell" {
                assert_eq!(
                    r["result"]["content"][0]["text"],
                    "Tool execution not approved"
                );
            }
        }
    }

    #[tokio::test]
    async fn approved_nonzero_exit_is_normal_output() {
        let mut cfg = config();
        cfg.shell.trust = Trust::Auto;
        #[cfg(windows)]
        {
            cfg.shell.program = Some(Path::new("cmd.exe").into());
            cfg.shell.args = vec!["/D".into(), "/C".into()];
        }
        #[cfg(unix)]
        {
            cfg.shell.program = Some(Path::new("/bin/sh").into());
        }
        let r = execute(
            &tools(cfg),
            "run_shell",
            json!({"command":"exit 7","timeoutMs":10000}),
        )
        .await
        .unwrap();
        assert_eq!(r["isError"], false);
        let out: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(out["exit_code"], 7);
    }

    #[test]
    fn origins_are_not_prefix_or_forwarded_host_checks() {
        let mut h = HeaderMap::new();
        let target: Uri = "/mcp".parse().unwrap();
        h.insert("host", "EXAMPLE.org:443".parse().unwrap());
        for (origin, ok) in [
            ("https://example.org", true),
            ("https://example.org:443", true),
            ("http://example.org", false),
            ("null", false),
            ("https://example.org.attacker.test", false),
            ("https://wrong@example.org", false),
            ("https://example.org/path", false),
            ("https://example.org:543", false),
        ] {
            h.insert("origin", origin.parse().unwrap());
            assert_eq!(
                trusted_request("https://example.org", &h, &target),
                ok,
                "{origin}"
            );
        }
        h.remove("origin");
        h.insert("host", "attacker.test".parse().unwrap());
        h.insert("x-forwarded-host", "example.org".parse().unwrap());
        assert!(!trusted_request("https://example.org", &h, &target));
    }

    #[tokio::test]
    async fn router_over_loopback() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let mut cfg = config();
        cfg.server.static_token = Some("router-test".into());
        let t = tools(cfg);
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let auth = OAuth::open(&t.cfg.server, &issuer, &dir.join("state.json")).unwrap();
        let app = router(t.cfg, Arc::new(auth), t.gate, t.hub);
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("{issuer}/mcp");
        assert_eq!(
            client
                .get(format!("{issuer}/health"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(client.get(&url).send().await.unwrap().status(), 405);
        let unauthorized = client.post(&url).send().await.unwrap();
        assert_eq!(unauthorized.status(), 401);
        assert!(unauthorized.headers().contains_key("www-authenticate"));
        let post = || client.post(&url).bearer_auth("router-test");
        let msg = json!({"jsonrpc":"2.0","id":17,"method":"tools/list"});
        for (req, status) in [
            (
                post().header("origin", "https://untrusted.test").json(&msg),
                403,
            ),
            (post().header("content-type", "text/plain").body("{}"), 415),
            (
                post()
                    .header("accept", "application/json;q=0, */*")
                    .json(&msg),
                406,
            ),
            (
                post().header("mcp-protocol-version", "future").json(&msg),
                400,
            ),
            (
                post()
                    .header("content-type", "application/json")
                    .body(vec![b' '; BODY_LIMIT + 1]),
                413,
            ),
        ] {
            assert_eq!(req.send().await.unwrap().status(), status);
        }
        let r = post()
            .header("origin", &issuer)
            .header("accept", "text/event-stream, application/json")
            .header("mcp-protocol-version", VERSIONS[0])
            .json(&msg)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json::<Value>().await.unwrap()["id"], 17);
        drop(client);
        task.abort();
        let _ = task.await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}
