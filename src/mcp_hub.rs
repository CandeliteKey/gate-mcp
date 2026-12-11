//! Lazy, direct-child-only MCP stdio sessions. One outstanding operation per server.
use crate::config::{Config, Upstream};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{Mutex as AsyncMutex, mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

const FRAME: usize = 1024 * 1024;
const MAX_PAGES: usize = 64;
const MAX_TOOLS: usize = 4096;
const LIST_BYTES: usize = 8 * FRAME;
const UNKNOWN: usize = usize::MAX;
const BUDGET: Duration = Duration::from_secs(30);
const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub struct Hub {
    cfg: Arc<Config>,
    slots: BTreeMap<String, Slot>,
    closed: AtomicBool,
    budget: Duration,
}

#[derive(Default)]
struct Slot {
    serial: AsyncMutex<()>,
    // Aborting a Tokio task schedules its destruction; do not spawn a replacement
    // until the old task has dropped its kill-on-drop child and both pipes.
    lifetime: Arc<AsyncMutex<()>>,
    // Never held across I/O. Summary and shutdown don't queue behind a tool call.
    worker: Mutex<Option<Worker>>,
}
struct Worker {
    tx: mpsc::Sender<Job>,
    count: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// Only constructed while holding the per-server serial lock. Dropping the caller
// mid-exchange must drop the session too: the call may already have taken effect.
struct InFlight<'a>(Option<&'a Slot>);
impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.0 {
            slot.worker.lock().unwrap().take();
        }
    }
}

enum Op {
    List,
    Call(String, Value),
}
struct Job {
    op: Op,
    reply: oneshot::Sender<Result<Value>>,
}

impl Hub {
    pub fn new(cfg: Arc<Config>) -> Self {
        let slots = cfg
            .mcp_servers
            .keys()
            .map(|s| (s.clone(), Slot::default()))
            .collect();
        Self {
            cfg,
            slots,
            closed: AtomicBool::new(false),
            budget: BUDGET,
        }
    }

    pub async fn list(&self, server: &str) -> Result<Vec<Value>> {
        match self.run(server, Op::List).await? {
            Value::Array(tools) => Ok(tools),
            _ => unreachable!("list always produces an array"),
        }
    }
    pub async fn call(&self, server: &str, tool: &str, args: Value) -> Result<Value> {
        ensure!(args.is_object(), "tool arguments must be an object");
        self.run(server, Op::Call(tool.to_owned(), args)).await
    }
    async fn run(&self, server: &str, op: Op) -> Result<Value> {
        let slot = self.slots.get(server).context("unknown MCP server")?;
        let budget = self.cfg.mcp_servers[server]
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.budget);
        timeout(budget, async {
            let _serial = slot.serial.lock().await;
            let (reply, result) = oneshot::channel();
            {
                let mut active = slot.worker.lock().unwrap();
                ensure!(!self.closed.load(SeqCst), "MCP hub shut down");
                if active.as_ref().is_none_or(|w| w.tx.is_closed()) {
                    let (tx, rx) = mpsc::channel(1);
                    let count = Arc::new(AtomicUsize::new(UNKNOWN));
                    let task = tokio::spawn(serve(
                        self.cfg.clone(),
                        server.to_owned(),
                        slot.lifetime.clone(),
                        rx,
                        count.clone(),
                        budget,
                    ));
                    *active = Some(Worker { tx, count, task });
                }
                active
                    .as_ref()
                    .unwrap()
                    .tx
                    .try_send(Job { op, reply })
                    .map_err(|_| anyhow::anyhow!("MCP session unavailable"))?;
            }
            let mut flight = InFlight(Some(slot));
            let response = result.await.context("MCP session closed")?;
            flight.0 = None;
            response
        })
        .await
        .context("MCP request timed out")?
    }
    pub async fn summary(&self) -> Value {
        Value::Array(
            self.slots
                .iter()
                .map(|(name, slot)| {
                    let active = slot.worker.lock().unwrap();
                    let count = active
                        .as_ref()
                        .filter(|w| !w.tx.is_closed())
                        .map(|w| w.count.load(SeqCst))
                        .filter(|n| *n != UNKNOWN);
                    json!({"name":name,"trust":self.cfg.mcp_servers[name].trust,"tool_count":count})
                })
                .collect(),
        )
    }
    pub async fn shutdown(&self) {
        self.closed.store(true, SeqCst);
        let workers: Vec<_> = self
            .slots
            .values()
            .filter_map(|s| {
                let w = s.worker.lock().unwrap().take()?;
                w.task.abort();
                Some(w)
            })
            .collect();
        let _ = timeout(self.budget, async {
            for mut w in workers {
                let _ = (&mut w.task).await;
            }
        })
        .await;
    }
}

async fn serve(
    cfg: Arc<Config>,
    server: String,
    lifetime: Arc<AsyncMutex<()>>,
    mut jobs: mpsc::Receiver<Job>,
    count: Arc<AtomicUsize>,
    budget: Duration,
) {
    let Some(mut job) = jobs.recv().await else {
        return;
    };
    let _lifetime = lifetime.lock().await;
    let mut wire = match Wire::spawn(&cfg.mcp_servers[&server], &cfg.workspace.root) {
        Ok(wire) => wire,
        Err(e) => {
            jobs.close();
            let _ = job.reply.send(Err(e));
            return;
        }
    };
    let mut ready = false;
    loop {
        let exchange = async {
            if !ready {
                wire.initialize(&count).await?;
                ready = true;
            }
            wire.execute(job.op, &count).await
        };
        let result = timeout(budget, exchange)
            .await
            .context("MCP request timed out")
            .and_then(|r| r);
        // A well-formed RPC error completes an exchange; transport, handshake,
        // and validation failures instead retire the session before waking caller.
        let fatal = result
            .as_ref()
            .is_err_and(|e| !ready || !e.is::<RpcError>());
        if fatal {
            jobs.close();
        }
        let _ = job.reply.send(result);
        if fatal {
            return;
        }
        job = loop {
            tokio::select! {
                job = jobs.recv() => match job { Some(job) => break job, None => return },
                // fill_buf consumes nothing if the job branch wins. An idle peer can
                // stay silent forever; once a frame starts, reading/replying is timed.
                bytes = wire.output.fill_buf() => {
                    if !matches!(bytes, Ok(b) if !b.is_empty()) { return; }
                    let idle = async {
                        let (msg, _) = wire.read().await?;
                        ensure!(wire.sideband(&msg, &count).await?, "unsolicited MCP response");
                        Ok::<_, anyhow::Error>(())
                    };
                    if !matches!(timeout(BUDGET, idle).await, Ok(Ok(()))) { return; }
                }
            }
        };
    }
}

#[derive(Debug, thiserror::Error)]
#[error("MCP error {0}: {1}")]
struct RpcError(i64, String);

struct Wire {
    _child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    id: u64,
}

// Limit serialization as well as reads (an oversized argument must not require
// an equally large scratch allocation before we discover it exceeds the limit).
#[derive(Default)]
struct Frame(Vec<u8>);
impl Write for Frame {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > FRAME - self.0.len() {
            return Err(io::Error::other("MCP frame too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Wire {
    fn spawn(upstream: &Upstream, cwd: &Path) -> Result<Self> {
        let mut cmd = Command::new(&upstream.command);
        // Do not pass gateway tokens/API keys to every configured tool server.
        cmd.env_clear();
        for key in [
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "LANG",
            "TMPDIR",
            "TEMP",
            "TMP",
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
        ] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        let mut child = cmd
            .args(&upstream.args)
            .current_dir(cwd)
            .envs(&upstream.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("spawning MCP server")?;
        Ok(Self {
            input: child.stdin.take().context("missing MCP stdin")?,
            output: BufReader::new(child.stdout.take().context("missing MCP stdout")?),
            _child: child,
            id: 0,
        })
    }
    async fn write(&mut self, msg: &Value) -> Result<()> {
        let mut frame = Frame::default();
        serde_json::to_writer(&mut frame, msg)?;
        frame.0.push(b'\n');
        self.input.write_all(&frame.0).await?;
        self.input.flush().await?;
        Ok(())
    }
    async fn read(&mut self) -> Result<(Value, usize)> {
        let mut frame = Vec::new();
        loop {
            let buf = self.output.fill_buf().await?;
            ensure!(!buf.is_empty(), "MCP stdout closed before frame");
            let end = buf.iter().position(|b| *b == b'\n');
            let n = end.unwrap_or(buf.len());
            ensure!(n <= FRAME - frame.len(), "MCP frame too large");
            frame.extend_from_slice(&buf[..n]);
            self.output.consume(n + usize::from(end.is_some()));
            if end.is_some() {
                break;
            }
        }
        let msg: Value = serde_json::from_slice(&frame).context("invalid MCP JSON")?;
        ensure!(
            msg.get("jsonrpc").and_then(Value::as_str) == Some("2.0"),
            "invalid JSON-RPC version"
        );
        Ok((msg, frame.len()))
    }
    async fn sideband(&mut self, msg: &Value, count: &AtomicUsize) -> Result<bool> {
        let Some(method) = msg.get("method") else {
            return Ok(false);
        };
        let method = method.as_str().context("invalid MCP method")?;
        ensure!(
            msg.get("result").is_none() && msg.get("error").is_none(),
            "invalid MCP request"
        );
        if let Some(id) = msg.get("id") {
            ensure!(
                id.is_string() || id.is_i64() || id.is_u64(),
                "invalid MCP request id"
            );
            let reply = if method == "ping" {
                json!({"jsonrpc":"2.0","id":id,"result":{}})
            } else {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}})
            };
            self.write(&reply).await?;
        } else if method == "notifications/tools/list_changed" {
            count.store(UNKNOWN, SeqCst);
        }
        Ok(true)
    }
    async fn request(
        &mut self,
        method: &str,
        params: Value,
        count: &AtomicUsize,
    ) -> Result<(Value, usize)> {
        self.id = self.id.checked_add(1).context("MCP id exhausted")?;
        let mut request = json!({"jsonrpc":"2.0","method":method,"id":self.id});
        request["params"] = params;
        self.write(&request).await?;
        loop {
            let (mut msg, size) = self.read().await?;
            if self.sideband(&msg, count).await? {
                continue;
            }
            ensure!(
                msg["id"].as_u64() == Some(self.id),
                "unexpected MCP response id"
            );
            match (msg.get("error"), msg.get("result")) {
                (None, Some(result)) if result.is_object() => {
                    return Ok((msg["result"].take(), size));
                }
                (Some(e), None) => {
                    return Err(RpcError(
                        e["code"].as_i64().context("invalid MCP error code")?,
                        e["message"]
                            .as_str()
                            .context("invalid MCP error message")?
                            .into(),
                    )
                    .into());
                }
                _ => bail!("invalid MCP response"),
            }
        }
    }
    async fn initialize(&mut self, count: &AtomicUsize) -> Result<()> {
        let (result, _) = self
            .request(
                "initialize",
                json!({"protocolVersion":VERSIONS[0],"capabilities":{},
            "clientInfo":{"name":env!("CARGO_PKG_NAME"),"version":env!("CARGO_PKG_VERSION")}}),
                count,
            )
            .await?;
        ensure!(
            result["protocolVersion"]
                .as_str()
                .is_some_and(|v| VERSIONS.contains(&v)),
            "unsupported MCP protocol version"
        );
        self.write(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await
    }
    async fn execute(&mut self, op: Op, count: &AtomicUsize) -> Result<Value> {
        match op {
            Op::Call(tool, args) => {
                let mut params = json!({});
                params["name"] = Value::String(tool);
                params["arguments"] = args;
                let (result, _) = self.request("tools/call", params, count).await?;
                ensure!(result["content"].is_array(), "missing MCP tool content");
                Ok(result)
            }
            Op::List => {
                let mut tools = Vec::new();
                let mut bytes = 0;
                let mut params = json!({});
                for _ in 0..MAX_PAGES {
                    let (mut page, size) = self.request("tools/list", params, count).await?;
                    bytes += size;
                    ensure!(bytes <= LIST_BYTES, "MCP tool list too large");
                    let entries = page["tools"]
                        .as_array_mut()
                        .context("missing MCP tool list")?;
                    ensure!(
                        entries.len() <= MAX_TOOLS - tools.len(),
                        "too many MCP tools"
                    );
                    for entry in entries {
                        ensure!(
                            entry["name"].as_str().is_some_and(|n| !n.is_empty())
                                && entry["inputSchema"].is_object(),
                            "invalid MCP tool definition"
                        );
                        let mut tool = json!({});
                        for key in ["name", "inputSchema"] {
                            tool[key] = entry[key].take();
                        }
                        if let Some(desc) = entry.get_mut("description") {
                            ensure!(desc.is_string(), "invalid MCP tool description");
                            tool["description"] = desc.take();
                        }
                        tools.push(tool);
                    }
                    match page.get("nextCursor") {
                        None | Some(Value::Null) => {
                            count.store(tools.len(), SeqCst);
                            return Ok(Value::Array(tools));
                        }
                        Some(Value::String(cursor)) => params = json!({"cursor":cursor}),
                        Some(_) => bail!("invalid MCP list cursor"),
                    }
                }
                bail!("too many MCP tool pages")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Trust;
    use std::{fs, path::PathBuf};
    use tokio::time::sleep;

    // A standalone std-only Rust executable: no libtest banners on stdout,
    // shell quoting, platform-specific signals, or scripting runtime needed.
    const MOCK: &str = r###"
use std::{env, fs::{File, OpenOptions}, io::{self, BufRead, Write}, thread, time::Duration};
fn event(s: &str) {
    writeln!(OpenOptions::new().append(true).create(true).open("events").unwrap(), "{s}").unwrap();
}
fn recv(lines: &mut impl Iterator<Item=io::Result<String>>) -> String {
    lines.next().unwrap().unwrap()
}
fn id(line: &str) -> &str {
    line.split_once("\"id\":").unwrap().1.split(|c: char| !c.is_ascii_digit()).next().unwrap()
}
fn reply(id: &str, body: &str) {
    println!(r#"{{"jsonrpc":"2.0","id":{id},"result":{body}}}"#);
}
fn main() {
    assert_eq!(env::var("MOCK_ENV").as_deref(), Ok("configured"));
    let lock = File::create("alive").unwrap();
    lock.try_lock().unwrap();
    event("spawn");
    let mut lines = io::stdin().lock().lines();
    let init = recv(&mut lines);
    assert!(init.contains(r#""method":"initialize""#) && init.contains("clientInfo") && init.contains("protocolVersion"));
    let version = if std::path::Path::new("bad-version").exists() { "unknown" } else { "2024-11-05" };
    reply(id(&init), &format!(r#"{{"protocolVersion":"{version}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"mock","version":"1"}}}}"#));
    let initialized = recv(&mut lines);
    assert!(initialized.contains("notifications/initialized") && !initialized.contains("\"id\""));
    while let Some(line) = lines.next() {
        let line = line.unwrap();
        let id = id(&line);
        if line.contains("tools/list") {
            if line.contains(r#""cursor":"page2""#) {
                reply(id, r#"{"tools":[{"name":"other","inputSchema":{"type":"object"}}]}"#);
            } else {
                println!(r#"{{"jsonrpc":"2.0","id":"server-ping","method":"ping"}}"#);
                let pong = recv(&mut lines);
                assert!(pong.contains("server-ping") && pong.contains(r#""result":{}"#));
                println!(r#"{{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage"}}"#);
                let err = recv(&mut lines);
                assert!(err.contains("-32601") && err.contains(r#""id":7"#));
                reply(id, r#"{"tools":[{"name":"echo","description":"repeat","inputSchema":{"type":"object"},"annotations":{},"_meta":{"private":true}}],"nextCursor":"page2"}"#);
            }
        } else {
            assert!(line.contains("tools/call"));
            if line.contains(r#""name":"hang""#) {
                event("hang"); thread::sleep(Duration::from_secs(60));
            } else if line.contains(r#""name":"slow""#) {
                thread::sleep(Duration::from_millis(300));
                reply(id, r#"{"content":[{"type":"text","text":"slow-ok"}],"isError":false}"#);
            } else if line.contains(r#""name":"bad-id""#) {
                reply("99999", r#"{"content":[]}"#);
            } else if line.contains(r#""name":"oversize""#) {
                io::stdout().write_all(&vec![b'x'; 1024*1024+1]).unwrap();
                io::stdout().flush().unwrap(); thread::sleep(Duration::from_secs(60));
            } else {
                // Echo the fixture's single JSON string argument without decoding it.
                let text = line.split_once(r#""text":"#).unwrap().1.split_once('}').unwrap().0;
                reply(id, &format!(r#"{{"content":[{{"type":"text","text":{text}}}],"isError":false}}"#));
                println!(r#"{{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}}"#);
                println!(r#"{{"jsonrpc":"2.0","method":"ping","id":"idle"}}"#);
                assert!(recv(&mut lines).contains(r#""id":"idle""#));
                event("idle-pong");
            }
        }
    }
}
"###;

    struct Fixture(PathBuf);
    impl Fixture {
        async fn new() -> (Self, Hub) {
            let dir = std::env::temp_dir().join(format!("mcp-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&dir).unwrap();
            let fixture = Self(dir);
            let dir = &fixture.0;
            fs::write(dir.join("mock.rs"), MOCK).unwrap();
            let exe = dir.join(format!("mock{}", std::env::consts::EXE_SUFFIX));
            let build = Command::new("rustc")
                .current_dir(dir)
                .arg("mock.rs")
                .arg("-o")
                .arg(&exe)
                .kill_on_drop(true)
                .output();
            let output = timeout(Duration::from_secs(60), build)
                .await
                .unwrap()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut cfg = Config::default();
            cfg.workspace.root = dir.clone();
            cfg.mcp_servers.insert(
                "mock".into(),
                Upstream {
                    command: exe.to_str().unwrap().into(),
                    args: vec![],
                    trust: Trust::Ask,
                    timeout_ms: None,
                    env: [("MOCK_ENV".into(), "configured".into())].into(),
                },
            );
            (fixture, Hub::new(Arc::new(cfg)))
        }
        fn events(&self) -> String {
            fs::read_to_string(self.0.join("events")).unwrap_or_default()
        }
        async fn until(&self, condition: impl Fn() -> bool) {
            timeout(Duration::from_secs(5), async {
                while !condition() {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("fixture condition timed out");
        }
        async fn exited(&self) {
            // The OS releases this exclusive file lock on direct-child exit.
            self.until(|| {
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(self.0.join("alive"))
                    .is_ok_and(|f| f.try_lock().is_ok())
            })
            .await;
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn handshake_pagination_reuse_and_shutdown() {
        let (f, hub) = Fixture::new().await;
        assert_eq!(
            hub.summary().await,
            json!([{"name":"mock","trust":"ask","tool_count":null}])
        );
        assert!(hub.list("unknown").await.is_err());
        assert!(f.events().is_empty());
        assert_eq!(
            Value::Array(hub.list("mock").await.unwrap()),
            json!([
                {"name":"echo","description":"repeat","inputSchema":{"type":"object"}},
                {"name":"other","inputSchema":{"type":"object"}}
            ])
        );
        assert_eq!(hub.summary().await[0]["tool_count"], 2);
        let text = "two\nlines";
        assert_eq!(
            hub.call("mock", "echo", json!({"text":text}))
                .await
                .unwrap(),
            json!({"content":[{"type":"text","text":text}],"isError":false})
        );
        f.until(|| f.events().contains("idle-pong")).await;
        assert_eq!(
            f.events().lines().collect::<Vec<_>>(),
            ["spawn", "idle-pong"]
        );
        assert!(hub.summary().await[0]["tool_count"].is_null());
        hub.shutdown().await;
        f.exited().await;
        assert!(hub.list("mock").await.is_err());
    }

    #[tokio::test]
    async fn timeout_cancel_and_poisoned_sessions_are_not_replayed() {
        let (f, mut hub) = Fixture::new().await;
        fs::write(f.0.join("bad-version"), "").unwrap();
        assert!(
            hub.list("mock")
                .await
                .unwrap_err()
                .to_string()
                .contains("unsupported MCP protocol")
        );
        f.exited().await;
        fs::remove_file(f.0.join("bad-version")).unwrap();
        for (name, error) in [("bad-id", "response id"), ("oversize", "frame too large")] {
            let err = hub.call("mock", name, json!({})).await.unwrap_err();
            assert!(err.to_string().contains(error), "{err:#}");
            f.exited().await;
        }
        hub.list("mock").await.unwrap();
        hub.budget = Duration::from_millis(500);
        assert!(
            hub.call("mock", "hang", json!({}))
                .await
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
        f.exited().await;
        assert!(hub.summary().await[0]["tool_count"].is_null());
        hub.budget = BUDGET;
        let hub = Arc::new(hub);
        let h = hub.clone();
        let task = tokio::spawn(async move { h.call("mock", "hang", json!({})).await });
        f.until(|| f.events().lines().filter(|s| *s == "hang").count() == 2)
            .await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        f.exited().await;
        assert_eq!(hub.list("mock").await.unwrap().len(), 2);
        assert_eq!(f.events().lines().filter(|s| *s == "spawn").count(), 6);
        assert_eq!(f.events().lines().filter(|s| *s == "hang").count(), 2);
        hub.shutdown().await;
        f.exited().await;
    }

    #[tokio::test]
    async fn per_server_timeout_override_outlives_default_budget() {
        let (f, default_hub) = Fixture::new().await;
        let exe = f.0.join(format!("mock{}", std::env::consts::EXE_SUFFIX));
        let mut cfg = Config::default();
        cfg.workspace.root = f.0.clone();
        cfg.mcp_servers.insert(
            "slow_srv".into(),
            Upstream {
                command: exe.to_str().unwrap().into(),
                args: vec![],
                trust: Trust::Ask,
                timeout_ms: Some(5000),
                env: [("MOCK_ENV".into(), "configured".into())].into(),
            },
        );
        let mut slow_hub = Hub::new(Arc::new(cfg));
        slow_hub.list("slow_srv").await.unwrap();
        slow_hub.budget = Duration::from_millis(120);
        let ok = slow_hub.call("slow_srv", "slow", json!({})).await.unwrap();
        assert_eq!(ok["content"][0]["text"], "slow-ok");
        slow_hub.shutdown().await;
        f.exited().await;

        let mut default_hub = default_hub;
        default_hub.list("mock").await.unwrap();
        default_hub.budget = Duration::from_millis(120);
        let err = default_hub.call("mock", "slow", json!({})).await.unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
        f.exited().await;
        default_hub.shutdown().await;
    }
}
