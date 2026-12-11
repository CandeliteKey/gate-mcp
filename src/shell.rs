//! Portable shell execution. Only the direct child is owned by the gateway;
//! its descendants can outlive a timeout or cancellation. This is not a sandbox.

use crate::config::ShellConfig;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::{Instant, timeout_at},
};

pub const CAPTURE_LIMIT: usize = 16 * 1024 * 1024;
const REAP_GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub struct Shell {
    executable: PathBuf,
    args: Vec<String>,
}
impl Shell {
    pub fn executable(&self) -> &Path {
        &self.executable
    }
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

fn resolve(program: &Path) -> Option<PathBuf> {
    if program.is_absolute() {
        return program.is_file().then(|| program.to_owned());
    }
    if !matches!(program.components().next(), Some(Component::Normal(name)) if name == program.as_os_str())
    {
        return None;
    }
    // Resolve against the gateway's PATH, never a relative entry, request cwd or env.
    let mut filename = program.as_os_str().to_owned();
    if program.extension().is_none() {
        filename.push(env::consts::EXE_SUFFIX);
    }
    env::split_paths(&env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&filename))
        .find(|path| path.is_file())
}

/// The caller retains this interpreter across approval and execution. An optional
/// request name can identify it but cannot substitute a different executable.
pub fn select_shell(config: &ShellConfig, requested: Option<&str>) -> Result<Shell> {
    let host_shell = env::var_os("SHELL")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let executable = match config.program.as_deref().or(host_shell.as_deref()) {
        Some(p) => resolve(p).context("configured shell or host SHELL not found")?,
        None => ["pwsh", "powershell", "bash", "sh"]
            .iter()
            .find_map(|s| resolve(Path::new(s)))
            .context("no shell found; configure shell.program and shell.args")?,
    };
    if let Some(name) = requested {
        let name = OsStr::new(name);
        ensure!(
            executable.as_os_str() == name
                || executable.file_name() == Some(name)
                || executable.file_stem() == Some(name),
            "requested shell is not the configured interpreter"
        );
    }
    Ok(Shell {
        executable,
        args: config.args.clone(),
    })
}

#[derive(Debug, Serialize)]
pub struct RunOutput {
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub truncated: bool,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    truncated: bool,
    eof: bool,
}
impl Capture {
    async fn drain(&mut self, mut reader: impl AsyncRead + Unpin) -> std::io::Result<()> {
        let mut buf = [0; 8192];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                self.eof = true;
                return Ok(());
            }
            let keep = n.min(CAPTURE_LIMIT - self.bytes.len());
            self.bytes.extend_from_slice(&buf[..keep]);
            self.truncated |= keep < n;
        }
    }
    fn finish(self) -> (String, bool) {
        let mut text = match String::from_utf8(self.bytes) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        };
        // Replacement characters can expand malformed input beyond the wire text limit.
        let cut = text.len() > CAPTURE_LIMIT;
        if cut {
            let mut end = CAPTURE_LIMIT;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        (text, self.truncated || cut || !self.eof)
    }
}

/// Execute approved command text in an already-resolved workspace directory.
/// The deadline covers *both* process exit and EOF on both output streams.
pub async fn run(
    cwd: &Path,
    timeout: Duration,
    command: &str,
    shell: &Shell,
    overrides: &BTreeMap<String, String>,
) -> Result<RunOutput> {
    ensure!(cwd.is_absolute(), "expected canonical absolute cwd");
    let started = Instant::now();
    let deadline = started.checked_add(timeout).context("timeout too large")?;
    let mut child = Command::new(shell.executable())
        .args(shell.args())
        .arg(command)
        .current_dir(cwd)
        .env_remove("GATE_MCP_OWNER_PASSWORD")
        .env_remove("GATE_MCP_TOKEN")
        .env_remove("GEMINI_API_KEY")
        .envs(overrides)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| {
            format!(
                "starting {} in {}",
                shell.executable().display(),
                cwd.display()
            )
        })?;
    let stdout = child.stdout.take().context("missing stdout pipe")?;
    let stderr = child.stderr.take().context("missing stderr pipe")?;
    let (mut out, mut err) = (Capture::default(), Capture::default());
    let completed = timeout_at(deadline, async {
        tokio::try_join!(child.wait(), out.drain(stdout), err.drain(stderr))
    })
    .await;
    let (status, timed_out) = match completed {
        Ok(result) => (
            Some(result.context("waiting for shell and output")?.0),
            false,
        ),
        Err(_) => {
            // The shell may already have exited while a descendant held a pipe open.
            // The cancelled drain futures have closed our read ends. Never await descendant EOF here.
            let status = match child.try_wait().context("polling shell")? {
                Some(status) => Some(status),
                None => {
                    child
                        .start_kill()
                        .context("terminating direct shell process")?;
                    tokio::time::timeout(REAP_GRACE, child.wait())
                        .await
                        .ok()
                        .transpose()
                        .context("reaping shell")?
                }
            };
            (status, true)
        }
    };
    let (stdout, stdout_truncated) = out.finish();
    let (stderr, stderr_truncated) = err.finish();
    Ok(RunOutput {
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        truncated: stdout_truncated || stderr_truncated,
        duration_ms: started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        exit_code: status.and_then(|s| s.code()),
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpStream,
    };
    const FIXTURE: &str = "shell::tests::fixture";
    fn fixture_shell() -> Shell {
        Shell {
            executable: env::current_exe().unwrap(),
            args: ["--ignored", "--nocapture", "--exact"]
                .map(String::from)
                .into(),
        }
    }
    #[test]
    #[ignore = "subprocess fixture invoked by shell tests"]
    fn fixture() {
        match env::var("GATE_FIXTURE").as_deref() {
            Ok("capture") => {
                println!("{}", env::var("GATE_VALUE").unwrap());
                let mut err = std::io::stderr().lock();
                let chunk = [b'x'; 8192];
                for _ in 0..=CAPTURE_LIMIT / chunk.len() {
                    err.write_all(&chunk).unwrap();
                }
                std::process::exit(7);
            }
            Ok("parent") => {
                let _child = std::process::Command::new(env::current_exe().unwrap())
                    .args(["--ignored", "--nocapture", "--exact", FIXTURE])
                    .env("GATE_FIXTURE", "pipe_holder")
                    .spawn()
                    .unwrap();
                std::process::exit(23);
            }
            Ok("direct" | "pipe_holder") => {
                let mut socket = TcpStream::connect(env::var("GATE_ADDR").unwrap()).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let _ = socket.read(&mut [0]);
            }
            _ => (),
        }
    }
    #[test]
    fn request_cannot_replace_configured_program() {
        let cfg = ShellConfig {
            program: Some(env::current_exe().unwrap()),
            ..ShellConfig::default()
        };
        assert!(select_shell(&cfg, None).unwrap().executable().is_absolute());
        assert!(select_shell(&cfg, Some("../untrusted")).is_err());
    }
    #[tokio::test]
    async fn default_interpreter_runs_command_text() {
        let shell = select_shell(&ShellConfig::default(), None).unwrap();
        let output = run(
            &env::current_dir().unwrap(),
            Duration::from_secs(10),
            "echo gateway-smoke-test",
            &shell,
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(output.stdout.trim(), "gateway-smoke-test");
    }
    #[tokio::test]
    async fn independent_capture_limits_and_nonzero_exit() {
        let vars = BTreeMap::from([
            ("GATE_FIXTURE".into(), "capture".into()),
            ("GATE_VALUE".into(), "two words".into()),
        ]);
        let result = run(
            &env::current_dir().unwrap(),
            Duration::from_secs(15),
            FIXTURE,
            &fixture_shell(),
            &vars,
        )
        .await
        .unwrap();
        assert_eq!(result.exit_code, Some(7));
        assert!(!result.timed_out);
        assert!(result.stdout.contains("two words") && !result.stdout_truncated);
        assert!(result.truncated && result.stderr_truncated);
        assert_eq!(result.stderr.len(), CAPTURE_LIMIT);
    }
    async fn pending_fixture(
        mode: &str,
        deadline: Duration,
    ) -> (
        tokio::net::TcpStream,
        tokio::task::JoinHandle<Result<RunOutput>>,
    ) {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let vars = BTreeMap::from([
            ("GATE_FIXTURE".into(), mode.into()),
            (
                "GATE_ADDR".into(),
                listener.local_addr().unwrap().to_string(),
            ),
        ]);
        let task = tokio::spawn(async move {
            run(
                &env::current_dir().unwrap(),
                deadline,
                FIXTURE,
                &fixture_shell(),
                &vars,
            )
            .await
        });
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        (socket, task)
    }
    #[tokio::test]
    async fn timeout_does_not_wait_for_descendant_pipe() {
        let (socket, task) = pending_fixture("parent", Duration::from_secs(2)).await;
        let result = tokio::time::timeout(Duration::from_secs(4), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(result.timed_out && result.truncated);
        assert_eq!(result.exit_code, Some(23));
        drop(socket); // release the surviving fixture
    }
    async fn assert_closed(mut socket: tokio::net::TcpStream) {
        match tokio::time::timeout(Duration::from_secs(3), socket.read(&mut [0]))
            .await
            .unwrap()
        {
            Ok(0) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            other => panic!("direct child left connection open: {other:?}"),
        }
    }
    #[tokio::test]
    async fn timeout_terminates_direct_child() {
        let (socket, task) = pending_fixture("direct", Duration::from_secs(2)).await;
        assert!(task.await.unwrap().unwrap().timed_out);
        assert_closed(socket).await;
    }
    #[tokio::test]
    async fn cancellation_terminates_direct_child() {
        let (socket, task) = pending_fixture("direct", Duration::from_secs(30)).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_closed(socket).await;
    }
}
