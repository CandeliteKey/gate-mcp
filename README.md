# gate-mcp

A self-hosted MCP gateway for running shell commands and calling local stdio MCP servers. Authentication controls who may make requests; a separate approval policy controls what runs on the host.

## Local start

Use a current stable Rust toolchain and run from the repository root in an interactive terminal. [config.example.toml](config.example.toml) binds `127.0.0.1:3000`, asks before every shell command, and enables no cloud decisions, tunnels, or upstreams. No config copy is needed. Generate a random bearer token for this shell session:

**Windows (PowerShell)**

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$env:GATE_MCP_TOKEN = [Convert]::ToBase64String($bytes)
cargo run --release --locked -- --config config.example.toml
```

**Unix (POSIX shell with OpenSSL)**

```sh
GATE_MCP_TOKEN=$(openssl rand -hex 32) && export GATE_MCP_TOKEN &&
  cargo run --release --locked -- --config config.example.toml
```

Alternatively, supply a strong `GATE_MCP_OWNER_PASSWORD` through your secret manager and run the same Cargo command without setting a static token. The owner password is for browser OAuth approval, **not** a bearer token. If no separate owner password is set, the static token doubles as the OAuth password. A token-capable local MCP client can instead send `Authorization: Bearer <token>` on each request. Keep credentials out of URLs, shell history, and the repository.

On startup the gateway prints `MCP endpoint: http://127.0.0.1:3000/mcp` and stays running. Leave that terminal open for approval prompts; press Ctrl+C to stop it. For a persistent configuration, copy `config.example.toml` to `config.toml` and run `cargo run --release --locked`.

## Connecting a client

For a running local server, check `GET http://127.0.0.1:3000/health` from a second terminal (`Invoke-RestMethod http://127.0.0.1:3000/health` or `curl -fsS http://127.0.0.1:3000/health`). This unauthenticated endpoint returns `{"status":"ok"}`; it does not test OAuth or upstreams. Point the MCP client at `http://127.0.0.1:3000/mcp`. The transport is stateless Streamable HTTP: authenticated JSON-RPC POSTs with JSON responses, no MCP session ID and no persistent SSE stream.

For a Web Gemini client that supports remote MCP, use a publicly reachable HTTPS endpoint, not your browser's loopback address:

1. Keep the listener on loopback. At your TLS reverse proxy, forward the MCP, OAuth and discovery routes. Set `server.public_url` to the external **origin**, e.g. `https://gateway.example.org` (no `/mcp`). Preserve the original `Host` including any non-default port: MCP and OAuth check it against the issuer. `X-Forwarded-Host` is not a substitute. An MCP `Origin`, if sent, must also match.
2. In the client's remote MCP connection settings, enter `https://gateway.example.org/mcp` and select OAuth. A compatible public client discovers `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`, then uses dynamic client registration (`/register`) and authorization code with PKCE (prefer `S256`). No pre-shared client secret is needed.
3. Verify the gateway origin and requested client before entering the owner password on `/authorize`. The client exchanges the code and verifier at `/token`. Authorizing the client does not approve subsequent tool calls.

**Optional public tunnels.** Instead of operating a reverse proxy, opt in with `[tunnel] provider = "cloudflare"` or `"tailscale"`. Install the selected provider CLI on `PATH`. Cloudflare Quick Tunnel uses `cloudflared tunnel --url http://127.0.0.1:3000`; Tailscale uses `tailscale funnel http://127.0.0.1:3000` and requires a signed-in node with HTTPS and Funnel enabled and permitted by tailnet policy. These are foreground processes; do not start a duplicate if the gateway manages the child. Use the announced HTTPS origin for the issuer and append `/mcp` for the client. A quick tunnel URL can change on restart: update the client URL and authorize again for the new issuer. A tunnel makes the gateway public and relies on the provider; an announced URL is not proof of reachability. No live Gemini or tunnel interoperability is assumed here.

If Tailscale exits without announcing an origin, run `tailscale status` and `tailscale funnel status` (both read-only). The helper requests foreground HTTPS on **443**; `server.port` changes only the local backend. An existing private Serve configuration on 443 may conflict. Leave it intact and use another node, a different tunnel provider, or a separately managed HTTPS endpoint. Setting `public_url` does not fix a failing Funnel process.

**OAuth state.** The server's default state layout is `dirs::data_local_dir()/gate-mcp/<issuer-hash>/state.json`; `--state-dir DIR` selects a different base (`DIR/<issuer-hash>/state.json`) instead. Keep that directory private to the gateway account, outside the workspace and version control. On Unix the state and lock files must be mode `0600`; on Windows restrict the directory's inherited ACL yourself. Do not share the store between running instances.

## Tools and approval

Use `tools/list` for the JSON schemas. `tools/call` accepts the following argument objects; unknown top-level tool arguments are rejected.

| Tool | Required | Optional |
| --- | --- | --- |
| `run_shell` | `command`: string | `shell`: configured interpreter name; `cwd`: directory; `env`: string-to-string object; `timeoutMs`: integer, 1–600000 |
| `list_mcp_tools` | None | `server`: string. Omit for a summary without starting children; name one to list its tools under its trust policy. |
| `call_mcp` | `server`, `tool`: strings | `arguments`: object (defaults to `{}`) |

Set `shell.trust` and each upstream's `trust` independently:

- `ask` requires a local prompt for every execution. Both stdin and stderr must be terminals; only `y` (case-insensitive) approves. Without a TTY the request is denied.
- `decision` asks the optional Gemini Decision API to assess destruction, data disclosure and workspace escape. All scores must meet the configured risk and confidence thresholds to pass; redacted, risky or unavailable decisions go to the local prompt.
- `auto` passes without a decision or prompt, subject to the shell overrides below. Never use automatic trust for unreviewed code or upstreams: even a build or test can execute arbitrary project code.

For shell commands, case-insensitive `force_ask_patterns` substrings, nonempty `env` overrides, and complex syntax (such as pipes, quoting or `..`) **always ask**, even under `auto`. Otherwise `ask` still prompts. Under `decision`, simple commands matching a whole-word `allow_prefixes` entry (e.g. `git status`) with no extra option-like arguments can skip the cloud check. A static prefix is not a guarantee about program behavior.

Cloud decisions are independent of connecting a Web Gemini client. To opt in, set `[decision_api] enabled = true`, supply `GEMINI_API_KEY` in the process environment, and choose `decision` for the operations to assess. Request details, including workspace paths, commands or tool arguments, may then be sent to Google and incur usage charges. Secret redaction is best effort; keep decisions disabled for data that must stay local.

## Shell and upstream processes

`workspace.root` is resolved relative to the config file. Requested shell working directories must resolve inside that root unless explicitly allowed outside. This checks the **starting directory**, not what the command can access. The owner selects `shell.program` (absolute path or name on the host `PATH`) and fixed `shell.args`; the command text is one final argument. Without a program, selection uses `SHELL` if set, otherwise the first available of `pwsh`, `powershell`, `bash`, `sh`. Default args are `["-c"]`. To pin PowerShell use `program = "pwsh"` with `args = ["-NoProfile", "-NonInteractive", "-Command"]`; for Bash use `program = "bash"` with `args = ["-c"]`.

**There is no sandbox or process-tree kill.** Shells inherit host environment variables except `GATE_MCP_OWNER_PASSWORD`, `GATE_MCP_TOKEN`, and `GEMINI_API_KEY`. Other secrets in the environment or on disk may still be accessible. Timeouts and cancellation target only the direct child; descendants may survive. Each output stream is capped at 16 MiB, with truncation reported. Run under a least-privileged account and use OS isolation when needed.

For an upstream, adapt the commented `[mcp_servers.catalog]` example in [config.example.toml](config.example.toml) to a reviewed, installed stdio executable. Its `env` values support one-pass `${NAME}` interpolation from the gateway environment at config load; a missing variable is an error. Unlike shell commands, upstreams start with a limited set of host variables plus their configured `env`. Pass only credentials that server needs. This is not isolation: upstreams still run with the gateway account's permissions. Never commit keys, tokens, passwords, private config, or OAuth state.
