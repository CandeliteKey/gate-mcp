# gate-mcp

[English](README.md) | 日本語

ワークスペース内のファイル読み書き、シェルコマンド実行、およびローカルの `stdio` MCP サーバー呼び出しを 1 本のエンドポイントに束ねるセルフホスト型 MCP ゲートウェイです。**認証（誰がリクエストできるか）** と **承認ポリシー（ホスト上で何を実行してよいか）** を分離して設計しています。

## ローカル起動

最新の stable Rust ツールチェーンを用意し、対話的なターミナルからリポジトリルートで実行します。[config.example.toml](config.example.toml) は `127.0.0.1:3000` にバインドし、シェルコマンドは毎回手動承認、クラウド判定・トンネル・上流 MCP サーバーはすべて無効の安全側設定になっています（設定ファイルのコピーは不要です）。

まずセッション用のランダムな Bearer トークンを生成して起動します。

**Windows (PowerShell)**

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$env:GATE_MCP_TOKEN = [Convert]::ToBase64String($bytes)
cargo run --release --locked -- --config config.example.toml
```

**Unix (OpenSSL が使える POSIX シェル)**

```sh
GATE_MCP_TOKEN=$(openssl rand -hex 32) && export GATE_MCP_TOKEN &&
  cargo run --release --locked -- --config config.example.toml
```

静的トークンの代わりに、シークレットマネージャー等から強力な `GATE_MCP_OWNER_PASSWORD` を渡して同じコマンドで起動することもできます。オーナーパスワードはブラウザ上の OAuth 認可画面用であり、**Bearer トークンとしては使えません**（オーナーパスワード未設定時は静的トークンが OAuth パスワードを兼ねます）。トークン認証に対応したローカル MCP クライアントからは `Authorization: Bearer <token>` を付けて呼び出せます。設定ファイルと同じディレクトリに `.env` がある場合は、`GATE_MCP_OWNER_PASSWORD`・`GATE_MCP_TOKEN`・`GEMINI_API_KEY` および上流サーバーの `${NAME}` 展開用変数を自動で読み込みます（シェル環境変数が優先され、プロセス環境自体は書き換えないため `run_shell` の子プロセスには引き継がれません）。認証情報は URL・シェル履歴・リポジトリに残さないでください。

起動すると `MCP endpoint: http://127.0.0.1:3000/mcp` と表示されて待機状態になります。ローカル承認プロンプトを受け取るため、このターミナルは開いたままにしてください（終了は `Ctrl+C`）。永続的な設定を使う場合は `config.example.toml` を `config.toml` にコピーし、`cargo run --release --locked` で起動します。

## クライアントの接続

### ローカル接続の確認

別ターミナルから `GET http://127.0.0.1:3000/health` にアクセスして疎通確認できます（`Invoke-RestMethod http://127.0.0.1:3000/health` または `curl -fsS http://127.0.0.1:3000/health`）。認証不要で `{"status":"ok"}` を返します（OAuth や上流サーバーの検証は行いません）。

MCP クライアントの接続先は `http://127.0.0.1:3000/mcp` です。トランスポートはステートレスな Streamable HTTP（認証付き JSON-RPC POST に対して JSON レスポンスを返す方式）で、MCP セッション ID や常時接続の SSE ストリームは使用しません。

### Web 版 Gemini などのリモート MCP クライアントから接続する

リモート MCP に対応する Web 版 Gemini 等から繋ぐには、ループバックではなく外部から到達可能な HTTPS エンドポイントが必要です。

1. ゲートウェイ自体はループバック（`127.0.0.1`）で待ち受け、TLS リバースプロキシから MCP・OAuth・ディスカバリの各ルートを転送します。`server.public_url` には外部の **オリジン**（例：`https://gateway.example.org`、末尾に `/mcp` は付けない）を設定してください。MCP と OAuth は issuer と `Host` ヘッダー（デフォルト以外のポート番号も含む）を照合するため、プロキシ側で元の `Host` を保持する必要があります（`X-Forwarded-Host` では代替できません）。MCP リクエストに `Origin` が含まれる場合も一致が必要です。
2. クライアント側のリモート MCP 設定（カスタムアプリ等）に `https://gateway.example.org/mcp` を入力し、OAuth 認証を選択します。対応クライアントは `/.well-known/oauth-protected-resource` と `/.well-known/oauth-authorization-server` を自動検出し、Dynamic Client Registration（`/register`）と PKCE（`S256` 推奨）付きの認可コードフローで接続します。事前共有の Client Secret は不要です。
3. `/authorize` 画面でゲートウェイのオリジンと要求元クライアントを確認したうえでオーナーパスワードを入力します。その後クライアントが `/token` で認可コードとベリファイアを交換します。なお、クライアントの OAuth 認可は接続許可のみであり、その後の各ツール実行を自動承認するものではありません。

### オプションの公開トンネル

リバースプロキシを自前で運用する代わりに、`[tunnel]` で `provider = "cloudflare"` または `"tailscale"` を有効化できます。対象プロバイダーの CLI を `PATH` に通しておいてください。

- **Cloudflare Quick Tunnel**：`cloudflared tunnel --url http://127.0.0.1:3000` を起動します。再起動ごとに公開 URL が変わる場合があるため、その際はクライアント側の登録 URL を更新して再認可してください。
- **Tailscale Funnel**：`tailscale funnel http://127.0.0.1:3000` を起動します。サインイン済みノードかつ HTTPS / Funnel が有効で tailnet ポリシー上許可されている必要があります。フォアグラウンドで HTTPS **443** 番ポートを要求するため（`server.port` はローカル側ポートのみ変更）、443 番に既存のプライベート Serve 設定があると競合することがあります。起動に失敗する場合は `tailscale status` と `tailscale funnel status`（どちらも読み取り専用）で状態を確認してください。なお `public_url` を手設定しても Funnel 自体の失敗は解消しません。

トンネルはゲートウェイが子プロセスとしてフォアグラウンド管理するため、別途手動で二重起動しないでください。表示された HTTPS オリジンが issuer になり、クライアントには末尾に `/mcp` を付けた URL を登録します。

### OAuth 状態の保存先

デフォルトでは `dirs::data_local_dir()/gate-mcp/<issuer-hash>/state.json` に保存されます（`--state-dir DIR` でベースディレクトリを変更可能）。このディレクトリはワークスペースやバージョン管理の外に置き、ゲートウェイ実行ユーザーのみがアクセスできるよう保護してください。Unix では状態ファイルとロックファイルのパーミッションが `0600` である必要があり、Windows ではディレクトリの継承 ACL を自分で制限してください。複数の起動インスタンス間で状態ストアを共有しないでください。

## 公開ツールと承認ポリシー

正確な JSON スキーマは `tools/list` で取得できます。`tools/call` は以下の引数オブジェクトを受け取り、未定義のトップレベル引数は拒否します。

| ツール | 必須引数 | オプション引数 |
| --- | --- | --- |
| `read` | `path`: string | `offset`: 開始行（1 始まり、デフォルト `1`）、`limit`: 行数（デフォルト `fs.default_read_lines`） |
| `write` | `path`, `content`: string | `createDirs`: boolean（デフォルト `true`、不足している親ディレクトリを作成） |
| `edit` | `path`, `oldText`, `newText`: string | `replaceAll`: boolean（デフォルト `false`、一意一致ではなく全件置換） |
| `run_shell` | `command`: string | `shell`: 設定済みインタプリタ名、`cwd`: 作業ディレクトリ、`env`: 文字列マップ、`timeoutMs`: 整数（1〜600000） |
| `list_mcp_tools` | なし | `server`: string（省略時は子プロセスを起動せず一覧のみ返却。指定時はそのサーバーの信頼ポリシー下でツール一覧を取得） |
| `call_mcp` | `server`, `tool`: string | `arguments`: object（デフォルト `{}`） |

### 信頼レベル（`trust`）

`fs.read_trust`、`fs.write_trust`、`fs.edit_trust`、`shell.trust`、および各上流サーバーの `trust` を個別に設定できます。

- **`ask`**：すべての実行前にローカル端末での手動承認を要求します。`stdin` / `stderr` の両方が TTY である必要があり、`y`（大文字小文字不問）のみ許可されます。TTY がない場合は拒否されます。デフォルトでは手動承認プロンプト表示時にターミナルのベル（ASCII BEL）を鳴らします（無効化する場合は `[approval] bell = false` を指定）。
- **`decision`**：オプションの Gemini Decision API に破壊的操作・データ持ち出し・ワークスペース外アクセスのリスク評価を問い合わせます。全項目が設定されたリスク上限と信頼度下限を満たした場合のみ自動通過し、マスク発生・高リスク判定・API 障害時はローカル端末の承認へフォールバックします。
- **`auto`**：判定やプロンプトを挟まず実行します（ただし機密ファイルパスやシェル側の強制承認条件に該当した場合は手動承認になります）。未レビューのコードや上流サーバーに対して `auto` を使わないでください（ビルドやテスト実行でも任意のプロジェクトコードが動作し得ます）。

### シェルコマンドの追加ガード

`run_shell` では、大文字小文字を区別しない `force_ask_patterns` の部分一致と空でない `env` 上書きが含まれる場合、**`auto` や `decision` であっても常に手動承認**になります。複雑な構文（パイプ、クォート、`/`、`..` 等）は `auto` や `allow_prefixes` による静的オートパスには使われず、`auto` / `ask` では手動承認、`decision` では Decision API の評価へ回されます。`decision` 設定時は、余分なオプション風引数のない単純なコマンドが `allow_prefixes` に単語単位で一致する場合（例：`git status`）に限りクラウド判定をスキップできます。

### Gemini Decision API の利用について

クラウド判定は Web 版 Gemini クライアントとの接続とは独立しています。有効化する場合は `[decision_api] enabled = true` とし、プロセス環境変数に `GEMINI_API_KEY` を設定したうえで、対象操作の `trust` を `"decision"` にします。判定時にはワークスペースパス・コマンド・ツール引数などのリクエスト内容が Google に送信され、API 利用料が発生する場合があります。シークレットのマスク処理はベストエフォートのため、ローカル外に出せないデータには `decision` を無効のまま運用してください。

## ネイティブファイルツール

パスはゲートウェイの実行ディレクトリではなく `workspace.root` を基準に解決されます。`workspace.allow_outside_workspace = true` でない限り、ルート外へのアクセスは拒否されます。存在しないファイルへの `write` ではパスに `..` を含められません。

- **`read`**：`path`、`total_lines`、`offset`、`returned_lines`、`truncated`、`content` を返します。`offset` は 1 以上、`limit` は `1..=max_read_lines` にクランプされます。バイト上限（`max_read_bytes`）はファイル全体ではなく**返却コンテンツ量**に適用され、長い 1 行でも UTF-8 の文字境界で切り詰められます。残り行がある場合やバイト上限に達した場合は `truncated: true` になります。不正な UTF-8 や先頭 8 KiB 内の NUL バイトはエラーになります。
- **`write`**：ファイルを新規作成または全文上書きします。親ディレクトリを自動作成したくない場合は `createDirs: false` を指定します。`path`、`created`、`bytes_written`、`lines_written` を返します。
- **`edit`**：空でないリテラル文字列 `oldText` を `newText` に置換します。LF / CRLF の両改行コードに対応しています。一致なし、または `replaceAll: false` で複数箇所一致した場合はエラーとなり、承認プロンプト前に中断されます。成功時は `path`、`replacements`、`bytes_written` を返します。

### `[fs]` デフォルト設定と機密パス保護

`config.toml` で `[fs]` を省略した場合のデフォルトは `read_trust = "auto"`、`write_trust = "decision"`、`edit_trust = "decision"`、`max_read_bytes = 262144`（256 KiB）、`default_read_lines = 200`、`max_read_lines = 2000` です（クラウド判定が無効な場合は書き込み系もすべて端末承認になります）。

`sensitive_path_patterns` はファイル名とワークスペース相対パスの両方をワイルドカード `*` で照合します（Windows では大文字小文字を区別しません）。デフォルトのパターンは次の通りです。

- `.env` / `.env.*`
- `*.pem` / `*.key` / `*.p12`
- `id_rsa*` / `id_ed25519*`
- `*credentials*` / `state.json`

該当ファイルに対する操作は、**`auto` や `decision` であっても強制的に `[SENSITIVE PATH]` 付きのローカル手動承認**になり、クラウド判定には送信されません（TTY がない場合は拒否）。なお判定はファイル名ベースであり中身は検査しないため、トークンを含む `config.toml` 等はパターンに追加するかワークスペース外に置いてください。

`write` では書き込み内容の要約プレビュー、`edit` では行番号付きの前後抜粋が承認プロンプトやクラウド判定に渡されます（約 4 KiB で上限）。プレビュー内容すらクラウド判定に送りたくない場合は `decision` ではなく `ask` を使用してください。

## シェルと上流 MCP プロセス

`workspace.root` は設定ファイルからの相対パスとして解決されます。`run_shell` で指定した `cwd` は原則その配下に収まる必要がありますが、これは**開始ディレクトリの検証**であり、コマンド内部からのアクセス先までサンドボックス制限するものではありません。

実行シェルは `shell.program`（絶対パスまたは `PATH` 上の名前）と固定引数 `shell.args` で指定でき、コマンド文字列が末尾引数として渡されます。未指定時は環境変数 `SHELL`、それがなければ `pwsh` / `powershell` / `bash` / `sh` の順に見つかったものを使用します（デフォルト引数は `["-c"]`）。PowerShell を固定する場合は `program = "pwsh"`、`args = ["-NoProfile", "-NonInteractive", "-Command"]`、Bash を固定する場合は `program = "bash"`、`args = ["-c"]` を指定してください。

> **注意：サンドボックスやプロセスツリー終了はありません。**
> 子シェルには `GATE_MCP_OWNER_PASSWORD`・`GATE_MCP_TOKEN`・`GEMINI_API_KEY` を除くホスト環境変数が引き継がれます。また、タイムアウトやキャンセル時に終了されるのは直接の子プロセスのみで、孫プロセスが残る場合があります。標準出力・標準エラーはそれぞれ 16 MiB が上限です（超過時は `truncated` が立ちます）。必要に応じて最小権限アカウントや OS レベルの隔離を併用してください。

上流のローカル `stdio` MCP サーバーを追加する場合は、[config.example.toml](config.example.toml) のコメントアウトされた `[mcp_servers.catalog]` 例を参考に、レビュー済み・インストール済みの実行ファイルを登録します。`env` の値には設定読み込み時の 1 パス展開で `${NAME}` が使えます（未定義変数はエラー）。上流サーバーには限られたホスト環境変数と設定済みの `env` のみが渡されますが、ゲートウェイ実行ユーザーの権限で動作する点に変わりはないため、必要最小限の認証情報のみを渡してください。
