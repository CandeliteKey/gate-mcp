//! Single-owner, public-client OAuth server. No cookies, proxy headers, or dynamic issuer discovery.
use anyhow::{Context, Result, ensure};
use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;

const CODE_TTL: u64 = 600;
const DAY: u64 = 86400;
const REFRESH_TTL: u64 = 30 * DAY;
const CLIENT_LIMIT: usize = 256;
const GRANT_LIMIT: usize = 1024;
const MAX_FILE: u64 = 16 << 20;

type Shared = Arc<OAuth>;
type Web<T> = Result<T, Fault>;
#[derive(Debug)]
struct Fault(StatusCode, &'static str);
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}
fn bad(reason: &'static str) -> Fault {
    Fault(StatusCode::BAD_REQUEST, reason)
}
fn busy() -> Fault {
    Fault(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable")
}
fn unavailable() -> Fault {
    Fault(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs()
}
fn secret() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
// Compare fixed-size digests without a mismatch-dependent exit or variable-length prefix comparison.
fn equal(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |d, (x, y)| d | std::hint::black_box(x ^ y))
            == 0
}

fn safe_url(s: &str) -> Option<Url> {
    if s.len() > 2048 || !s.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let (scheme, rest) = s.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains(['@', '%']) {
        return None;
    }
    let u = Url::parse(s).ok()?;
    if u.fragment().is_some()
        || !u
            .host_str()?
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:[]".contains(&b))
    {
        return None;
    }
    match scheme {
        "https" => Some(u),
        "http" => {
            // Parse the original literal, not WHATWG's normalized IPv4 shorthand or numeric host.
            let host = if let Some(v6) = authority.strip_prefix('[') {
                v6.split_once(']')?.0
            } else {
                authority.split(':').next()?
            };
            host.parse::<IpAddr>().ok()?.is_loopback().then_some(u)
        }
        _ => None,
    }
}
fn origin(s: &str) -> Result<String> {
    let u = safe_url(s).context("invalid OAuth issuer")?;
    let rest = s.split_once("://").unwrap().1;
    ensure!(
        !rest.trim_end_matches('/').contains('/') && !rest.ends_with("//") && u.query().is_none(),
        "issuer must be an origin"
    );
    Ok(u.origin().ascii_serialization())
}
fn redirect_ok(s: &str) -> bool {
    safe_url(s).is_some_and(|u| {
        !u.query_pairs()
            .any(|(k, _)| matches!(k.as_ref(), "code" | "state" | "error" | "iss"))
    })
}
fn verifier(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
fn challenge_ok(method: &str, value: &str) -> bool {
    match method {
        "plain" => verifier(value),
        "S256" => value.len() == 43 && URL_SAFE_NO_PAD.decode(value).is_ok_and(|v| v.len() == 32),
        _ => false,
    }
}
fn challenge(method: &str, v: &str) -> String {
    if method == "S256" {
        URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()))
    } else {
        v.into()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Client {
    redirects: Vec<String>,
    refresh: bool,
    created: u64,
    until: u64,
}
#[derive(Clone, Serialize, Deserialize)]
struct Code {
    client: String,
    redirect: String,
    method: String,
    proof_hash: String,
    scope: String,
    until: u64,
}
#[derive(Clone, Serialize, Deserialize)]
struct Grant {
    client: String,
    scope: String,
    until: u64,
}
// The resource is implicit in every record: this entire store has exactly one issuer and resource.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Db {
    version: u8,
    issuer: String,
    clients: BTreeMap<String, Client>,
    codes: BTreeMap<String, Code>,
    access: BTreeMap<String, Grant>,
    refresh: BTreeMap<String, Grant>,
}
impl Db {
    fn prune(&mut self, t: u64) {
        self.codes.retain(|_, v| v.until > t);
        self.access.retain(|_, v| v.until > t);
        self.refresh.retain(|_, v| v.until > t);
        self.clients.retain(|_, v| v.until > t);
    }
    fn check(&self, issuer: &str) -> Result<()> {
        ensure!(
            self.version == 1 && self.issuer == issuer,
            "OAuth store version or issuer mismatch"
        );
        let digest = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        ensure!(
            self.clients.len() <= CLIENT_LIMIT
                && [self.codes.len(), self.access.len(), self.refresh.len()]
                    .into_iter()
                    .all(|n| n <= GRANT_LIMIT),
            "OAuth store exceeds quotas"
        );
        ensure!(
            self.clients
                .values()
                .all(|c| (1..=8).contains(&c.redirects.len())
                    && c.redirects.iter().all(|u| redirect_ok(u))),
            "invalid stored client"
        );
        ensure!(
            self.codes.iter().all(|(k, c)| digest(k)
                && digest(&c.proof_hash)
                && matches!(c.method.as_str(), "plain" | "S256")
                && scope_ok(&c.scope)
                && self
                    .clients
                    .get(&c.client)
                    .is_some_and(|v| v.redirects.contains(&c.redirect))),
            "invalid stored code"
        );
        ensure!(
            self.access
                .iter()
                .chain(&self.refresh)
                .all(|(k, g)| digest(k)
                    && self.clients.contains_key(&g.client)
                    && scope_ok(&g.scope)),
            "invalid stored grant"
        );
        Ok(())
    }
}
fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}
fn private_file(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(m.is_file(), "OAuth store requires a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            m.permissions().mode() & 0o777 == 0o600,
            "OAuth file must be mode 0600"
        );
    }
    Ok(())
}
fn save(path: &Path, data: &Db) -> Result<()> {
    let bytes = serde_json::to_vec(data)?;
    ensure!(bytes.len() as u64 <= MAX_FILE, "OAuth file too large");
    let tmp = path.with_file_name(format!(".oauth-{}.tmp", secret()));
    let mut f = options().create_new(true).open(&tmp)?;
    let result = (|| -> Result<()> {
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub struct OAuth {
    issuer: String,
    resource: String,
    path: PathBuf,
    db: Arc<RwLock<Option<Db>>>,
    _lock: File,
    owner: Option<String>,
    static_token: Option<String>,
    ttl: u64,
    failures: std::sync::Mutex<(u64, u32)>,
}
impl OAuth {
    /// `path` is a state filename, or an existing base directory for issuer-keyed state files.
    /// Keep its parent directory private to the gateway account. An issuer mismatch is never reset.
    pub fn open(server: &crate::config::Server, issuer: &str, path: &Path) -> Result<Self> {
        let issuer = origin(issuer)?;
        let owner = server
            .owner_password
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(server
                .static_token
                .as_deref()
                .filter(|s| !s.trim().is_empty()))
            .map(hash);
        let static_token = server
            .static_token
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(hash);
        ensure!(
            owner.is_some() || static_token.is_some(),
            "configure an owner password or static token"
        );
        ensure!(server.access_token_ttl_secs > 0, "invalid access token TTL");
        let path = if path.is_dir() {
            path.join(hash(&issuer)).join("state.json")
        } else {
            path.to_owned()
        };
        fs::create_dir_all(path.parent().context("invalid state path")?)?;
        let lock_path = path.with_file_name({
            let mut n = path.file_name().context("invalid state path")?.to_owned();
            n.push(".lock");
            n
        });
        let lock = options().create(true).truncate(false).open(&lock_path)?;
        private_file(&lock_path)?;
        lock.try_lock().context("cannot lock OAuth state")?;
        let db = match fs::symlink_metadata(&path) {
            Ok(_) => {
                private_file(&path)?;
                let mut bytes = Vec::new();
                File::open(&path)?
                    .take(MAX_FILE + 1)
                    .read_to_end(&mut bytes)?;
                ensure!(bytes.len() as u64 <= MAX_FILE, "OAuth file too large");
                let db: Db = serde_json::from_slice(&bytes)
                    .map_err(|_| anyhow::anyhow!("invalid OAuth state file"))?;
                db.check(&issuer)?;
                db
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let db = Db {
                    version: 1,
                    issuer: issuer.clone(),
                    clients: BTreeMap::new(),
                    codes: BTreeMap::new(),
                    access: BTreeMap::new(),
                    refresh: BTreeMap::new(),
                };
                save(&path, &db)?;
                db
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            resource: format!("{issuer}/mcp"),
            issuer,
            path,
            db: Arc::new(RwLock::new(Some(db))),
            _lock: lock,
            owner,
            static_token,
            ttl: server.access_token_ttl_secs,
            failures: std::sync::Mutex::new((0, 0)),
        })
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub async fn is_authorized(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let Some((scheme, token)) = values
            .next()
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.split_once(' '))
        else {
            return false;
        };
        if values.next().is_some()
            || !scheme.eq_ignore_ascii_case("bearer")
            || token.is_empty()
            || token.bytes().any(|b| b.is_ascii_whitespace())
        {
            return false;
        }
        let key = hash(token);
        let db = self.db.read().await;
        db.as_ref().is_some_and(|db| {
            self.static_token.as_ref().is_some_and(|v| equal(v, &key))
                || (self.owner.is_some() && db.access.get(&key).is_some_and(|g| g.until > now()))
        })
    }
    pub fn unauthorized(&self) -> Response {
        (
            StatusCode::UNAUTHORIZED,
            [
                (
                    header::WWW_AUTHENTICATE,
                    format!(
                        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
                        self.issuer
                    ),
                ),
                (header::CACHE_CONTROL, "no-store".into()),
            ],
        )
            .into_response()
    }
    fn enabled(&self) -> Web<()> {
        self.owner
            .as_ref()
            .map(|_| ())
            .ok_or(Fault(StatusCode::FORBIDDEN, "access_denied"))
    }
    fn resource_ok(&self, resource: Option<&str>) -> bool {
        resource.is_none_or(|r| r == self.resource)
    }
    fn password(&self, input: &str) -> Web<()> {
        self.enabled()?;
        let mut failures = self.failures.lock().map_err(|_| unavailable())?;
        let t = now();
        if t >= failures.0 {
            *failures = (t + 60, 0);
        }
        if failures.1 >= 20 {
            return Err(busy());
        }
        if !equal(self.owner.as_ref().unwrap(), &hash(input)) {
            failures.1 += 1;
            return Err(Fault(StatusCode::FORBIDDEN, "access_denied"));
        }
        Ok(())
    }
    // Only publish a transaction (and return its plaintext credentials) after durable file write + rename.
    async fn update<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut Db, u64) -> Web<T> + Send + 'static,
    ) -> Web<T> {
        let a = self.clone();
        let mut slot = a.db.clone().write_owned().await;
        tokio::task::spawn_blocking(move || {
            let db = slot.as_mut().ok_or_else(unavailable)?;
            let t = now();
            db.prune(t);
            // Each operation validates before changing any live grant.
            let out = f(db, t)?;
            if save(&a.path, db).is_err() {
                *slot = None;
                return Err(unavailable());
            }
            Ok(out)
        })
        .await
        .map_err(|_| unavailable())?
    }
}

pub fn router(auth: Arc<OAuth>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(resource_metadata),
        )
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/register", post(register))
        .route("/authorize", get(login).post(approve))
        .route("/token", post(token))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .layer(middleware::from_fn_with_state(auth.clone(), secure_headers))
        .with_state(auth)
}
async fn secure_headers(State(a): State<Shared>, req: Request, next: Next) -> Response {
    let (scheme, _) = a.issuer.split_once("://").unwrap();
    let matches = |authority: &str| {
        !authority.contains(['/', '?', '#'])
            && origin(&format!("{scheme}://{authority}")).is_ok_and(|s| s == a.issuer)
    };
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = hosts.next();
    let authority = req.uri().authority();
    let trusted = (host.is_some() || authority.is_some())
        && hosts.next().is_none()
        && host.is_none_or(|h| h.to_str().is_ok_and(matches))
        && authority.is_none_or(|h| matches(h.as_str()));
    let mut r = if trusted {
        next.run(req).await
    } else {
        Fault(StatusCode::FORBIDDEN, "access_denied").into_response()
    };
    let h = r.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            // form-action 'self' can also block the successful redirect to a native client.
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    r
}
async fn resource_metadata(State(a): State<Shared>) -> Json<Value> {
    Json(
        json!({"resource":a.resource,"authorization_servers":[a.issuer],"bearer_methods_supported":["header"],"scopes_supported":["mcp"]}),
    )
}
async fn metadata(State(a): State<Shared>) -> Json<Value> {
    let i = &a.issuer;
    Json(
        json!({"issuer":i,"authorization_endpoint":format!("{i}/authorize"),"registration_endpoint":format!("{i}/register"),"token_endpoint":format!("{i}/token"),"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256","plain"],"scopes_supported":["mcp","offline_access"],"response_modes_supported":["query"]}),
    )
}
#[derive(Deserialize)]
struct Registration {
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
}
async fn register(State(a): State<Shared>, Json(r): Json<Registration>) -> Web<Response> {
    a.enabled()?;
    if !(1..=8).contains(&r.redirect_uris.len()) || !r.redirect_uris.iter().all(|s| redirect_ok(s))
    {
        return Err(bad("invalid_redirect_uri"));
    }
    let grants = r
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".into()]);
    if r.token_endpoint_auth_method
        .as_deref()
        .is_some_and(|v| v != "none")
        || r.response_types.is_some_and(|v| v != ["code"])
        || !grants.iter().any(|g| g == "authorization_code")
        || grants
            .iter()
            .any(|g| !matches!(g.as_str(), "authorization_code" | "refresh_token"))
    {
        return Err(bad("invalid_client_metadata"));
    }
    a.update(move |db, t| {
        if db.clients.len() >= CLIENT_LIMIT
            || db
                .clients
                .values()
                .filter(|c| c.created > t.saturating_sub(3600))
                .count()
                >= 32
        {
            return Err(busy());
        }
        let id = secret();
        let response = json!({
            "client_id": id, "client_id_issued_at": t, "redirect_uris": r.redirect_uris,
            "grant_types": grants, "response_types": ["code"], "token_endpoint_auth_method": "none"
        });
        db.clients.insert(
            id,
            Client {
                redirects: r.redirect_uris,
                refresh: grants.iter().any(|v| v == "refresh_token"),
                created: t,
                until: t + DAY,
            },
        );
        Ok((StatusCode::CREATED, Json(response)).into_response())
    })
    .await
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Authorization {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    code_challenge: String,
    code_challenge_method: Option<String>,
    resource: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    response_mode: Option<String>,
}
fn scope_ok(s: &str) -> bool {
    s.len() <= 64
        && s.split(' ').any(|v| v == "mcp")
        && s.split(' ').all(|v| matches!(v, "mcp" | "offline_access"))
}
impl Authorization {
    fn method(&self) -> &str {
        self.code_challenge_method.as_deref().unwrap_or("plain")
    }
    fn scope(&self) -> &str {
        self.scope.as_deref().unwrap_or("mcp")
    }
    fn registered(&self, db: &Db, t: u64) -> Web<()> {
        if !db
            .clients
            .get(&self.client_id)
            .is_some_and(|c| c.until > t && c.redirects.contains(&self.redirect_uri))
        {
            return Err(bad("invalid_request"));
        }
        Ok(())
    }
    fn validate(&self, a: &OAuth) -> Web<()> {
        if self.response_type != "code" {
            return Err(bad("unsupported_response_type"));
        }
        if !a.resource_ok(self.resource.as_deref()) {
            return Err(bad("invalid_target"));
        }
        if !scope_ok(self.scope()) {
            return Err(bad("invalid_scope"));
        }
        if !challenge_ok(self.method(), &self.code_challenge)
            || self.state.as_ref().is_some_and(|s| s.len() > 2048)
            || self.response_mode.as_deref().is_some_and(|m| m != "query")
        {
            return Err(bad("invalid_request"));
        }
        Ok(())
    }
    fn callback(&self, key: &str, value: &str) -> Response {
        let mut u = Url::parse(&self.redirect_uri).expect("registered redirect");
        u.query_pairs_mut().append_pair(key, value);
        if let Some(s) = &self.state {
            u.query_pairs_mut().append_pair("state", s);
        }
        (StatusCode::SEE_OTHER, [(header::LOCATION, u.as_str())]).into_response()
    }
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
async fn login(State(a): State<Shared>, Query(q): Query<Authorization>) -> Web<Response> {
    a.enabled()?;
    q.registered(a.db.read().await.as_ref().ok_or_else(unavailable)?, now())?;
    if let Err(e) = q.validate(&a) {
        return Ok(q.callback("error", e.1));
    }
    let mut html = format!(
        "<!doctype html><meta charset=utf-8><title>Authorize MCP client</title><h1>Authorize MCP access</h1><p>Allow client <code>{}</code> to access {}? Continue only if you initiated this request. The callback is <code>{}</code>.</p><form method=post action=\"{}/authorize\">",
        escape(&q.client_id),
        escape(&a.resource),
        escape(&q.redirect_uri),
        escape(&a.issuer)
    );
    for (name, value) in [
        ("client_id", Some(q.client_id.as_str())),
        ("redirect_uri", Some(q.redirect_uri.as_str())),
        ("response_type", Some("code")),
        ("code_challenge", Some(q.code_challenge.as_str())),
        ("code_challenge_method", Some(q.method())),
        ("scope", Some(q.scope())),
        ("state", q.state.as_deref()),
        ("resource", q.resource.as_deref()),
    ] {
        if let Some(v) = value {
            html.push_str(&format!(
                "<input type=hidden name=\"{name}\" value=\"{}\">",
                escape(v)
            ));
        }
    }
    html.push_str("<label>Owner password <input required type=password name=password autocomplete=current-password></label><button>Authorize</button></form>");
    Ok(Html(html).into_response())
}
#[derive(Deserialize)]
struct Approval {
    password: String,
    #[serde(flatten)]
    request: Authorization,
}
async fn approve(
    State(a): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Approval>,
) -> Web<Response> {
    // A no-referrer form POST may have an opaque Origin. There is no ambient login cookie.
    if headers
        .get(header::ORIGIN)
        .is_some_and(|v| v.as_bytes() != b"null" && v.as_bytes() != a.issuer.as_bytes())
        || headers
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site")
    {
        return Err(Fault(StatusCode::FORBIDDEN, "access_denied"));
    }
    let q = form.request;
    a.enabled()?;
    q.registered(a.db.read().await.as_ref().ok_or_else(unavailable)?, now())?;
    if let Err(e) = q.validate(&a) {
        return Ok(q.callback("error", e.1));
    }
    a.password(&form.password)?;
    a.update(move |db, t| {
        q.registered(db, t)?;
        if db.codes.len() >= GRANT_LIMIT {
            return Err(busy());
        }
        let code = secret();
        db.codes.insert(
            hash(&code),
            Code {
                client: q.client_id.clone(),
                redirect: q.redirect_uri.clone(),
                proof_hash: hash(&q.code_challenge),
                method: q.method().into(),
                scope: q.scope().into(),
                until: t + CODE_TTL,
            },
        );
        let c = db.clients.get_mut(&q.client_id).unwrap();
        c.until = c.until.max(t + CODE_TTL);
        Ok(q.callback("code", &code))
    })
    .await
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Exchange {
    client_id: String,
    grant_type: String,
    code: String,
    redirect_uri: String,
    code_verifier: String,
    refresh_token: String,
    resource: Option<String>,
    scope: Option<String>,
    client_secret: Option<String>,
}
async fn token(
    State(a): State<Shared>,
    headers: HeaderMap,
    Form(x): Form<Exchange>,
) -> Web<Json<Value>> {
    a.enabled()?;
    if headers.contains_key(header::AUTHORIZATION) || x.client_secret.is_some() {
        return Err(bad("invalid_client"));
    }
    if !a.resource_ok(x.resource.as_deref()) {
        return Err(bad("invalid_target"));
    }
    let ttl = a.ttl;
    a.update(move |db, t| {
        let client = db
            .clients
            .get_mut(&x.client_id)
            .ok_or_else(|| bad("invalid_client"))?;
        let scope = match x.grant_type.as_str() {
            "authorization_code" => {
                let c = db
                    .codes
                    .get(&hash(&x.code))
                    .ok_or_else(|| bad("invalid_grant"))?;
                if c.client != x.client_id
                    || c.redirect != x.redirect_uri
                    || !verifier(&x.code_verifier)
                    || !equal(
                        &hash(&challenge(&c.method, &x.code_verifier)),
                        &c.proof_hash,
                    )
                {
                    return Err(bad("invalid_grant"));
                }
                c.scope.clone()
            }
            "refresh_token" => {
                let r = db
                    .refresh
                    .get(&hash(&x.refresh_token))
                    .ok_or_else(|| bad("invalid_grant"))?;
                if !client.refresh || r.client != x.client_id {
                    return Err(bad("invalid_grant"));
                }
                r.scope.clone()
            }
            _ => return Err(bad("unsupported_grant_type")),
        };
        let scope = match x.scope {
            Some(s)
                if x.grant_type == "refresh_token"
                    && scope_ok(&s)
                    && s.split(' ').all(|v| scope.split(' ').any(|o| o == v)) =>
            {
                s
            }
            Some(_) => return Err(bad("invalid_scope")),
            None => scope,
        };
        if db.access.len() >= GRANT_LIMIT
            || (client.refresh
                && x.grant_type != "refresh_token"
                && db.refresh.len() >= GRANT_LIMIT)
        {
            return Err(busy());
        }
        if x.grant_type == "refresh_token" {
            db.refresh.remove(&hash(&x.refresh_token));
        } else {
            db.codes.remove(&hash(&x.code));
        }
        let access = secret();
        let until = t.saturating_add(ttl);
        client.until = client.until.max(until);
        db.access.insert(
            hash(&access),
            Grant {
                client: x.client_id.clone(),
                scope: scope.clone(),
                until,
            },
        );
        let mut out =
            json!({"access_token":access,"token_type":"Bearer","expires_in":ttl,"scope":scope});
        if client.refresh {
            let refresh = secret();
            client.until = client.until.max(t + REFRESH_TTL);
            db.refresh.insert(
                hash(&refresh),
                Grant {
                    client: x.client_id,
                    scope,
                    until: t + REFRESH_TTL,
                },
            );
            out["refresh_token"] = refresh.into();
        }
        Ok(Json(out))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Server;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("gate-oauth-{}", secret()));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn config() -> Server {
        Server {
            owner_password: Some("owner secret".into()),
            static_token: Some("fixed-token".into()),
            ..Default::default()
        }
    }
    fn bearer(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        h
    }

    #[test]
    fn url_policy_and_pkce_vector() {
        for s in [
            "http://localhost/cb",
            "http://127.1/cb",
            "http://0x7f000001/cb",
            "http://example.org/cb",
            "http://[::]/cb",
            "https://u:p@site/cb",
            "https://@site/cb",
            "https://site/cb#",
            "https://site/cb?%63ode=x",
            "https://site\\@else/cb",
            "https:///site",
        ] {
            assert!(!redirect_ok(s), "{s}");
        }
        for s in [
            "http://127.0.0.42:9000/cb",
            "http://[::1]:9000/cb",
            "https://client.example/cb?key=1",
        ] {
            assert!(redirect_ok(s), "{s}");
        }
        for s in [
            "https://site/.",
            "https://site/?",
            "https://site/a/..",
            "https://site/#",
            "https://site//",
        ] {
            assert!(origin(s).is_err(), "{s}");
        }
        assert_eq!(
            origin("https://EXAMPLE.org:443/").unwrap(),
            "https://example.org"
        );
        let v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let s = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(challenge("S256", v), s);
        assert!(challenge_ok("S256", s));
        assert!(challenge_ok("plain", v));
        assert!(!challenge_ok("S256", &format!("{s}=")));
        assert!(!challenge_ok("plain", ""));
        assert!(!challenge_ok("S512", v));
    }

    #[test]
    fn private_store_is_locked_and_never_reset_on_error() {
        let temp = Temp::new();
        let p = temp.0.join("state.json");
        let cfg = config();
        let issuer = "https://first.example";
        assert!(OAuth::open(&Server::default(), issuer, &p).is_err());
        let first = OAuth::open(&cfg, issuer, &p).unwrap();
        assert!(OAuth::open(&cfg, issuer, &p).is_err());
        drop(first);
        assert!(OAuth::open(&cfg, "https://other.example", &p).is_err());
        assert!(OAuth::open(&cfg, issuer, &p).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(OAuth::open(&cfg, issuer, &p).is_err());
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&p, b"{broken").unwrap();
        assert!(OAuth::open(&cfg, issuer, &p).is_err());
        assert_eq!(fs::read(&p).unwrap(), b"{broken");
        let a = OAuth::open(&cfg, issuer, &temp.0).unwrap();
        let b = OAuth::open(&cfg, "https://other.example", &temp.0).unwrap();
        assert_ne!(a.path, b.path);
    }

    #[tokio::test]
    async fn static_token_owner_fallback_and_failed_persistence() {
        let temp = Temp::new();
        let cfg = Server {
            owner_password: None,
            ..config()
        };
        let a = Arc::new(OAuth::open(&cfg, "https://gw.example", &temp.0).unwrap());
        assert!(a.is_authorized(&bearer("fixed-token")).await);
        assert!(!a.is_authorized(&bearer("wrong-token")).await);
        let mut h = bearer("fixed-token");
        h.append(header::AUTHORIZATION, "Bearer second".parse().unwrap());
        assert!(!a.is_authorized(&h).await);
        assert!(a.password("fixed-token").is_ok());
        assert!(a.password("wrong-token").is_err());
        let r = a.unauthorized();
        assert_eq!(r.status(), 401);
        assert_eq!(
            r.headers()[header::WWW_AUTHENTICATE],
            "Bearer resource_metadata=\"https://gw.example/.well-known/oauth-protected-resource\""
        );
        fs::remove_file(&a.path).unwrap();
        fs::create_dir(&a.path).unwrap();
        assert!(a.update(|_, _| Ok(())).await.is_err());
        assert!(!a.is_authorized(&bearer("fixed-token")).await);
    }

    fn refresh_request(id: &str, token: &str) -> Form<Exchange> {
        Form(Exchange {
            client_id: id.into(),
            grant_type: "refresh_token".into(),
            refresh_token: token.into(),
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn public_client_http_flow_replay_rotation_and_reopen() -> Result<()> {
        let temp = Temp::new();
        let cfg = config();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        let a = Arc::new(OAuth::open(&cfg, &issuer, &temp.0)?);
        let app = router(a.clone());
        let (stop, done) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = done.await;
                })
                .await
        });
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()?;
        let prm: Value = http
            .get(format!("{issuer}/.well-known/oauth-protected-resource/mcp"))
            .header("forwarded", "host=other.example")
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(prm["resource"], format!("{issuer}/mcp"));
        assert_eq!(prm["authorization_servers"][0], issuer);
        let discover = format!("{issuer}/.well-known/oauth-authorization-server");
        assert_eq!(
            http.get(&discover)
                .header("host", "other.example")
                .send()
                .await?
                .status(),
            403
        );
        let as_meta: Value = http.get(discover).send().await?.json().await?;
        let uri = |key: &str| as_meta[key].as_str().unwrap();
        let callback = "http://127.0.0.1:8920/callback?entry=1";
        let registration = json!({"redirect_uris":[callback],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"client_name":"Public MCP client"});
        let r = http
            .post(uri("registration_endpoint"))
            .json(&registration)
            .send()
            .await?;
        assert_eq!(r.status(), 201);
        let client: Value = r.json().await?;
        let id = client["client_id"].as_str().unwrap();
        let verifier = secret();
        let proof = challenge("S256", &verifier);
        let state = "\"'<&> +/=?";
        let mut q = BTreeMap::from([
            ("client_id", id),
            ("redirect_uri", callback),
            ("response_type", "code"),
            ("resource", prm["resource"].as_str().unwrap()),
            ("state", state),
            ("code_challenge", proof.as_str()),
            ("code_challenge_method", "S256"),
        ]);
        let authorize = uri("authorization_endpoint");
        let endpoint = uri("token_endpoint");
        q.insert("redirect_uri", "http://127.0.0.1:8921/callback?entry=1");
        let r = http.get(authorize).query(&q).send().await?;
        assert_eq!(r.status(), 400);
        assert!(!r.headers().contains_key(header::LOCATION));
        q.insert("redirect_uri", callback);
        q.remove("code_challenge");
        let r = http.get(authorize).query(&q).send().await?;
        let location = r.headers()[header::LOCATION].to_str()?;
        assert!(location.contains("error=invalid_request"));
        q.insert("code_challenge", &proof);
        let page = http.get(authorize).query(&q).send().await?;
        assert_eq!(page.headers()["referrer-policy"], "no-referrer");
        assert_eq!(page.headers()["cache-control"], "no-store");
        assert!(page.headers().contains_key("content-security-policy"));
        let html = page.text().await?;
        assert!(html.contains(&escape(state)));
        assert!(!html.contains(state));
        q.insert("password", "wrong");
        assert_eq!(http.post(authorize).form(&q).send().await?.status(), 403);
        q.insert("password", "owner secret");
        let approved = http
            .post(authorize)
            .header("origin", "null")
            .form(&q)
            .send()
            .await?;
        assert_eq!(approved.status(), 303);
        let location = Url::parse(approved.headers()[header::LOCATION].to_str()?)?;
        let returned: BTreeMap<_, _> = location.query_pairs().collect();
        assert_eq!(returned["state"], state);
        assert_eq!(returned["entry"], "1");
        let code = returned["code"].as_ref();
        assert!(!fs::read_to_string(&a.path)?.contains(code));
        let mut exchange = BTreeMap::from([
            ("grant_type", "authorization_code"),
            ("client_id", id),
            ("redirect_uri", callback),
            ("resource", "https://wrong.example/mcp"),
            ("code", code),
            ("code_verifier", verifier.as_str()),
        ]);
        for (key, wrong, right, err) in [
            (
                "resource",
                "https://wrong.example/mcp",
                prm["resource"].as_str().unwrap(),
                "invalid_target",
            ),
            (
                "code_verifier",
                proof.as_str(),
                verifier.as_str(),
                "invalid_grant",
            ),
            (
                "redirect_uri",
                "http://127.0.0.1:8920/other",
                callback,
                "invalid_grant",
            ),
            ("client_id", "unknown", id, "invalid_client"),
        ] {
            exchange.insert(key, wrong);
            let failure: Value = http
                .post(endpoint)
                .form(&exchange)
                .send()
                .await?
                .json()
                .await?;
            assert_eq!(failure["error"], err);
            exchange.insert(key, right);
        }
        let (x, y) = tokio::join!(
            http.post(endpoint).form(&exchange).send(),
            http.post(endpoint).form(&exchange).send()
        );
        let (x, y) = (x?, y?);
        let (ok, replay) = if x.status() == 200 { (x, y) } else { (y, x) };
        assert_eq!(ok.status(), 200);
        assert_eq!(replay.status(), 400);
        let tokens: Value = ok.json().await?;
        let access = tokens["access_token"].as_str().unwrap();
        let refresh = tokens["refresh_token"].as_str().unwrap();
        assert!(a.is_authorized(&bearer(access)).await);
        assert!(!a.is_authorized(&bearer(refresh)).await);
        let disk = fs::read_to_string(&a.path)?;
        for value in [
            access,
            refresh,
            verifier.as_str(),
            "owner secret",
            "fixed-token",
        ] {
            assert!(!disk.contains(value));
        }
        drop(http);
        stop.send(()).unwrap();
        task.await??;
        drop(a);
        let a = Arc::new(OAuth::open(&cfg, &issuer, &temp.0)?);
        assert!(a.is_authorized(&bearer(access)).await);
        let Json(rotated) = token(
            State(a.clone()),
            HeaderMap::new(),
            refresh_request(id, refresh),
        )
        .await
        .unwrap();
        assert_ne!(rotated["refresh_token"], refresh);
        drop(a);
        let a = Arc::new(OAuth::open(&cfg, &issuer, &temp.0)?);
        assert!(
            token(
                State(a.clone()),
                HeaderMap::new(),
                refresh_request(id, refresh)
            )
            .await
            .is_err()
        );
        let key = hash(access);
        a.update(move |db, t| {
            db.access.get_mut(&key).unwrap().until = t;
            Ok(())
        })
        .await
        .unwrap();
        assert!(!a.is_authorized(&bearer(access)).await);
        assert!(
            token(
                State(a),
                HeaderMap::new(),
                refresh_request(id, rotated["refresh_token"].as_str().unwrap())
            )
            .await
            .is_ok()
        );
        Ok(())
    }
}
