pub mod config;
pub mod decision;
pub mod fs_tools;
pub mod gate;
pub mod mcp_hub;
pub mod mcp_server;
pub mod oauth;
pub mod shell;
pub mod tunnel;

use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    Router,
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
    response::IntoResponse,
};
use clap::Parser;
use std::{
    future::{Future, IntoFuture},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};

#[derive(Parser)]
#[command(version, about = "Self-hosted MCP gateway")]
struct Cli {
    #[arg(long, default_value = "config.toml")]
    config: PathBuf,
    /// Private parent directory for issuer-specific OAuth state.
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = Arc::new(config::Config::load(&cli.config)?);
    ensure!(
        cfg.server.owner_password.is_some() || cfg.server.static_token.is_some(),
        "set GATE_MCP_OWNER_PASSWORD or GATE_MCP_TOKEN before starting the gateway"
    );
    let base = cli
        .state_dir
        .or_else(|| dirs::data_local_dir().map(|p| p.join("gate-mcp")))
        .context("cannot locate user data directory; specify --state-dir")?;
    std::fs::create_dir_all(&base).context("creating OAuth state directory")?;
    let listener = TcpListener::bind((cfg.server.host.as_str(), cfg.server.port))
        .await
        .with_context(|| format!("binding {}:{}", cfg.server.host, cfg.server.port))?;
    let addr = listener.local_addr()?;
    let local_url = format!("http://{addr}");
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut tunnel = tokio::select! {
        result = tunnel::start(cfg.tunnel.provider, &local_url, cfg.server.public_url.is_none()) => result?,
        stopped = &mut ctrl_c => return stopped.context("waiting for Ctrl+C"),
    };
    let result = async {
        let issuer = cfg.server.public_url.as_deref().or_else(|| tunnel.as_ref().and_then(tunnel::Tunnel::public_url)).unwrap_or(&local_url);
        let auth = Arc::new(oauth::OAuth::open(&cfg.server, issuer, &base)?);
        let hub = Arc::new(mcp_hub::Hub::new(cfg.clone()));
        let app = mcp_server::router(cfg, auth.clone(), Arc::new(gate::Gate::new()?), hub.clone())
            .merge(oauth::router(auth.clone()));
        eprintln!("MCP endpoint: {}/mcp", auth.issuer());
        let stop = async {
            tokio::select! {
                signal = ctrl_c => signal.context("waiting for Ctrl+C"),
                status = async {match tunnel.as_mut() { Some(t) => t.wait().await, None => std::future::pending().await }} => Err(anyhow!("tunnel provider stopped: {}", status?)),
            }
        };
        let result = serve(listener, app, stop).await;
        hub.shutdown().await;
        result
    }.await;
    if let Some(t) = &mut tunnel {
        t.stop().await?;
    }
    result
}

async fn serve(
    listener: TcpListener,
    app: Router,
    stop: impl Future<Output = Result<()>>,
) -> Result<()> {
    let (tx, rx) = watch::channel(false);
    let mut drain = rx.clone();
    // Drop in-flight handlers (including pending terminal approvals and child
    // waits) on shutdown. Otherwise Axum's graceful drain can wait forever.
    let app = app.layer(middleware::from_fn(move |req: Request, next: Next| {
        let mut rx = rx.clone();
        async move {tokio::select! {
            biased;
            _ = rx.wait_for(|stopped| *stopped) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            response = next.run(req) => response,
        }}
    }));
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = drain.wait_for(|stopped| *stopped).await;
        })
        .into_future();
    tokio::pin!(server);
    let result = tokio::select! {
        done = &mut server => return done.context("serving MCP gateway"),
        signal = stop => signal,
    };
    tx.send_replace(true);
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .context("timed out draining HTTP connections")??;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::sync::Notify;
    #[tokio::test]
    async fn shutdown_does_not_wait_for_pending_approval() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/", listener.local_addr()?);
        let entered = Arc::new(Notify::new());
        let started = entered.clone();
        let app = Router::new().route(
            "/",
            get(move || async move {
                started.notify_one();
                std::future::pending::<StatusCode>().await
            }),
        );
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve(listener, app, async {
            rx.await?;
            Ok(())
        }));
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()?;
        let request = tokio::spawn(async move { client.get(url).send().await });
        tokio::time::timeout(Duration::from_secs(5), entered.notified()).await?;
        tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(6), server).await???;
        assert_eq!(request.await??.status(), StatusCode::SERVICE_UNAVAILABLE);
        Ok(())
    }
}
