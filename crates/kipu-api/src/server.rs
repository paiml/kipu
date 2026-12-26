// SPDX-License-Identifier: Apache-2.0
//! Running the HTTP server: open the state, bind, serve, and stop on Ctrl-C or SIGTERM.

use std::future::Future;

use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};

use crate::config::Config;
use crate::error::ServeError;
use crate::routes::router;
use crate::state::AppState;

/// Open the stores, run first-run startup, bind the configured address and serve until Ctrl-C
/// or SIGTERM.
pub async fn serve(config: Config) -> Result<(), ServeError> {
    let listen = config.server.listen;
    let scrape_listener = match config.metrics {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    let state = AppState::open(config).await?;
    let listener = TcpListener::bind(listen).await?;
    tracing::info!(address = %listener.local_addr()?, "kipu is listening");
    let scraper = scrape_listener.map(|scrape| spawn_scrape(scrape, state.clone()));
    tokio::spawn(crate::maintenance::run_daily(state.clone()));
    tokio::spawn(crate::oidc_checks::run(state.clone()));
    let indexing = state.clone();
    tokio::spawn(async move { crate::model_index::catch_up(&indexing).await });
    let result = serve_on(listener, state, shutdown_signal()).await;
    if let Some(task) = scraper {
        task.abort();
    }
    result
}

/// Serve the Prometheus endpoint on its own listener, in the background. A failure is logged,
/// because the main listener keeps running without it.
fn spawn_scrape(listener: TcpListener, state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) = crate::metrics::serve(listener, state).await {
            tracing::error!(error = %err, "the metrics listener stopped");
        }
    })
}

/// Serve `state` on an already-bound `listener` until `shutdown` completes, then finish the
/// requests in flight.
pub async fn serve_on<F>(
    listener: TcpListener,
    state: AppState,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

/// Resolves on Ctrl-C or SIGTERM. A signal handler that cannot be installed never resolves, so
/// a broken handler does not stop the server by itself.
async fn shutdown_signal() {
    tokio::select! {
        () = ctrl_c() => {}
        () = terminate() => {}
    }
    tracing::info!("shutting down");
}

/// Resolves when Ctrl-C arrives.
async fn ctrl_c() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Resolves when SIGTERM arrives, which is how systemd and container runtimes stop a process.
async fn terminate() {
    match signal(SignalKind::terminate()) {
        Ok(mut stream) => {
            stream.recv().await;
        }
        Err(_) => std::future::pending::<()>().await,
    }
}
