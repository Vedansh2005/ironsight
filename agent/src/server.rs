//! HTTP server: `/metrics` for Prometheus, `/ws`, a WebSocket that streams every event
//! and alert as JSON text messages, and the built dashboard at `/`.

use std::{path::PathBuf, sync::Arc};

use axum::{
    Router,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::header::CONTENT_TYPE,
    response::{IntoResponse, Response},
    routing::get,
};
use tokio::{net::TcpListener, sync::broadcast};
use tower_http::services::ServeDir;

use crate::metrics::Metrics;

#[derive(Clone)]
pub struct AppState {
    pub metrics: Arc<Metrics>,
    /// Every JSON line the agent emits.
    pub stream: broadcast::Sender<Arc<str>>,
}

/// `dashboard`: directory of the built dashboard (`npm run build`), served at `/` if given.
pub async fn serve(
    listener: TcpListener,
    state: AppState,
    dashboard: Option<PathBuf>,
) -> std::io::Result<()> {
    let mut app = Router::new()
        .route("/metrics", get(metrics))
        .route("/ws", get(ws))
        .with_state(state);
    if let Some(dir) = dashboard {
        app = app.fallback_service(ServeDir::new(dir));
    }
    axum::serve(listener, app).await
}

async fn metrics(State(s): State<AppState>) -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/plain; version=0.0.4")],
        s.metrics.render(),
    )
}

async fn ws(upgrade: WebSocketUpgrade, State(s): State<AppState>) -> Response {
    let rx = s.stream.subscribe();
    upgrade.on_upgrade(move |socket| stream(socket, rx))
}

async fn stream(mut socket: WebSocket, mut rx: broadcast::Receiver<Arc<str>>) {
    loop {
        let line = match rx.recv().await {
            Ok(line) => line,
            // A slow client misses events instead of slowing the agent down.
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => return,
        };
        if socket
            .send(Message::Text(line.to_string().into()))
            .await
            .is_err()
        {
            return; // client went away
        }
    }
}
