use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tower_http::services::{ServeDir, ServeFile};

use wazuh_ml_detective_backend::host::{HostOps, NoopHost, SshHost};
use wazuh_ml_detective_backend::router;

/// Locate the bundled dashboard frontend directory.
///
/// Resolution order (first existing wins):
///   1. `FRONTEND_DIR` env var, if set and exists
///   2. `<repo-root>/frontend` (i.e. sibling of `backend/`)
///   3. `<cwd>/frontend`
fn resolve_frontend_dir() -> PathBuf {
    if let Ok(d) = std::env::var("FRONTEND_DIR") {
        let p = PathBuf::from(&d);
        if p.join("index.html").exists() {
            return p;
        }
    }
    // jumping up from backend/ -> repo root
    let from_backend = std::path::PathBuf::from("..").join("frontend");
    if from_backend.join("index.html").exists() {
        return from_backend;
    }
    let here = std::path::PathBuf::from("frontend");
    if here.join("index.html").exists() {
        return here;
    }
    // default to ../frontend even if missing — serving it will just 404 and the
    // operator sees the path in the log.
    from_backend
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    // Choose the HostOps transport.
    // Default: NoopHost — status/AR/delete work, host-coupled calls return "not configured".
    let host: Arc<dyn HostOps> = match std::env::var("WAZUH_TRANSPORT").as_deref() {
        Ok("ssh") => match SshHost::from_env() {
            Ok(h) => Arc::new(h),
            Err(e) => {
                eprintln!("WAZUH_TRANSPORT=ssh but config incomplete: {e}");
                eprintln!("Falling back to NoopHost. Silence/alert-detail will report 'not configured'.");
                Arc::new(NoopHost)
            }
        },
        _ => Arc::new(NoopHost),
    };

    let addr: SocketAddr = std::env::var("BIND")
        .unwrap_or_else(|_| "0.0.0.0:8099".into())
        .parse()
        .expect("BIND must be a SocketAddr like 0.0.0.0:8099");

    // Build the API router, then mount the static frontend under `/`.
    let api = router(host);
    let frontend_dir = resolve_frontend_dir();
    let frontend = ServeDir::new(&frontend_dir).fallback(ServeFile::new(frontend_dir.join("index.html")));

    let app = api
        .layer(tower_http::cors::CorsLayer::permissive())
        .fallback_service(frontend);

    println!("Wazuh ML Detective backend listening on {addr}");
    println!("Dashboard (static frontend) served from: {}", frontend_dir.display());
    println!("Open http://{} in a browser to see the dashboard", addr);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind");
    axum::serve(listener, app).await.expect("server error");
}