use std::net::SocketAddr;
use std::sync::Arc;

use wazuh_ml_detective_backend::host::{HostOps, NoopHost, SshHost};
use wazuh_ml_detective_backend::{router};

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

    let app = router(host).layer(
        tower_http::cors::CorsLayer::permissive(),
    );

    println!("Wazuh ML Detective backend listening on {addr}");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind");
    axum::serve(listener, app).await.expect("server error");
}