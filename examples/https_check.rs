use http_body_util::Empty;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Match the outbox client. The ring provider lacks post-quantum algorithms.
    #[allow(deprecated)]
    let https = HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(rustls::crypto::ring::default_provider())?
        .https_only()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build::<_, Empty<axum::body::Bytes>>(https);
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        client.get("https://example.com/".parse()?),
    )
    .await??;
    assert!(response.status().is_success());
    Ok(())
}
