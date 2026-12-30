mod catalog_store;
mod config_store;
mod enrollment_writes;
mod gojson;
mod http;
mod ops_billing;
mod ops_routes;
mod ops_store;
mod outbox_workers;
mod private_request_writes;
mod query;
mod routes;
mod rpc;
mod schedule_writes;
mod session_workers;
mod session_writes;
mod workers;
mod writes;

use std::{env, future::IntoFuture, process::ExitCode, sync::Arc, time::Duration};

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use tokio::{
    net::TcpListener,
    sync::{Mutex, oneshot},
};
use url::Url;

use crate::{
    http::{log_error, log_info},
    routes::{App, router},
    rpc::{TenantRpc, lazy_channel},
};

fn env_value(key: &str) -> Option<String> {
    env::var(key).ok().filter(|value| !value.is_empty())
}

fn number(key: &str, fallback: i64) -> Result<i64, String> {
    env_value(key).map_or(Ok(fallback), |value| {
        value
            .parse::<i64>()
            .map(|value| if value > 0 { value } else { fallback })
            .map_err(|_| format!("invalid {key}"))
    })
}

fn milliseconds(key: &str, fallback: i64) -> Result<Duration, String> {
    Ok(Duration::from_millis(number(key, fallback)? as u64))
}

fn seconds(key: &str, fallback: i64) -> Result<Duration, String> {
    let value = number(key, fallback)?;
    if value > i64::MAX / 1_000_000_000 {
        return Err(format!("{key} exceeds the supported duration"));
    }
    Ok(Duration::from_secs(value as u64))
}

fn base_database_options() -> Result<PgConnectOptions, String> {
    let url = env_value("DATABASE_URL");
    let mut options = match url.as_deref() {
        Some(raw) => {
            let url = Url::parse(raw).map_err(|_| "invalid DATABASE_URL")?;
            if !matches!(url.scheme(), "postgres" | "postgresql")
                || url.host_str().is_none()
                || url.path().is_empty()
            {
                return Err("DATABASE_URL must be a PostgreSQL URL with host and database".into());
            }
            raw.parse().map_err(|_| "invalid DATABASE_URL settings")?
        }
        None => PgConnectOptions::new()
            .host("localhost")
            .port(5432)
            .username("postgres")
            .password("postgres")
            .database("kelolakelas_academic"),
    };
    let ssl_mode = env_value("DB_SSLMODE").or_else(|| {
        url.as_deref().and_then(|raw| {
            Url::parse(raw)
                .ok()?
                .query_pairs()
                .find_map(|(k, v)| (k == "sslmode").then(|| v.into_owned()))
        })
    });
    options = options.ssl_mode(
        ssl_mode
            .as_deref()
            .unwrap_or("disable")
            .parse::<PgSslMode>()
            .map_err(|_| "invalid DB_SSLMODE")?,
    );
    if let Some(host) = env_value("DB_HOST") {
        options = options.host(&host);
    }
    if let Some(port) = env_value("DB_PORT") {
        options = options.port(port.parse().map_err(|_| "invalid DB_PORT")?);
    }
    if let Some(user) = env_value("DB_USER") {
        options = options.username(&user);
    }
    if let Some(password) = env_value("DB_PASSWORD") {
        options = options.password(&password);
    }
    if let Some(database) = env_value("DB_NAME") {
        options = options.database(&database);
    }
    // Do not silently drop a requirement that the current Postgres driver cannot enforce.
    let binding = env_value("DB_CHANNEL_BINDING").or_else(|| {
        url.as_deref().and_then(|raw| {
            Url::parse(raw)
                .ok()?
                .query_pairs()
                .find_map(|(k, v)| (k == "channel_binding").then(|| v.into_owned()))
        })
    });
    if binding
        .as_deref()
        .is_some_and(|value| !matches!(value, "disable" | "prefer"))
    {
        return Err("DB_CHANNEL_BINDING is unsupported for this local read-only service".into());
    }
    Ok(options.options([("timezone", "UTC")]))
}

/// Read pool: every existing GET keeps the database-enforced read-only default.
fn database_options() -> Result<PgConnectOptions, String> {
    Ok(base_database_options()?.options([("default_transaction_read_only", "on")]))
}

fn parse_max_connections(
    raw: Option<&str>,
    default: u32,
    err: &'static str,
) -> Result<u32, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(default),
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|n| *n >= 1)
            .ok_or_else(|| err.into()),
    }
}

async fn run() -> Result<(), String> {
    if env::args_os().len() != 1 {
        return Err("academic-server accepts configuration by environment only".into());
    }
    let jwt = env_value("JWT_SECRET")
        .filter(|value| !value.trim().is_empty())
        .ok_or("JWT_SECRET is required")?;
    let jwt_previous = env_value("JWT_SECRET_PREVIOUS")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let internal_credential = env_value("INTERNAL_SERVICE_CREDENTIAL")
        .filter(|value| !value.trim().is_empty())
        .ok_or("INTERNAL_SERVICE_CREDENTIAL is required")?;
    let internal_credential = internal_credential.trim().to_owned();
    let internal_credential_previous = env_value("INTERNAL_SERVICE_CREDENTIAL_PREVIOUS")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let worker_config = workers::Config::load(&internal_credential)?;
    // Go `strings.TrimRight(cfg.BillingServiceURL, "/")`; unset means every invoice
    // lookup fails closed as unavailable, matching a Go client with an empty base URL.
    let billing_url = env_value("BILLING_SERVICE_URL").unwrap_or_default();
    let port = env_value("PORT")
        .unwrap_or_else(|| "8081".into())
        .parse::<u16>()
        .map_err(|_| "invalid PORT")?;
    let channel =
        lazy_channel(&env_value("IDENTITY_GRPC_HOST").unwrap_or_else(|| "localhost:50051".into()))?;
    let policy_timeout = milliseconds("CATALOG_POLICY_TIMEOUT_MS", 2000)?;
    let permission_timeout = milliseconds("IDENTITY_PERMISSION_TIMEOUT_MS", 3000)?;
    let tenant_timeout = milliseconds("CATALOG_TENANT_INFO_TIMEOUT_MS", 2000)?;
    let snapshot_ttl = Duration::from_secs(
        (number("CATALOG_TENANT_INFO_TTL_MINUTES", 5)? as u64)
            .checked_mul(60)
            .filter(|ttl| *ttl <= i64::MAX as u64 / 1_000_000_000)
            .ok_or("invalid catalog snapshot TTL")?,
    );
    let policy_ttl = seconds("CATALOG_POLICY_CACHE_TTL_SECONDS", 15)?;
    let shutdown_timeout = seconds("SERVER_SHUTDOWN_TIMEOUT_SECONDS", 45)?;
    let db_max_connections = parse_max_connections(
        env_value("DB_MAX_CONNECTIONS").as_deref(),
        100,
        "invalid DB_MAX_CONNECTIONS",
    )?;
    let db_writer_max_connections = parse_max_connections(
        env_value("DB_WRITER_MAX_CONNECTIONS").as_deref(),
        25,
        "invalid DB_WRITER_MAX_CONNECTIONS",
    )?;
    let db = PgPoolOptions::new()
        .max_connections(db_max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .max_lifetime(Duration::from_secs(3600))
        .connect_with(database_options()?)
        .await
        .map_err(|_| "failed to connect to academic database")?;
    // KEL-262 writes: a separate small pool without the read-only default.
    let writer = PgPoolOptions::new()
        .max_connections(db_writer_max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .max_lifetime(Duration::from_secs(3600))
        .connect_lazy_with(base_database_options()?);
    let tenant_status = TenantRpc::new(channel.clone(), tenant_timeout);
    let app = App {
        db,
        writer,
        tenant_status,
        identity: channel.clone(),
        permissions: TenantRpc::new(channel.clone(), permission_timeout),
        policy: TenantRpc::new(channel.clone(), policy_timeout),
        tenants: TenantRpc::new(channel, tenant_timeout),
        jwt: Arc::from(jwt),
        jwt_previous: jwt_previous.map(Arc::from),
        snapshot_ttl,
        policy_ttl,
        ready_timeout: policy_timeout.min(Duration::from_secs(1)),
        gate: Arc::new(Mutex::default()),
        billing: ops_billing::Billing::new(&billing_url, &internal_credential),
        internal_credential: Arc::from(internal_credential),
        internal_credential_previous: internal_credential_previous.map(Arc::from),
    };
    let listener = TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
        .await
        .map_err(|err| err.to_string())?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|err| err.to_string())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|err| err.to_string())?;
    let mut worker_tasks = worker_config.start(app.writer.clone());
    let (stop, drain) = oneshot::channel();
    let service = axum::serve(listener, router(app))
        .with_graceful_shutdown(async {
            let _ = drain.await;
        })
        .into_future();
    tokio::pin!(service);
    log_info(&json!({"msg": "academic HTTP server listening", "port": port}));
    tokio::select! {
        ended = &mut service => return ended.map_err(|err| err.to_string()),
        _ = term.recv() => {},
        _ = interrupt.recv() => {},
    }
    worker_tasks.abort_all();
    let _ = stop.send(());
    // Wait for cancelled worker futures to release their DB transactions.
    while worker_tasks.join_next().await.is_some() {}
    log_info(&json!({"msg": "Shutdown signal received, draining HTTP"}));
    match tokio::time::timeout(shutdown_timeout, service).await {
        Ok(result) => result.map_err(|err| err.to_string()),
        Err(_) => Err("academic HTTP shutdown deadline exceeded".into()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log_error(&json!({"msg": "academic server stopped", "error": error}));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_max_connections;

    #[test]
    fn max_connections_parsing() {
        assert_eq!(
            parse_max_connections(None, 100, "invalid DB_MAX_CONNECTIONS").unwrap(),
            100
        );
        assert_eq!(
            parse_max_connections(Some(""), 25, "invalid DB_WRITER_MAX_CONNECTIONS").unwrap(),
            25
        );
        assert_eq!(
            parse_max_connections(Some("8"), 100, "invalid DB_MAX_CONNECTIONS").unwrap(),
            8
        );
        assert!(parse_max_connections(Some("0"), 100, "invalid DB_MAX_CONNECTIONS").is_err());
        assert!(parse_max_connections(Some("-1"), 100, "invalid DB_MAX_CONNECTIONS").is_err());
        assert!(parse_max_connections(Some("abc"), 100, "invalid DB_MAX_CONNECTIONS").is_err());
    }
}
