use std::{
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Router,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::CACHE_CONTROL},
    middleware,
    response::{IntoResponse, Response},
    routing::MethodFilter,
    routing::on,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Mutex;
use tonic::transport::Channel;
use tonic_health::pb::{
    HealthCheckRequest, health_check_response::ServingStatus, health_client::HealthClient,
};
use uuid::Uuid;

use crate::{
    catalog_store,
    config_store::{self, List},
    http::{self, Actor, RequestId, error_response, json_response, log_error, log_info, log_warn},
    query::{CatalogQuery, Page, Params},
    rpc::TenantRpc,
};

#[derive(Clone)]
pub struct App {
    pub db: PgPool,
    /// Read-write pool for the KEL-262 write routes only.
    pub writer: PgPool,
    /// `TenantService/ValidateTenantStatus` for category and class creation.
    pub tenant_status: TenantRpc,
    pub identity: Channel,
    pub permissions: TenantRpc,
    pub policy: TenantRpc,
    pub tenants: TenantRpc,
    pub jwt: Arc<str>,
    pub jwt_previous: Option<Arc<str>>,
    pub snapshot_ttl: Duration,
    pub policy_ttl: Duration,
    pub ready_timeout: Duration,
    pub gate: Arc<Gate>,
    pub internal_credential: Arc<str>,
    pub internal_credential_previous: Option<Arc<str>>,
    pub billing: crate::ops_billing::Billing,
}

#[derive(Default)]
struct PolicyCache {
    value: Option<(bool, Instant)>,
    last_version: Option<i64>,
}

#[derive(Default)]
struct LocationsCache {
    value: Option<(Value, Instant)>,
}

#[derive(Default)]
pub struct Gate {
    policy: StdMutex<PolicyCache>,
    policy_refresh: Mutex<()>,
    locations: StdMutex<LocationsCache>,
    locations_refresh: Mutex<()>,
}

impl App {
    async fn open(&self) -> Result<bool, ()> {
        {
            let cache = self.gate.policy.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((open, at)) = cache.value
                && at.elapsed() < self.policy_ttl
            {
                return Ok(open);
            }
        }
        // Single-flight refresh: only one task calls Identity gRPC while others
        // wait briefly and reuse the populated result.
        let _refresh = self.gate.policy_refresh.lock().await;
        {
            let cache = self.gate.policy.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((open, at)) = cache.value
                && at.elapsed() < self.policy_ttl
            {
                return Ok(open);
            }
        }
        match self.policy.public_catalog_policy(None).await {
            Ok(policy) => {
                let mut cache = self.gate.policy.lock().unwrap_or_else(|e| e.into_inner());
                cache.value = Some((policy.open, Instant::now()));
                if cache.last_version != Some(policy.applied_version) {
                    log_info(
                        &json!({"msg": "public catalog policy enforced", "open": policy.open,
                        "applied_version": policy.applied_version, "desired_version": policy.desired_version}),
                    );
                    cache.last_version = Some(policy.applied_version);
                }
                Ok(policy.open)
            }
            Err(err) => {
                log_warn(
                    &json!({"msg": "public catalog policy unavailable; catalog hidden", "error": err.to_string()}),
                );
                Err(())
            }
        }
    }

    async fn locations(&self) -> Value {
        {
            let cache = self
                .gate
                .locations
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((overlay, at)) = &cache.value
                && at.elapsed() < self.snapshot_ttl
            {
                return overlay.clone();
            }
        }
        let _refresh = self.gate.locations_refresh.lock().await;
        {
            let cache = self
                .gate
                .locations
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((overlay, at)) = &cache.value
                && at.elapsed() < self.snapshot_ttl
            {
                return overlay.clone();
            }
        }
        match catalog_store::stale_tenants(&self.db, self.snapshot_ttl.as_secs_f64()).await {
            Ok(ids) if !ids.is_empty() => {
                let requested = ids.iter().map(ToString::to_string).collect::<Vec<_>>();
                match self.tenants.tenant_public_info(requested, None).await {
                    Ok(response) => {
                        let overlay =
                            catalog_store::overlay(response.into_values().filter(|tenant| {
                                Uuid::parse_str(&tenant.tenant_id).is_ok_and(|id| ids.contains(&id))
                            }));
                        let mut cache = self
                            .gate
                            .locations
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        cache.value = Some((overlay.clone(), Instant::now()));
                        overlay
                    }
                    Err(error) => {
                        log_warn(
                            &json!({"msg": "catalog tenant info refresh skipped", "error": error.to_string()}),
                        );
                        json!([])
                    }
                }
            }
            Ok(_) => {
                let empty = json!([]);
                let mut cache = self
                    .gate
                    .locations
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                cache.value = Some((empty.clone(), Instant::now()));
                empty
            }
            Err(error) => {
                internal("catalog snapshot freshness lookup", &error);
                json!([])
            }
        }
    }
}

fn success(message: &str, data: Value) -> Response {
    json_response(
        StatusCode::OK,
        json!({"status": "success", "message": message, "data": data}),
    )
}

fn internal(operation: &str, error: &sqlx::Error) {
    log_error(
        &json!({"msg": "internal handler error", "operation": operation, "error": error.to_string()}),
    );
}

fn policy_unavailable() -> Response {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "Public catalog policy unavailable",
    )
}

async fn catalog(State(app): State<App>, RawQuery(raw): RawQuery) -> Response {
    let params = Params::parse(raw);
    let query = match CatalogQuery::parse(&params) {
        Ok(query) => query,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let message = "Public classes fetched successfully";
    match app.open().await {
        Err(()) => return policy_unavailable(),
        Ok(false) => {
            let mut data = query.page.result(vec![], 0);
            data["catalog_open"] = json!(false);
            return success(message, data);
        }
        Ok(true) => {}
    }
    let overlay = app.locations().await;
    match catalog_store::list(&app.db, &query, &overlay).await {
        Ok(data) => success(message, data),
        Err(error) => {
            internal("list public classes", &error);
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to fetch public classes",
            )
        }
    }
}

async fn public_detail(State(app): State<App>, Path(id): Path<String>) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return error_response(StatusCode::NOT_FOUND, "Class not found");
    };
    match app.open().await {
        Err(()) => return policy_unavailable(),
        Ok(false) => return error_response(StatusCode::NOT_FOUND, "Public catalog is closed"),
        Ok(true) => {}
    }
    let overlay = app.locations().await;
    match catalog_store::detail(&app.db, id, &overlay).await {
        Ok(Some(data)) => success("Public class fetched successfully", data),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "Failed to fetch public class"),
        Err(error) => {
            internal("read public class", &error);
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to fetch public class",
            )
        }
    }
}

async fn reviews(
    State(app): State<App>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return error_response(StatusCode::NOT_FOUND, "Class not found");
    };
    let params = Params::parse(raw);
    let page = match Page::parse(&params, None) {
        Ok(page) => page,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let status = match app.open().await {
        Err(()) => StatusCode::SERVICE_UNAVAILABLE,
        Ok(false) => StatusCode::NOT_FOUND,
        Ok(true) => {
            let overlay = app.locations().await;
            match catalog_store::detail(&app.db, id, &overlay).await {
                Ok(Some(_)) => match catalog_store::reviews(&app.db, id, &page).await {
                    Ok(data) => return success("Reviews fetched", data),
                    Err(error) => {
                        internal("list class reviews", &error);
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Failed to fetch reviews",
                        );
                    }
                },
                Ok(None) => StatusCode::NOT_FOUND,
                Err(error) => {
                    internal("find reviewed class", &error);
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }
        }
    };
    error_response(status, "Class not available")
}

fn tenant(actor: &Actor) -> Result<Uuid, (StatusCode, &'static str)> {
    if actor.tenant_id.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "Tenant context is required for this operation",
        ));
    }
    non_nil(&actor.tenant_id).ok_or((StatusCode::UNAUTHORIZED, "Invalid tenant context"))
}

fn non_nil(value: &str) -> Option<Uuid> {
    http::parse_uuid(value).filter(|id| !id.is_nil())
}

async fn authorize(
    app: &App,
    actor: &Actor,
    id: &RequestId,
    permissions: &[&str],
) -> Result<(), StatusCode> {
    let denied = StatusCode::FORBIDDEN;
    if actor.is_parent {
        return Err(denied);
    }
    let tenant = non_nil(&actor.tenant_id).ok_or(denied)?.to_string();
    let role = non_nil(&actor.role_id).ok_or(denied)?.to_string();
    let member = non_nil(&actor.member_id).ok_or(denied)?.to_string();
    for permission in permissions {
        match app
            .permissions
            .check_permission(&tenant, &role, &member, permission, Some(&id.0))
            .await
        {
            Ok(true) => {}
            Ok(false) => return Err(denied),
            Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    Ok(())
}

async fn list(
    State(app): State<App>,
    Extension(kind): Extension<List>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match http::authenticate_any(&headers, &app.jwt, app.jwt_previous.as_deref()) {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let params = Params::parse(raw);
    let page = match Page::parse(&params, Some("Invalid pagination")) {
        Ok(page) => page,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, message),
    };
    let tenant = match tenant(&actor) {
        Ok(tenant) => tenant,
        Err((code, message)) => return error_response(code, message),
    };
    let (message, failure) = match kind {
        List::Categories => (
            "Categories fetched successfully",
            "Failed to fetch categories",
        ),
        List::Classes => ("Classes fetched successfully", "Failed to fetch classes"),
        List::Schedules(_) => (
            "Schedules fetched successfully",
            "Failed to fetch schedules",
        ),
    };
    match config_store::list(&app.db, kind, tenant, &page).await {
        Ok(data) => success(message, data),
        Err(error) => {
            internal(failure, &error);
            error_response(StatusCode::INTERNAL_SERVER_ERROR, failure)
        }
    }
}

#[derive(Clone, Copy)]
struct IncludeSchedules(bool);

async fn saved_config(
    State(app): State<App>,
    Extension(IncludeSchedules(schedules)): Extension<IncludeSchedules>,
    Extension(request_id): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match http::authenticate_any(&headers, &app.jwt, app.jwt_previous.as_deref()) {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let permissions: &[&str] = if schedules {
        &["class:read", "schedule:read"]
    } else {
        &["class:read"]
    };
    if let Err(code) = authorize(&app, &actor, &request_id, permissions).await {
        log_warn(
            &json!({"msg": "permission check failed", "request_id": request_id.0, "status": code.as_u16()}),
        );
        let message = if code == StatusCode::FORBIDDEN {
            "Permission denied"
        } else {
            "Authorization service unavailable"
        };
        return error_response(code, message);
    }
    let mut response = read_saved(&app, &actor, &id, schedules, raw).await;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn read_saved(
    app: &App,
    actor: &Actor,
    id: &str,
    schedules: bool,
    raw: Option<String>,
) -> Response {
    let tenant = match tenant(actor) {
        Ok(tenant) => tenant,
        Err((code, message)) => return error_response(code, message),
    };
    let Some(id) = non_nil(id) else {
        return saved_error(StatusCode::BAD_REQUEST, "Invalid class ID");
    };
    let result = if schedules {
        let params = Params::parse(raw);
        let page = match Page::parse(&params, Some("Invalid pagination")) {
            Ok(page) => page,
            Err(message) => return saved_error(StatusCode::BAD_REQUEST, message),
        };
        match config_store::class_exists(&app.db, tenant, id).await {
            Ok(true) => config_store::list(&app.db, List::Schedules(Some(id)), tenant, &page)
                .await
                .map(Some),
            Ok(false) => Ok(None),
            Err(error) => Err(error),
        }
    } else {
        config_store::class(&app.db, tenant, id).await
    };
    match result {
        Ok(Some(data)) => success("", data),
        Ok(None) => saved_error(StatusCode::NOT_FOUND, "Class not found"),
        Err(error) => {
            internal("read class configuration", &error);
            saved_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Saved configuration unavailable",
            )
        }
    }
}

fn saved_error(code: StatusCode, message: &str) -> Response {
    json_response(code, json!({"status": "error", "message": message}))
}

async fn health() -> Response {
    json_response(
        StatusCode::OK,
        json!({"status": "healthy", "service": "academic-service"}),
    )
}

async fn ready(State(app): State<App>) -> Response {
    let db = async { sqlx::query("SELECT 1").execute(&app.db).await.is_ok() };
    let identity = async {
        HealthClient::new(app.identity)
            .check(HealthCheckRequest {
                service: String::new(),
            })
            .await
            .is_ok_and(|resp| resp.into_inner().status == ServingStatus::Serving as i32)
    };
    let (db, identity) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(1), db),
        tokio::time::timeout(app.ready_timeout, identity)
    );
    let (db, identity) = (db.unwrap_or(false), identity.unwrap_or(false));
    let result = |ok| if ok { "healthy" } else { "unavailable" };
    let code = if db && identity {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    json_response(
        code,
        json!({"status": result(db && identity), "service": "academic-service",
        "components": {"database": result(db), "identity_grpc": result(identity)}}),
    )
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "404 page not found").into_response()
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/health", on(MethodFilter::GET, health))
        .route("/ready", on(MethodFilter::GET, ready))
        .route("/api/v1/catalog/classes", on(MethodFilter::GET, catalog))
        .route(
            "/api/v1/catalog/classes/{id}",
            on(MethodFilter::GET, public_detail),
        )
        .route(
            "/api/v1/catalog/classes/{id}/reviews",
            on(MethodFilter::GET, reviews),
        )
        .route(
            "/api/v1/categories",
            on(MethodFilter::GET, list).layer(Extension(List::Categories)),
        )
        .route(
            "/api/v1/classes",
            on(MethodFilter::GET, list).layer(Extension(List::Classes)),
        )
        .route(
            "/api/v1/schedules",
            on(MethodFilter::GET, list).layer(Extension(List::Schedules(None))),
        )
        .route(
            "/api/v1/classes/{id}",
            on(MethodFilter::GET, saved_config).layer(Extension(IncludeSchedules(false))),
        )
        .route(
            "/api/v1/classes/{id}/schedules",
            on(MethodFilter::GET, saved_config).layer(Extension(IncludeSchedules(true))),
        )
        .merge(crate::ops_routes::router())
        .merge(crate::writes::router())
        .merge(crate::enrollment_writes::router())
        .merge(crate::private_request_writes::router())
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .layer(middleware::from_fn(http::request_log))
        .with_state(app)
}
