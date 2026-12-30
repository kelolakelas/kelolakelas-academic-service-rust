//! Real PostgreSQL 18 integration tests for `academic-server` (non-Duitku).

use std::{
    collections::HashSet,
    future::Future,
    pin::Pin,
    process::Stdio,
    sync::{Arc, RwLock},
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use prost_types::{Struct, Value as ProtoValue, value::Kind};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, process::Command, sync::oneshot, time::timeout};
use tonic::{
    Request, Response, Status,
    body::Body as TonicBody,
    codegen::http::{Method, Request as HttpRequest, Response as HttpResponse, StatusCode, header},
    server::{Grpc, NamedService, UnaryService},
    transport::Server,
};
use tonic_prost::ProstCodec;
use uuid::Uuid;

const JWT_SECRET: &str = "academic-test-jwt-secret";
const INTERNAL_CRED: &str = "academic-test-internal-cred";

#[derive(Clone)]
struct MockIdentityState {
    allowed_permissions: Arc<RwLock<HashSet<String>>>,
    catalog_open: Arc<RwLock<bool>>,
}

impl Default for MockIdentityState {
    fn default() -> Self {
        let mut perms = HashSet::new();
        for p in [
            "category:create",
            "category:read",
            "category:update",
            "category:delete",
            "class:create",
            "class:read",
            "class:update",
            "class:delete",
            "schedule:create",
            "schedule:read",
            "schedule:update",
            "schedule:delete",
            "student:create",
            "student:read",
            "student:update",
            "student:delete",
            "enrollment:create",
            "enrollment:read",
            "enrollment:update",
            "attendance:create",
            "attendance:read",
            "report:create",
            "report:read",
        ] {
            perms.insert(p.to_string());
        }
        Self {
            allowed_permissions: Arc::new(RwLock::new(perms)),
            catalog_open: Arc::new(RwLock::new(true)),
        }
    }
}

#[derive(Clone)]
struct PermissionMock(MockIdentityState);
impl NamedService for PermissionMock {
    const NAME: &'static str = "tenant.PermissionService";
}
struct CheckPermSvc(MockIdentityState);
impl UnaryService<Struct> for CheckPermSvc {
    type Response = Struct;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Struct>, Status>> + Send>>;
    fn call(&mut self, req: Request<Struct>) -> Self::Future {
        let perm = req
            .get_ref()
            .fields
            .get("permission")
            .and_then(|v| match &v.kind {
                Some(Kind::StringValue(s)) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default();
        let allowed = self.0.allowed_permissions.read().unwrap().contains(&perm);
        let reply = Struct {
            fields: [(
                "allowed".to_string(),
                ProtoValue {
                    kind: Some(Kind::BoolValue(allowed)),
                },
            )]
            .into_iter()
            .collect(),
        };
        Box::pin(async move { Ok(Response::new(reply)) })
    }
}
impl tonic::codegen::Service<HttpRequest<TonicBody>> for PermissionMock {
    type Response = HttpResponse<TonicBody>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: HttpRequest<TonicBody>) -> Self::Future {
        let st = self.0.clone();
        Box::pin(async move {
            let mut grpc = Grpc::new(ProstCodec::default());
            Ok(grpc.unary(CheckPermSvc(st), req).await)
        })
    }
}

#[derive(Clone)]
struct PolicyMock(MockIdentityState);
impl NamedService for PolicyMock {
    const NAME: &'static str = "tenant.CatalogPolicyService";
}
struct PolicySvc(MockIdentityState);
impl UnaryService<Struct> for PolicySvc {
    type Response = Struct;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Struct>, Status>> + Send>>;
    fn call(&mut self, _req: Request<Struct>) -> Self::Future {
        let open = *self.0.catalog_open.read().unwrap();
        let reply = Struct {
            fields: [
                (
                    "open".to_string(),
                    ProtoValue {
                        kind: Some(Kind::BoolValue(open)),
                    },
                ),
                (
                    "applied_version".to_string(),
                    ProtoValue {
                        kind: Some(Kind::NumberValue(1.0)),
                    },
                ),
                (
                    "desired_version".to_string(),
                    ProtoValue {
                        kind: Some(Kind::NumberValue(1.0)),
                    },
                ),
            ]
            .into_iter()
            .collect(),
        };
        Box::pin(async move { Ok(Response::new(reply)) })
    }
}
impl tonic::codegen::Service<HttpRequest<TonicBody>> for PolicyMock {
    type Response = HttpResponse<TonicBody>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: HttpRequest<TonicBody>) -> Self::Future {
        let st = self.0.clone();
        Box::pin(async move {
            let mut grpc = Grpc::new(ProstCodec::default());
            Ok(grpc.unary(PolicySvc(st), req).await)
        })
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct TenantPublicInfoRequest {
    #[prost(string, repeated, tag = "1")]
    tenant_ids: Vec<String>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct TenantPublicInfo {
    #[prost(string, tag = "1")]
    tenant_id: String,
    #[prost(string, tag = "2")]
    name: String,
    #[prost(string, tag = "3")]
    address_formatted: String,
    #[prost(double, tag = "4")]
    latitude: f64,
    #[prost(double, tag = "5")]
    longitude: f64,
    #[prost(bool, tag = "6")]
    has_location: bool,
    #[prost(bool, tag = "7")]
    is_active: bool,
}
#[derive(Clone, PartialEq, prost::Message)]
struct TenantPublicInfoResponse {
    #[prost(message, repeated, tag = "1")]
    tenants: Vec<TenantPublicInfo>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct ValidateTenantRequest {
    #[prost(string, tag = "1")]
    tenant_id: String,
}
#[derive(Clone, PartialEq, prost::Message)]
struct ValidateTenantResponse {
    #[prost(bool, tag = "1")]
    is_active: bool,
    #[prost(string, tag = "2")]
    message: String,
}

#[derive(Clone)]
struct TenantMock;
impl NamedService for TenantMock {
    const NAME: &'static str = "tenant.TenantService";
}
struct ValidateTenantSvc;
impl UnaryService<ValidateTenantRequest> for ValidateTenantSvc {
    type Response = ValidateTenantResponse;
    type Future =
        Pin<Box<dyn Future<Output = Result<Response<ValidateTenantResponse>, Status>> + Send>>;
    fn call(&mut self, _req: Request<ValidateTenantRequest>) -> Self::Future {
        Box::pin(async move {
            Ok(Response::new(ValidateTenantResponse {
                is_active: true,
                message: "Tenant is active".into(),
            }))
        })
    }
}
struct InfoTenantSvc;
impl UnaryService<TenantPublicInfoRequest> for InfoTenantSvc {
    type Response = TenantPublicInfoResponse;
    type Future =
        Pin<Box<dyn Future<Output = Result<Response<TenantPublicInfoResponse>, Status>> + Send>>;
    fn call(&mut self, req: Request<TenantPublicInfoRequest>) -> Self::Future {
        let tenants = req
            .into_inner()
            .tenant_ids
            .into_iter()
            .map(|id| TenantPublicInfo {
                tenant_id: id,
                name: "Bimbel Test".into(),
                address_formatted: "Jakarta".into(),
                latitude: -6.2,
                longitude: 106.8,
                has_location: true,
                is_active: true,
            })
            .collect();
        Box::pin(async move { Ok(Response::new(TenantPublicInfoResponse { tenants })) })
    }
}
impl tonic::codegen::Service<HttpRequest<TonicBody>> for TenantMock {
    type Response = HttpResponse<TonicBody>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: HttpRequest<TonicBody>) -> Self::Future {
        let path = req.uri().path().to_string();
        Box::pin(async move {
            if path.ends_with("/ValidateTenantStatus") {
                let mut grpc = Grpc::new(ProstCodec::default());
                Ok(grpc.unary(ValidateTenantSvc, req).await)
            } else {
                let mut grpc = Grpc::new(ProstCodec::default());
                Ok(grpc.unary(InfoTenantSvc, req).await)
            }
        })
    }
}

fn database_url() -> Option<String> {
    if let Ok(url) = std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("ENROLLMENT_TEST_DATABASE_URL"))
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    if std::env::var("CI_REQUIRE_DB_TESTS").as_deref() == Ok("1") {
        panic!("CI_REQUIRE_DB_TESTS=1 but TEST_DATABASE_URL is not set");
    }
    None
}

fn mint_jwt(payload: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing = format!("{header}.{body}");
    let sig = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, JWT_SECRET.as_bytes()),
        signing.as_bytes(),
    );
    format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn tenant_token(tenant_id: Uuid) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    mint_jwt(&json!({
        "user_id": Uuid::new_v4().to_string(),
        "tenant_id": tenant_id.to_string(),
        "role_id": Uuid::new_v4().to_string(),
        "member_id": Uuid::new_v4().to_string(),
        "is_parent": false,
        "exp": now + 300
    }))
}

async fn send(
    client: &Client<HttpConnector, Full<axum::body::Bytes>>,
    method: Method,
    url: String,
    token: Option<&str>,
    internal: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = HttpRequest::builder().method(method).uri(url);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(cred) = internal {
        builder = builder.header("x-internal-service-credential", cred);
    }
    let bytes = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            axum::body::Bytes::from(serde_json::to_vec(&v).unwrap())
        }
        None => axum::body::Bytes::new(),
    };
    let req = builder.body(Full::new(bytes)).unwrap();
    let res = client.request(req).await.unwrap();
    let status = res.status();
    let raw = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn academic_server_crud_catalog_schedule_isolation_and_internal_routes() {
    let Some(url) = database_url() else {
        return;
    };

    let identity_state = MockIdentityState::default();
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let (grpc_stop, grpc_rx) = oneshot::channel::<()>();
    let id_clone = identity_state.clone();
    tokio::spawn(async move {
        let incoming = tonic::transport::server::TcpIncoming::from(grpc_listener);
        let _ = Server::builder()
            .add_service(PermissionMock(id_clone.clone()))
            .add_service(PolicyMock(id_clone))
            .add_service(TenantMock)
            .add_service(tonic_health::server::health_reporter().1)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = grpc_rx.await;
            })
            .await;
    });

    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let mut child = Command::new(env!("CARGO_BIN_EXE_academic-server"))
        .env_clear()
        .envs([
            ("PORT", port.to_string()),
            ("DATABASE_URL", url.clone()),
            ("JWT_SECRET", JWT_SECRET.into()),
            ("INTERNAL_SERVICE_CREDENTIAL", INTERNAL_CRED.into()),
            (
                "IDENTITY_GRPC_HOST",
                format!("127.0.0.1:{}", grpc_addr.port()),
            ),
            ("SESSION_GENERATION_WORKER_ENABLED", "false".into()),
            ("SESSION_REMINDER_WORKER_ENABLED", "false".into()),
            ("PARENT_NOTIFICATION_WORKER_ENABLED", "false".into()),
            ("PRIVATE_REQUEST_CHAT_WORKER_ENABLED", "false".into()),
            ("CATALOG_POLICY_CACHE_TTL_SECONDS", "1".into()),
            ("SERVER_SHUTDOWN_TIMEOUT_SECONDS", "5".into()),
        ])
        .kill_on_drop(true)
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn academic-server");

    let base = format!("http://127.0.0.1:{port}");
    let client: Client<HttpConnector, Full<axum::body::Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    timeout(Duration::from_secs(10), async {
        loop {
            let req = HttpRequest::builder()
                .method(Method::GET)
                .uri(format!("{base}/health"))
                .body(Full::new(axum::body::Bytes::new()))
                .unwrap();
            if let Ok(res) = client.request(req).await
                && res.status() == StatusCode::OK
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("academic-server health");

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let tok_a = tenant_token(tenant_a);
    let tok_b = tenant_token(tenant_b);

    // 1. Category CRUD + tenant isolation.
    let (st, cat_body) = send(
        &client,
        Method::POST,
        format!("{base}/api/v1/categories"),
        Some(&tok_a),
        None,
        Some(json!({"name": "Matematika", "description": "Kelas Matematika"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "cat={cat_body}");
    let cat_id = cat_body["data"]["id"].as_str().unwrap().to_string();

    let (st, list_b) = send(
        &client,
        Method::GET,
        format!("{base}/api/v1/categories"),
        Some(&tok_b),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_b["data"]["items"].as_array().unwrap().len(), 0);

    // 2. Create published group class + schedule.
    let (st, cls_body) = send(
        &client,
        Method::POST,
        format!("{base}/api/v1/classes"),
        Some(&tok_a),
        None,
        Some(json!({
            "category_id": cat_id,
            "name": format!("Aljabar {}", Uuid::new_v4().simple()),
            "type": "group",
            "price": 150000,
            "is_published": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "cls={cls_body}");
    let class_id = cls_body["data"]["id"].as_str().unwrap().to_string();

    let (st, pub_res) = send(
        &client,
        Method::PATCH,
        format!("{base}/api/v1/classes/{class_id}/published"),
        Some(&tok_a),
        None,
        Some(json!({"is_published": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pub={pub_res}");

    let (st, sched_res) = send(
        &client,
        Method::POST,
        format!("{base}/api/v1/schedules"),
        Some(&tok_a),
        None,
        Some(json!({
            "class_id": class_id,
            "schedules": [{
                "day_of_week": 1,
                "start_time": "09:00",
                "end_time": "10:30",
                "capacity": 10
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "sched={sched_res}");

    // 3. Public catalog shows class when policy is open.
    let (st, cat_open) = send(
        &client,
        Method::GET,
        format!("{base}/api/v1/catalog/classes?tenant_id={tenant_a}"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "catalog={cat_open}");
    assert!(
        cat_open["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == class_id)
    );

    // 4. Create student + read isolation.
    let (st, stu_body) = send(
        &client,
        Method::POST,
        format!("{base}/api/v1/students"),
        Some(&tok_a),
        None,
        Some(json!({
            "parent_id": Uuid::new_v4(),
            "first_name": "Andi",
            "last_name": "Wijoyo",
            "date_of_birth": "2012-05-10"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "student={stu_body}");
    let stu_id = stu_body["data"]["id"].as_str().unwrap().to_string();

    let (st, stu_b) = send(
        &client,
        Method::GET,
        format!("{base}/api/v1/students/{stu_id}"),
        Some(&tok_b),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "cross tenant student={stu_b}");

    // 5. Internal outbox requeue enforces internal credential & returns 404 for unknown row.
    let fake_id = Uuid::new_v4();
    let (st, _) = send(
        &client,
        Method::POST,
        format!("{base}/internal/private-request-chat/deliveries/{fake_id}/requeue"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = send(
        &client,
        Method::POST,
        format!("{base}/internal/private-request-chat/deliveries/{fake_id}/requeue"),
        None,
        Some(INTERNAL_CRED),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 6. Clean DB connectivity check for cleanup safety.
    let pool = PgPool::connect(&url).await.unwrap();
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM classes WHERE id=$1)")
        .bind(Uuid::parse_str(&class_id).unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(exists);

    // Graceful shutdown.
    let pid = child.id().unwrap().to_string();
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid])
        .status()
        .await;
    let status = timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "exit status: {status}");
    let _ = grpc_stop.send(());
}
