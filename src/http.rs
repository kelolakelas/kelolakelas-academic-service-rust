//! Request id, JSON envelope and JWT authentication, ported from the Go
//! `internal/delivery/http/middleware` package at the parity commit.

use axum::{
    Json,
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const REQUEST_ID_HEADER: &str = "x-request-id";

#[derive(Clone, Debug)]
pub struct RequestId(pub String);

/// Authenticated caller extracted from a validated bearer token.
#[derive(Clone, Debug, Default)]
pub struct Actor {
    pub user_id: String,
    pub email: String,
    pub tenant_id: String,
    pub role_id: String,
    pub member_id: String,
    pub is_parent: bool,
}

/// `{"status":"error","message":...,"data":null}` with the given status.
pub fn error_response(status: StatusCode, message: &str) -> Response {
    json_response(
        status,
        json!({"status": "error", "message": message, "data": null}),
    )
}

pub fn json_response(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn new_request_id() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        return format!("req-{nanos:x}");
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Echoes a valid caller `X-Request-ID` (or generates one) and logs the request.
/// Successful public catalog reads are not logged, exactly like the Go service.
pub async fn request_log(mut request: Request, next: Next) -> Response {
    let incoming = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_owned())
        .unwrap_or_default();
    let id = if valid_request_id(&incoming) {
        incoming
    } else {
        new_request_id()
    };
    let header = HeaderValue::from_str(&id).expect("request id is header-safe");
    request
        .headers_mut()
        .insert(REQUEST_ID_HEADER, header.clone());
    request.extensions_mut().insert(RequestId(id.clone()));
    let method = request.method().clone();
    let start = Instant::now();
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|r| r.as_str().replace("{id}", ":id"))
        .unwrap_or_else(|| "unmatched".into());
    let mut response = next.run(request).await;
    response.headers_mut().insert(REQUEST_ID_HEADER, header);
    let status = response.status().as_u16();
    let quiet = (method == axum::http::Method::GET || method == axum::http::Method::HEAD)
        && (route == "/api/v1/catalog/classes" || route == "/api/v1/catalog/classes/:id")
        && status < 400;
    if !quiet {
        log_info(&json!({
            "msg": "http request",
            "request_id": id,
            "method": method.as_str(),
            "route": route,
            "status": status,
            "duration_ms": start.elapsed().as_millis() as u64,
        }));
    }
    response
}

pub fn log_info(fields: &Value) {
    log_line("INFO", fields);
}

pub fn log_warn(fields: &Value) {
    log_line("WARN", fields);
}

pub fn log_error(fields: &Value) {
    log_line("ERROR", fields);
}

fn log_line(level: &str, fields: &Value) {
    let mut line = serde_json::Map::new();
    line.insert(
        "time".into(),
        Value::String(
            time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
        ),
    );
    line.insert("level".into(), Value::String(level.into()));
    if let Value::Object(map) = fields {
        for (k, v) in map {
            line.insert(k.clone(), v.clone());
        }
    }
    eprintln!("{}", Value::Object(line));
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Claims {
    user_id: String,
    email: String,
    tenant_id: String,
    role_id: String,
    member_id: String,
    is_parent: bool,
    exp: Option<f64>,
    nbf: Option<f64>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
}

/// Validates an HMAC-signed JWT the way `golang-jwt/v5` does for the Go
/// service: HS256/384/512 only, `exp` must be in the future and `nbf` in the past.
fn parse_token(token: &str, secret: &[u8]) -> Option<Actor> {
    let mut parts = token.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let header: JwtHeader = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
    let algorithm = match header.alg.as_str() {
        "HS256" => ring::hmac::HMAC_SHA256,
        "HS384" => ring::hmac::HMAC_SHA384,
        "HS512" => ring::hmac::HMAC_SHA512,
        _ => return None,
    };
    let signature = URL_SAFE_NO_PAD.decode(s).ok()?;
    let key = ring::hmac::Key::new(algorithm, secret);
    ring::hmac::verify(&key, format!("{h}.{p}").as_bytes(), &signature).ok()?;
    let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs_f64();
    if claims.exp.is_some_and(|exp| now >= exp) {
        return None;
    }
    if claims.nbf.is_some_and(|nbf| now < nbf) {
        return None;
    }
    if claims.user_id.is_empty() || (!claims.is_parent && claims.tenant_id.is_empty()) {
        return None;
    }
    Some(Actor {
        user_id: claims.user_id,
        email: claims.email.trim().to_owned(),
        tenant_id: claims.tenant_id,
        role_id: claims.role_id,
        member_id: claims.member_id,
        is_parent: claims.is_parent,
    })
}

pub fn authenticate_any(
    headers: &HeaderMap,
    secret: &str,
    previous_secret: Option<&str>,
) -> Result<Actor, Response> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let mut split = raw.splitn(2, ' ');
    let scheme = split.next().unwrap_or_default();
    let Some(token) = split.next() else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "Invalid Authorization header",
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "Invalid Authorization header",
        ));
    }
    parse_token(token, secret.as_bytes())
        .or_else(|| {
            previous_secret
                .filter(|prev| !prev.is_empty() && *prev != secret)
                .and_then(|prev| parse_token(token, prev.as_bytes()))
        })
        .ok_or_else(|| error_response(StatusCode::UNAUTHORIZED, "Invalid or expired token"))
}

pub fn parse_uuid(value: &str) -> Option<Uuid> {
    Uuid::parse_str(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(claims: Value, secret: &str, alg: &str) -> String {
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": alg, "typ": "JWT"}).to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let algorithm = match alg {
            "HS384" => ring::hmac::HMAC_SHA384,
            "HS512" => ring::hmac::HMAC_SHA512,
            _ => ring::hmac::HMAC_SHA256,
        };
        let key = ring::hmac::Key::new(algorithm, secret.as_bytes());
        let tag = ring::hmac::sign(&key, format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }

    #[test]
    fn accepts_valid_and_rejects_tampered_tokens() {
        let claims = json!({"user_id": "u", "tenant_id": "t", "exp": 4_102_444_800u64});
        let token = sign(claims.clone(), "s", "HS256");
        assert_eq!(parse_token(&token, b"s").unwrap().tenant_id, "t");
        assert!(parse_token(&token, b"other").is_none());

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        assert!(authenticate_any(&headers, "new", Some("s")).is_ok());
        assert!(authenticate_any(&headers, "new", Some("wrong")).is_err());
        assert!(authenticate_any(&headers, "new", None).is_err());
        assert!(parse_token(&sign(claims, "s", "HS512"), b"s").is_some());
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(r#"{"user_id":"u","tenant_id":"t"}"#)
        );
        assert!(parse_token(&none, b"s").is_none());
    }

    #[test]
    fn rejects_expired_and_tenantless_tokens() {
        let expired = sign(
            json!({"user_id": "u", "tenant_id": "t", "exp": 1}),
            "s",
            "HS256",
        );
        assert!(parse_token(&expired, b"s").is_none());
        let tenantless = sign(json!({"user_id": "u"}), "s", "HS256");
        assert!(parse_token(&tenantless, b"s").is_none());
        let parent = sign(json!({"user_id": "u", "is_parent": true}), "s", "HS256");
        assert!(parse_token(&parent, b"s").unwrap().is_parent);
    }

    #[test]
    fn request_id_validation_matches_go() {
        assert!(valid_request_id("kel-y1-abc.DEF_1"));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id("a b"));
        assert!(!valid_request_id(&"a".repeat(65)));
        assert_eq!(new_request_id().len(), 32);
    }
}
