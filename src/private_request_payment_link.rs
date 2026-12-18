//! Go paymentlink.Client and PrivatePaymentLinkUsecase. Read billing with the
//! original caller's authorization, then send the verified invoice to chat
//! using the internal credential. Neither operation creates an invoice.

use std::time::Duration;

use axum::{
    body::Bytes,
    http::{Request, StatusCode},
    response::Response,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::Deserialize;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use super::{Error, NOT_FOUND, Scope, store};
use crate::{
    gojson::go_time,
    http::{error_response, json_response},
    routes::App,
};

const INACTIVE: &str = "Payment link is inactive or unavailable; an existing pending invoice with a valid checkout URL is required";
const UNAVAILABLE: &str = "Payment services are unavailable";

#[derive(Debug)]
enum PeerError {
    Unavailable,
    Inactive,
}

#[derive(Deserialize)]
struct Transaction {
    id: Uuid,
    tenant_id: Uuid,
    parent_id: Uuid,
    student_id: Uuid,
    enrollment_id: Uuid,
    #[serde(default)]
    status: String,
    #[serde(default)]
    checkout_session_url: String,
    invoice_expires_at: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    id: Uuid,
    conversation_id: Uuid,
    sender_user_id: Option<Uuid>,
    #[serde(default)]
    sender_kind: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    client_message_id: String,
    created_at: Option<String>,
}

pub(super) fn valid_checkout(value: &str, strict: bool) -> bool {
    // url::Url accepts/normalizes whitespace, missing slashes and empty userinfo;
    // reject these to avoid the behavior diverging from Go net/url.Parse.
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "https" | "http") || value.contains(['\r', '\n', '\t', '\0']) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains(' ')
        || authority.contains('\\')
    {
        return false;
    }
    if strict && (value.len() > 1800 || value.trim() != value) {
        return false;
    }
    url::Url::parse(value)
        .is_ok_and(|u| u.host_str().is_some() && u.username().is_empty() && u.password().is_none())
}

async fn call(
    client: &Client<HttpConnector, Full<Bytes>>,
    request: Request<Full<Bytes>>,
    created: bool,
) -> Result<Value, PeerError> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let response = client
            .request(request)
            .await
            .map_err(|_| PeerError::Unavailable)?;
        let status = response.status();
        if created && status == StatusCode::CONFLICT {
            return Err(PeerError::Inactive);
        }
        if status != StatusCode::OK && !(created && status == StatusCode::CREATED) {
            return Err(PeerError::Unavailable);
        }
        let bytes = Limited::new(response.into_body(), 1 << 20)
            .collect()
            .await
            .map_err(|_| PeerError::Unavailable)?
            .to_bytes();
        let envelope: Value = serde_json::from_slice(&bytes).map_err(|_| PeerError::Unavailable)?;
        if envelope.get("status").and_then(Value::as_str) != Some("success") {
            return Err(PeerError::Unavailable);
        }
        envelope
            .get("data")
            .filter(|v| !v.is_null())
            .cloned()
            .ok_or(PeerError::Unavailable)
    })
    .await
    .map_err(|_| PeerError::Unavailable)?
}

fn base(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_owned()
}

fn unavailable() -> Response {
    error_response(StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE)
}
fn inactive() -> Response {
    error_response(StatusCode::CONFLICT, INACTIVE)
}

pub(super) async fn send(app: &App, tenant: Uuid, id: Uuid, authorization: &str) -> Response {
    let run = async {
        let mut conn = app.writer.acquire().await.map_err(Error::from)?;
        let req = store::request(&mut conn, Scope::Tenant(tenant), id, false).await?;
        if req.id != id || req.tenant != tenant || req.parent.is_nil() || req.student.is_nil() {
            return Err(NOT_FOUND);
        }
        if req.status != "approved" {
            return Ok(None);
        }
        let key = format!("private-request:{id}");
        let enrollment = store::enrollment(&mut conn, req.parent, &key)
            .await?
            .ok_or(NOT_FOUND)?;
        if enrollment.id.is_nil()
            || enrollment.tenant != tenant
            || enrollment.student != req.student
            || enrollment.class != req.class
            || enrollment.key.as_deref() != Some(&key)
        {
            return Err(NOT_FOUND);
        }
        if enrollment.status != "pending" || enrollment.transaction.is_none_or(|id| id.is_nil()) {
            return Ok(None);
        }
        Ok(Some((req, enrollment)))
    }
    .await;
    let (req, enrollment) = match run {
        Ok(Some(v)) => v,
        Ok(None) => return inactive(),
        Err(error) => return error.response(),
    };
    let transaction_id = enrollment.transaction.unwrap_or_default();
    if !authorization
        .strip_prefix("Bearer ")
        .is_some_and(|s| !s.trim().is_empty())
        || app.internal_credential.trim().is_empty()
    {
        return unavailable();
    }
    let client = Client::builder(TokioExecutor::new()).build_http();
    let get = Request::get(format!(
        "{}/api/v1/billing/transactions/{transaction_id}",
        base("BILLING_SERVICE_URL")
    ))
    .header("authorization", authorization)
    .body(Full::new(Bytes::new()));
    let Ok(get) = get else {
        return unavailable();
    };
    let transaction: Transaction = match call(&client, get, false)
        .await
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
    {
        Some(t) => t,
        None => return unavailable(),
    };
    if transaction.id != transaction_id
        || transaction.tenant_id != tenant
        || transaction.parent_id != req.parent
        || transaction.student_id != req.student
        || transaction.enrollment_id != enrollment.id
    {
        return unavailable();
    }
    let expires = match transaction.invoice_expires_at.as_deref() {
        None => return inactive(),
        Some(text) => match OffsetDateTime::parse(text, &Rfc3339) {
            Ok(at) => at,
            Err(_) => return unavailable(),
        },
    };
    if transaction.status != "pending"
        || expires <= OffsetDateTime::now_utc()
        || !valid_checkout(&transaction.checkout_session_url, true)
    {
        return inactive();
    }
    let body = json!({"request_id":id,"tenant_id":tenant,"parent_user_id":req.parent,"transaction_id":transaction_id,"checkout_session_url":transaction.checkout_session_url,"invoice_expires_at":go_time(expires)});
    let post = Request::post(format!(
        "{}/internal/schedule-request-payment-links",
        base("CHAT_SERVICE_URL")
    ))
    .header("content-type", "application/json")
    .header(
        "x-internal-service-credential",
        app.internal_credential.as_ref(),
    )
    .body(Full::new(Bytes::from(body.to_string())));
    let Ok(post) = post else {
        return unavailable();
    };
    let message: Message = match call(&client, post, true).await {
        Ok(v) => match serde_json::from_value(v) {
            Ok(m) => m,
            Err(_) => return unavailable(),
        },
        Err(PeerError::Inactive) => return inactive(),
        Err(PeerError::Unavailable) => return unavailable(),
    };
    if message.id.is_nil() || message.conversation_id.is_nil() || message.sender_kind != "system" {
        return unavailable();
    }
    let created_at = match message.created_at.as_deref() {
        Some(s) => match OffsetDateTime::parse(s, &Rfc3339) {
            Ok(at) => go_time(at),
            Err(_) => return unavailable(),
        },
        None => "0001-01-01T00:00:00Z".to_owned(),
    };
    let data = json!({"id":message.id,"conversation_id":message.conversation_id,"sender_user_id":message.sender_user_id,
        "sender_kind":message.sender_kind,"body":message.body,"client_message_id":message.client_message_id,"created_at":created_at});
    json_response(
        StatusCode::OK,
        json!({"status":"success","message":"","data":data}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_valid_absolute_checkout() {
        assert!(valid_checkout("https://billing.example/checkout?q=a", true));
        assert!(!valid_checkout("https://u@billing.example/checkout", true));
        assert!(!valid_checkout("https://@billing.example/checkout", true));
        assert!(!valid_checkout("https:///checkout", true));
        assert!(!valid_checkout(" https://billing.example/checkout", true));
        assert!(!valid_checkout("https://billing.example/checkout ", true));
        assert!(!valid_checkout("javascript:alert(1)", true));
    }
}
