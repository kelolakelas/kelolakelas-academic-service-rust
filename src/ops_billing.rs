//! Internal billing lookup for the private-request chat projection
//! (Go `pkg/privatechat.Client.Invoice`). Plain HTTP/1 only: the service carries
//! no TLS stack, so an `https://` billing URL fails closed as unavailable.

use std::time::Duration;

use axum::body::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

pub const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 65_536;

#[derive(Serialize)]
pub struct InvoiceScope {
    pub transaction_id: Uuid,
    pub enrollment_id: Uuid,
    pub tenant_id: Uuid,
    pub parent_id: Uuid,
    pub student_id: Uuid,
}

pub struct Invoice {
    pub id: Uuid,
    pub status: String,
    pub checkout_session_url: String,
    /// Parsed instant plus the RFC 3339 text Go re-encodes it as.
    pub expires_at: Option<(OffsetDateTime, String)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentInstructions {
    pub payment_method: Option<String>,
    pub va_number: Option<String>,
    pub qr_string: Option<String>,
    pub app_url: Option<String>,
    pub expires_at: Option<String>,
}

impl PaymentInstructions {
    pub fn from_value(data: &Value) -> Self {
        let field = |key: &str| {
            data.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        Self {
            payment_method: field("payment_method"),
            va_number: field("va_number"),
            qr_string: field("qr_string"),
            app_url: field("app_url"),
            expires_at: field("expires_at"),
        }
    }

    pub fn apply_to(&self, payment: &mut Value) {
        if let Some(obj) = payment.as_object_mut() {
            for (key, value) in [
                ("payment_method", &self.payment_method),
                ("va_number", &self.va_number),
                ("qr_string", &self.qr_string),
                ("app_url", &self.app_url),
                ("expires_at", &self.expires_at),
            ] {
                if let Some(value) = value.as_deref().filter(|s| !s.is_empty()) {
                    obj.insert(key.to_owned(), Value::String(value.to_owned()));
                }
            }
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Missing,
    Unavailable,
}

/// Write-client errors retain only the status/code combinations the Go client
/// treats as permanent; dependency errors never expose a service credential.
#[derive(Debug, PartialEq, Eq)]
pub enum WriteError {
    Missing,
    Conflict,
    VoucherRejected,
    PlatformFeeRejected,
    Unavailable,
}

#[derive(Deserialize)]
struct RawInvoice {
    id: Uuid,
    enrollment_id: Uuid,
    tenant_id: Uuid,
    parent_id: Uuid,
    student_id: Uuid,
    #[serde(default)]
    status: String,
    #[serde(default)]
    checkout_session_url: String,
    #[serde(default)]
    invoice_expires_at: Option<String>,
}

#[derive(Clone)]
pub struct Billing {
    url: String,
    credential: String,
    client: Client<HttpConnector, Full<Bytes>>,
}

impl Billing {
    pub fn new(url: &str, credential: &str) -> Self {
        Self {
            url: url.trim_end_matches('/').to_owned(),
            credential: credential.to_owned(),
            client: Client::builder(TokioExecutor::new()).build_http(),
        }
    }

    /// Checkout and cancellation use Go billing's 40-second request budget;
    /// keep the shorter, independent 5-second chat projection lookup below.
    pub async fn call(
        &self,
        path: &str,
        body: &Value,
        key: Option<&str>,
    ) -> Result<Value, WriteError> {
        let run = async {
            if self.credential.trim().is_empty() {
                return Err(WriteError::Unavailable);
            }
            let mut builder = axum::http::Request::post(format!("{}{path}", self.url))
                .header("content-type", "application/json")
                .header("x-internal-service-credential", &self.credential);
            if let Some(key) = key.filter(|k| !k.is_empty()) {
                builder = builder.header("idempotency-key", key);
            }
            let request = builder
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(body).map_err(|_| WriteError::Unavailable)?,
                )))
                .map_err(|_| WriteError::Unavailable)?;
            let response = self
                .client
                .request(request)
                .await
                .map_err(|_| WriteError::Unavailable)?;
            let status = response.status().as_u16();
            if status == 404 {
                return Err(WriteError::Missing);
            }
            if status == 409 {
                return Err(WriteError::Conflict);
            }
            let bytes = Limited::new(response.into_body(), 1 << 20)
                .collect()
                .await
                .map_err(|_| WriteError::Unavailable)?
                .to_bytes();
            let envelope: Value =
                serde_json::from_slice(&bytes).map_err(|_| WriteError::Unavailable)?;
            if status == 422 {
                return Err(match envelope.get("code").and_then(Value::as_str) {
                    Some("voucher_rejected") => WriteError::VoucherRejected,
                    Some("platform_fee_exceeds_gross") => WriteError::PlatformFeeRejected,
                    _ => WriteError::Unavailable,
                });
            }
            if !(200..300).contains(&status) {
                return Err(WriteError::Unavailable);
            }
            envelope
                .get("data")
                .filter(|data| !data.is_null())
                .cloned()
                .ok_or(WriteError::Unavailable)
        };
        tokio::time::timeout(Duration::from_secs(40), run)
            .await
            .map_err(|_| WriteError::Unavailable)?
    }

    pub async fn instructions(&self, scope: &InvoiceScope) -> Option<PaymentInstructions> {
        if self.credential.trim().is_empty() {
            return None;
        }
        let body = serde_json::to_vec(scope).ok()?;
        let request = axum::http::Request::post(format!(
            "{}/internal/billing/transactions/instructions",
            self.url
        ))
        .header("content-type", "application/json")
        .header("x-internal-service-credential", &self.credential)
        .body(Full::new(Bytes::from(body)))
        .ok()?;
        let response = tokio::time::timeout(Duration::from_secs(3), self.client.request(request))
            .await
            .ok()?
            .ok()?;
        if response.status().as_u16() != 200 {
            return None;
        }
        let bytes = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .ok()?
            .to_bytes();
        let envelope: Value = serde_json::from_slice(&bytes).ok()?;
        if envelope.get("status").and_then(Value::as_str) != Some("success") {
            return None;
        }
        envelope.get("data").map(PaymentInstructions::from_value)
    }

    pub async fn invoice(&self, scope: &InvoiceScope) -> Result<Invoice, Error> {
        if self.credential.trim().is_empty() {
            return Err(Error::Unavailable);
        }
        let data = tokio::time::timeout(TIMEOUT, self.post(scope))
            .await
            .map_err(|_| Error::Unavailable)??;
        let raw: RawInvoice = serde_json::from_value(data).map_err(|_| Error::Unavailable)?;
        if raw.id != scope.transaction_id
            || raw.enrollment_id != scope.enrollment_id
            || raw.tenant_id != scope.tenant_id
            || raw.parent_id != scope.parent_id
            || raw.student_id != scope.student_id
        {
            return Err(Error::Unavailable);
        }
        let expires_at = match raw.invoice_expires_at {
            None => None,
            Some(text) => {
                let at = OffsetDateTime::parse(&text, &Rfc3339).map_err(|_| Error::Unavailable)?;
                Some((at, go_rfc3339_nano(at)))
            }
        };
        Ok(Invoice {
            id: raw.id,
            status: raw.status,
            checkout_session_url: raw.checkout_session_url,
            expires_at,
        })
    }

    async fn post(&self, scope: &InvoiceScope) -> Result<Value, Error> {
        let body = serde_json::to_vec(scope).map_err(|_| Error::Unavailable)?;
        let request = axum::http::Request::post(format!(
            "{}/internal/billing/private-request-invoice",
            self.url
        ))
        .header("content-type", "application/json")
        .header("x-internal-service-credential", &self.credential)
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| Error::Unavailable)?;
        let response = self
            .client
            .request(request)
            .await
            .map_err(|_| Error::Unavailable)?;
        let status = response.status().as_u16();
        if status == 404 {
            return Err(Error::Missing);
        }
        if status != 200 && status != 201 {
            return Err(Error::Unavailable);
        }
        // Go reads through a 64 KiB LimitReader; a longer body fails to decode.
        let bytes = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|_| Error::Unavailable)?
            .to_bytes();
        let envelope: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Unavailable)?;
        if envelope.get("status").and_then(Value::as_str) != Some("success") {
            return Err(Error::Unavailable);
        }
        match envelope.get("data") {
            None | Some(Value::Null) => Err(Error::Unavailable),
            Some(data) => Ok(data.clone()),
        }
    }
}

/// Go `time.Time` JSON encoding (RFC 3339 with trailing fractional zeros trimmed),
/// preserving the offset the billing service sent.
fn go_rfc3339_nano(at: OffsetDateTime) -> String {
    let base = at
        .replace_nanosecond(0)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default();
    if at.nanosecond() == 0 {
        return base;
    }
    let fraction = format!("{:09}", at.nanosecond());
    let fraction = fraction.trim_end_matches('0');
    let split = base.len() - if base.ends_with('Z') { 1 } else { 6 };
    format!("{}.{fraction}{}", &base[..split], &base[split..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_matches_go_encoding() {
        let at = OffsetDateTime::parse("2099-01-01T16:59:59.120Z", &Rfc3339).unwrap();
        assert_eq!(go_rfc3339_nano(at), "2099-01-01T16:59:59.12Z");
        let at = OffsetDateTime::parse("2099-01-01T23:59:59+07:00", &Rfc3339).unwrap();
        assert_eq!(go_rfc3339_nano(at), "2099-01-01T23:59:59+07:00");
    }

    #[test]
    fn payment_instructions_extract_and_apply_additively() {
        let raw = serde_json::json!({
            "payment_method": "SP",
            "va_number": "",
            "qr_string": "000201010212",
            "app_url": "https://app.example.test/qris",
            "expires_at": "2026-12-31T00:00:00Z"
        });
        let instructions = PaymentInstructions::from_value(&raw);
        let mut payment = serde_json::json!({
            "transaction_id": "11111111-1111-4111-8111-111111111111",
            "checkout_session_url": "https://pay.example.test",
            "gross_amount": 100000,
            "status": "pending"
        });
        instructions.apply_to(&mut payment);
        assert_eq!(payment["payment_method"], "SP");
        assert!(payment.get("va_number").is_none());
        assert_eq!(payment["qr_string"], "000201010212");
        assert_eq!(payment["app_url"], "https://app.example.test/qris");
        assert_eq!(payment["expires_at"], "2026-12-31T00:00:00Z");
        assert_eq!(payment["gross_amount"], 100000);
    }
}
