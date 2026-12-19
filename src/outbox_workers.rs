//! Durable deliveries shared with the Go runtime. A claim commits before sending;
//! a completion is fenced by the lease token. An interrupted send leaves the row
//! reclaimable using the same immutable event/provider idempotency key.
use std::time::Duration;

use axum::body::Bytes;
use axum::http::Request;
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{ops_routes::non_nil, ops_store};

#[derive(Clone)]
pub struct Sender {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    chat_url: String,
    credential: String,
    api_key: String,
}

impl Sender {
    pub fn new(chat_url: &str, credential: &str, api_key: &str) -> Result<Self, String> {
        // Trust the OS roots, including an operator-installed CA. Never relax
        // peer-name or certificate verification, and never follow redirects.
        // Match the Gateway's ring TLS provider. The deprecation concerns
        // post-quantum support, not disabled certificate verification.
        #[allow(deprecated)]
        let connector = HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .map_err(|_| "could not load system TLS roots")?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            chat_url: chat_url.trim_end_matches('/').into(),
            credential: credential.into(),
            api_key: api_key.into(),
        })
    }

    async fn post(
        &self,
        builder: axum::http::request::Builder,
        body: Value,
        timeout: Duration,
        strict: bool,
    ) -> Option<Value> {
        tokio::time::timeout(timeout, async {
            let request = builder
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(serde_json::to_vec(&body).ok()?)))
                .ok()?;
            let response = self.client.request(request).await.ok()?;
            if !matches!(response.status().as_u16(), 200 | 201) {
                return None;
            }
            let bytes = Limited::new(response.into_body(), 65_536)
                .collect()
                .await
                .ok()?
                .to_bytes();
            if strict {
                serde_json::from_slice(&bytes).ok()
            } else {
                serde_json::Deserializer::from_slice(&bytes)
                    .into_iter::<Value>()
                    .next()?
                    .ok()
            }
        })
        .await
        .ok()
        .flatten()
    }

    async fn notification(&self, n: &Notification) -> bool {
        let key = format!("academic-notification/{}", n.id);
        let (request, body) = match n.channel.as_str() {
            "chat" if !self.chat_url.is_empty() && !self.credential.is_empty() => (
                Request::post(format!("{}/internal/notifications", self.chat_url))
                    .header("x-internal-service-credential", &self.credential),
                json!({"tenant_id":n.tenant,"parent_user_id":n.parent,"body":n.body,"idempotency_key":key}),
            ),
            "email"
                if !self.api_key.is_empty() && !n.sender.is_empty() && !n.recipient.is_empty() =>
            {
                (
                    Request::post("https://api.resend.com/emails")
                        .header("authorization", format!("Bearer {}", self.api_key))
                        .header("idempotency-key", key),
                    json!({"from":n.sender,"to":[n.recipient],"subject":"Pembaruan sesi KelolaKelas","text":n.body}),
                )
            }
            _ => return false,
        };
        let Some(response) = self
            .post(request, body, Duration::from_secs(10), false)
            .await
        else {
            return false;
        };
        let id = if n.channel == "chat" {
            &response["data"]["id"]
        } else {
            &response["id"]
        };
        id.as_str().is_some_and(|id| !id.is_empty())
    }

    async fn private(&self, id: Uuid, event: &ops_store::ChatEvent) -> bool {
        if self.credential.trim().is_empty() {
            return false;
        }
        let request = Request::post(format!("{}/internal/private-request-events", self.chat_url))
            .header("x-internal-service-credential", &self.credential);
        let body = json!({"event_id":id,"request_id":event.request,"tenant_id":event.tenant,"parent_id":event.parent});
        self.post(request, body, Duration::from_secs(30), true)
            .await
            .is_some_and(|r| {
                r["status"] == "success"
                    && r["data"]["id"].as_str().and_then(non_nil).is_some()
                    && matches!(r["data"]["sender_kind"].as_str(), Some("parent" | "member"))
            })
    }
}

struct Notification {
    id: Uuid,
    tenant: Uuid,
    parent: Uuid,
    channel: String,
    recipient: String,
    sender: String,
    body: String,
    attempts: i32,
    token: Uuid,
    first: OffsetDateTime,
}

type NotificationRow = (
    Uuid,
    Uuid,
    Uuid,
    String,
    String,
    String,
    String,
    i32,
    Uuid,
    OffsetDateTime,
);

async fn claim_notification(db: &PgPool, from: &str) -> Result<Option<Notification>, sqlx::Error> {
    let row: Option<NotificationRow> = sqlx::query_as(
        "WITH stale_reminders AS (
         UPDATE parent_notification_outbox o SET status='failed',last_error='reminder_no_longer_eligible',lease_token=NULL
         WHERE o.status IN ('pending','sending') AND o.available_at<=now()
         AND EXISTS (SELECT 1 FROM session_reminder_enrollments m WHERE m.event_id=o.event_id)
         AND NOT EXISTS (
          SELECT 1 FROM session_reminder_enrollments m
          JOIN class_sessions cs ON cs.id=m.session_id AND cs.status='scheduled' AND cs.deleted_at IS NULL
          JOIN classes c ON c.id=cs.class_id AND c.tenant_id=o.tenant_id AND c.deleted_at IS NULL
          JOIN enrollments e ON e.id=m.enrollment_id AND e.class_id=c.id AND e.tenant_id=c.tenant_id AND e.status='active' AND e.deleted_at IS NULL
          JOIN students st ON st.id=e.student_id AND st.parent_id=o.parent_id AND st.deleted_at IS NULL
          WHERE m.event_id=o.event_id
           AND (o.channel='chat' OR nullif(btrim(e.parent_email),'') IS NOT NULL)
           AND (CASE WHEN cs.enrollment_id IS NOT NULL THEN e.id=cs.enrollment_id ELSE e.schedule_id=notification_cohort_schedule(cs.id) END)
         ) RETURNING o.id
         ), candidate AS (
         SELECT id FROM parent_notification_outbox WHERE status IN ('pending','sending') AND available_at<=now()
         AND id NOT IN (SELECT id FROM stale_reminders)
         ORDER BY available_at,created_at,id FOR UPDATE SKIP LOCKED LIMIT 1
         ) UPDATE parent_notification_outbox o SET status='sending',attempts=attempts+1,
         lease_token=$1,available_at=now()+interval '60 seconds',first_attempt_at=coalesce(first_attempt_at,now()),
         sender_email=CASE WHEN sender_email='' THEN $2 ELSE sender_email END
         FROM candidate WHERE o.id=candidate.id RETURNING o.id,o.tenant_id,o.parent_id,o.channel,o.recipient_email,o.sender_email,o.body,o.attempts,o.lease_token,o.first_attempt_at",
    ).bind(Uuid::new_v4()).bind(from).fetch_optional(db).await?;
    Ok(row.map(
        |(id, tenant, parent, channel, recipient, sender, body, attempts, token, first)| {
            Notification {
                id,
                tenant,
                parent,
                channel,
                recipient,
                sender,
                body,
                attempts,
                token,
                first,
            }
        },
    ))
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    status: &'static str,
    code: &'static str,
    delay: i32,
}
impl Outcome {
    fn sent() -> Self {
        Self {
            status: "sent",
            code: "",
            delay: 0,
        }
    }
    fn failure(attempts: i32, private: bool, code: &'static str) -> Self {
        let delay = 5
            * (1 << attempts
                .saturating_sub(1)
                .clamp(0, if private { 9 } else { 10 }));
        let exhausted = attempts >= 12;
        Self {
            status: if exhausted { "failed" } else { "pending" },
            code: if exhausted && !private {
                "retry_exhausted"
            } else {
                code
            },
            delay: if private { delay } else { delay.min(3600) },
        }
    }
    fn exhausted() -> Self {
        Self {
            status: "failed",
            code: "retry_exhausted",
            delay: 0,
        }
    }
}

fn expired(n: &Notification, now: OffsetDateTime) -> bool {
    n.attempts > 12 || (n.channel == "email" && now - n.first >= time::Duration::hours(23))
}

pub async fn notifications(db: &PgPool, sender: &Sender, from: &str) -> Result<(), sqlx::Error> {
    for _ in 0..100 {
        let Some(n) = claim_notification(db, from).await? else {
            break;
        };
        let outcome = if expired(&n, OffsetDateTime::now_utc()) {
            Outcome::exhausted()
        } else if sender.notification(&n).await {
            Outcome::sent()
        } else {
            Outcome::failure(n.attempts, false, "delivery_unconfirmed")
        };
        sqlx::query("UPDATE parent_notification_outbox SET status=$1,last_error=$2,available_at=now()+($3 * interval '1 second'),lease_token=NULL,
            sent_at=CASE WHEN $1='sent' THEN now() ELSE sent_at END WHERE id=$4 AND status='sending' AND lease_token=$5")
            .bind(outcome.status).bind(outcome.code).bind(outcome.delay).bind(n.id).bind(n.token).execute(db).await?;
        crate::http::log_info(
            &json!({"msg":"parent notification delivery","outbox_id":n.id,"channel":n.channel,"status":outcome.status,"attempt":n.attempts,"code":outcome.code}),
        );
    }
    Ok(())
}

async fn claim_private(db: &PgPool) -> Result<Option<(Uuid, Uuid, i32)>, sqlx::Error> {
    sqlx::query_as("WITH next AS (
        SELECT o.event_id FROM private_request_chat_outbox o JOIN private_request_chat_events e ON e.id=o.event_id
        WHERE o.status IN ('pending','sending') AND o.available_at<=now()
        AND NOT EXISTS (SELECT 1 FROM private_request_chat_events older JOIN private_request_chat_outbox prior ON prior.event_id=older.id
         WHERE older.request_id=e.request_id AND older.version<e.version AND prior.status IN ('pending','sending','failed'))
        ORDER BY o.created_at,o.event_id FOR UPDATE OF o SKIP LOCKED LIMIT 1
        ) UPDATE private_request_chat_outbox o SET status='sending',attempts=attempts+1,lease_token=$1,available_at=now()+interval '90 seconds'
        FROM next WHERE o.event_id=next.event_id RETURNING o.event_id,o.lease_token,o.attempts")
        .bind(Uuid::new_v4()).fetch_optional(db).await
}

async fn private_delivery(db: &PgPool, sender: &Sender, id: Uuid) -> Result<(), &'static str> {
    const UNCONFIRMED: &str = "delivery_unconfirmed";
    let event = ops_store::chat_event(db, id)
        .await
        .map_err(|_| UNCONFIRMED)?
        .ok_or(UNCONFIRMED)?;
    if ops_store::chat_subject_count(db, &event)
        .await
        .map_err(|_| UNCONFIRMED)?
        != 1
    {
        return Err(UNCONFIRMED);
    }
    if matches!(event.kind.as_str(), "approved" | "recommendation_accepted") {
        let (status, version) = ops_store::request_decision(db, event.request)
            .await
            .map_err(|_| UNCONFIRMED)?
            .ok_or(UNCONFIRMED)?;
        if status != "approved" || version != event.version {
            return Err("invoice_or_decision_not_ready");
        }
    }
    // Chat fetches the authoritative projection (including invoice) by event ID.
    if sender.private(id, &event).await {
        Ok(())
    } else {
        Err(UNCONFIRMED)
    }
}

pub async fn private_chat(db: &PgPool, sender: &Sender) -> Result<(), sqlx::Error> {
    for _ in 0..50 {
        let Some((id, token, attempts)) = claim_private(db).await? else {
            break;
        };
        let result = if attempts > 12 {
            Err("delivery_unconfirmed")
        } else {
            private_delivery(db, sender, id).await
        };
        let outcome = match result {
            Ok(()) => Outcome::sent(),
            Err(code) => Outcome::failure(attempts, true, code),
        };
        sqlx::query("UPDATE private_request_chat_outbox SET status=$1,last_error=$2,available_at=now()+($3 * interval '1 second'),lease_token=NULL,
            sent_at=CASE WHEN $1='sent' THEN now() ELSE sent_at END WHERE event_id=$4 AND status='sending' AND lease_token=$5")
            .bind(outcome.status).bind(outcome.code).bind(outcome.delay).bind(id).bind(token).execute(db).await?;
        crate::http::log_info(
            &json!({"msg":"private request chat delivery","event_id":id,"attempt":attempts,"status":outcome.status,"code":outcome.code}),
        );
    }
    Ok(())
}

pub async fn requeue(db: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("UPDATE private_request_chat_outbox SET status='pending',attempts=0,last_error='',available_at=now(),lease_token=NULL WHERE event_id=$1 AND status='failed'")
        .bind(id).execute(db).await?;
    Ok(result.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_budget_and_error_codes() {
        assert_eq!(
            Outcome::failure(1, false, "delivery_unconfirmed"),
            Outcome {
                status: "pending",
                code: "delivery_unconfirmed",
                delay: 5
            }
        );
        assert_eq!(
            Outcome::failure(12, false, "delivery_unconfirmed"),
            Outcome {
                status: "failed",
                code: "retry_exhausted",
                delay: 3600
            }
        );
        assert_eq!(
            Outcome::failure(12, true, "invoice_or_decision_not_ready"),
            Outcome {
                status: "failed",
                code: "invoice_or_decision_not_ready",
                delay: 2560
            }
        );
    }
    #[test]
    fn expired_email_key_is_never_resent() {
        let now = OffsetDateTime::now_utc();
        let mut n = Notification {
            id: Uuid::nil(),
            tenant: Uuid::nil(),
            parent: Uuid::nil(),
            channel: "email".into(),
            recipient: String::new(),
            sender: String::new(),
            body: String::new(),
            attempts: 12,
            token: Uuid::nil(),
            first: now - time::Duration::hours(23),
        };
        assert!(expired(&n, now));
        n.channel = "chat".into();
        assert!(!expired(&n, now));
        n.attempts = 13;
        assert!(expired(&n, now));
    }
}
