//! KEL-263 private schedule request mutations, ported from Go b5b197a.
//! The request row serializes decisions and the purchase transaction includes
//! the enrollment, private schedules, sessions, and immutable chat event.
//! Remote billing and chat I/O never runs while that row is locked.

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    gojson::{self, BindError, Decoder, Obj, Violations},
    http::{self, Actor, RequestId, json_response},
    ops_billing::WriteError,
    ops_routes::{Guard, guard, internal, non_nil, permission, tenant_context},
    ops_store::Scope,
    routes::App,
};

#[path = "private_request_payment_link.rs"]
mod payment_link;
#[path = "private_request_store.rs"]
mod store;

const NOT_FOUND: Error = Error::Domain(404, "Schedule request or class not found", "");
const STUDENT: Error = Error::Domain(404, "Student not found for parent", "");
const TRANSITION: Error = Error::Domain(409, "schedule request is no longer pending", "");
const SLOTS: Error = Error::Domain(
    422,
    "slots must have valid non-overlapping times with end_time after start_time",
    "",
);
const REQUIRED: Error = Error::Domain(
    422,
    "choose valid proposal slots and send the proposal snapshot before approval",
    "private_selection_required",
);
const STALE: Error = Error::Domain(
    409,
    "proposal or slot limit changed; reload the request before approval",
    "private_selection_stale",
);
const SELECTION_CONFLICT: Error = Error::Domain(
    409,
    "approval already materialized with a different slot selection",
    "private_selection_conflict",
);
const LIMIT: Error = Error::Domain(
    422,
    "selected weekly slots exceed the current private_slot_limit; submit a smaller recommendation",
    "",
);
const DUPLICATE: Error = Error::Domain(
    409,
    "student already has a pending or active enrollment in this class",
    "",
);
const PENDING_DUPLICATE: Error = Error::Domain(
    409,
    "student already has a pending schedule request for this class",
    "",
);
const CLASS_REQUIRED: Error = Error::Domain(422, "schedule requests require a private class", "");
const CLASS_CLOSED: Error = Error::Domain(422, "class is not enrollable", "");
const CHAT_ACTOR: Error = Error::Domain(403, "verified private request actor required", "");
const FEE: Error = Error::Domain(
    422,
    "Biaya platform melebihi jumlah pembayaran",
    "platform_fee_exceeds_gross",
);

#[derive(Debug)]
enum Error {
    Domain(u16, &'static str, &'static str),
    Internal,
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        if matches!(error, sqlx::Error::RowNotFound) {
            return NOT_FOUND;
        }
        if let sqlx::Error::Database(db) = &error
            && db.code().as_deref() == Some("23505")
        {
            match db.constraint() {
                Some("idx_private_request_pending_student_class") => return PENDING_DUPLICATE,
                Some("idx_student_class_active") => return DUPLICATE,
                _ => {}
            }
        }
        internal("private schedule request", &error);
        Self::Internal
    }
}

impl Error {
    fn response(self) -> Response {
        let (status, message, code) = match self {
            Self::Domain(status, message, code) => (status, message, code),
            Self::Internal => (500, "Failed to process schedule request", ""),
        };
        json_response(
            StatusCode::from_u16(status).unwrap(),
            json!({"status":"error", "message":message, "code":code, "data":null}),
        )
    }
}

fn bare_error(code: u16, message: &str) -> Response {
    json_response(
        StatusCode::from_u16(code).unwrap(),
        json!({"status":"error", "message":message}),
    )
}

fn ok(code: StatusCode, data: Value) -> Response {
    json_response(code, json!({"status":"success", "data":data}))
}

fn result(code: StatusCode, data: Result<Value, Error>) -> Response {
    match data {
        Ok(data) => ok(code, data),
        Err(error) => error.response(),
    }
}

fn parent(actor: &Actor) -> Result<Uuid, Response> {
    if actor.is_parent
        && let Some(id) = non_nil(&actor.user_id)
    {
        Ok(id)
    } else {
        Err(bare_error(403, "Parent authentication is required"))
    }
}

fn request_id(id: &str) -> Result<Uuid, Response> {
    non_nil(id).ok_or_else(|| bare_error(400, "Invalid schedule request ID"))
}

async fn admin(app: &App, headers: &HeaderMap, request: &RequestId) -> Result<Actor, Response> {
    guard(app, headers, request, Guard::Require("enrollment:update")).await
}

pub fn router() -> Router<App> {
    Router::new()
        .route(
            "/api/v1/catalog/classes/{class_id}/schedule-requests",
            post(create),
        )
        .route("/api/v1/schedule-requests/{id}/approve", post(approve))
        .route("/api/v1/schedule-requests/{id}/reject", post(reject))
        .route(
            "/api/v1/schedule-requests/{id}/recommendation/accept",
            post(accept_recommendation),
        )
        .route(
            "/api/v1/schedule-requests/{id}/recommendation/decline",
            post(decline_recommendation),
        )
        .route("/api/v1/schedule-requests/{id}/cancel", post(cancel))
        .route(
            "/api/v1/schedule-requests/{id}/send-payment-link",
            post(send_payment_link),
        )
}

// ----- Bind and validate exactly the Go domain's DTOs. -----

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Slot {
    day_of_week: i64,
    start_time: String,
    end_time: String,
}

fn slot_fields(d: &mut Decoder, obj: &Obj) -> Slot {
    Slot {
        day_of_week: obj
            .int(d, "day_of_week", "int", i64::MIN, i64::MAX)
            .unwrap_or_default(),
        start_time: obj.string(d, "start_time").unwrap_or_default(),
        end_time: obj.string(d, "end_time").unwrap_or_default(),
    }
}

fn array_slots(d: &mut Decoder, obj: &Obj, name: &str) -> Option<Vec<Slot>> {
    obj.array(d, name, "[]domain.PrivateScheduleSlot").map(|items| {
        items.iter().map(|raw| {
            if raw.get() == "null" {
                return Slot::default();
            }
            match gojson::object(raw, "PrivateScheduleSlot") {
                Some(obj) => slot_fields(d, &obj),
                None => {
                    d.save("json: cannot unmarshal value into Go value of type domain.PrivateScheduleSlot".into());
                    Slot::default()
                }
            }
        }).collect()
    })
}

#[derive(Default)]
struct Create {
    student: Uuid,
    billing_cycle: String,
    payment_method: String,
    slots: Option<Vec<Slot>>,
    note: Option<String>,
}

fn bind_create(body: &[u8]) -> Result<Create, BindError> {
    let mut d = Decoder::new();
    let req = match gojson::decode_body(
        body,
        "CreatePrivateScheduleRequest",
        "domain.CreatePrivateScheduleRequest",
    )? {
        Some(obj) => Create {
            student: obj.uuid(&mut d, "student_id").unwrap_or_default(),
            billing_cycle: obj.string(&mut d, "billing_cycle").unwrap_or_default(),
            payment_method: obj.string(&mut d, "payment_method").unwrap_or_default(),
            slots: array_slots(&mut d, &obj, "slots"),
            note: obj.string(&mut d, "note"),
        },
        None => Create::default(),
    };
    d.finish()?;
    let mut v = Violations::default();
    let key = "CreatePrivateScheduleRequest";
    if req.student.is_nil() {
        v.add(&format!("{key}.StudentID"), "StudentID", "required");
    }
    if req.billing_cycle.is_empty() {
        v.add(&format!("{key}.BillingCycle"), "BillingCycle", "required");
    } else if !matches!(
        req.billing_cycle.as_str(),
        "monthly" | "quarterly" | "yearly"
    ) {
        v.add(&format!("{key}.BillingCycle"), "BillingCycle", "oneof");
    }
    if payment_method(&req.payment_method).is_err() {
        v.add(&format!("{key}.PaymentMethod"), "PaymentMethod", "oneof");
    }
    match req.slots.as_ref() {
        None => v.add(&format!("{key}.Slots"), "Slots", "required"),
        Some(slots) if slots.is_empty() => v.add(&format!("{key}.Slots"), "Slots", "min"),
        Some(slots) => {
            for (i, s) in slots.iter().enumerate() {
                let prefix = format!("{key}.Slots[{i}]");
                if s.day_of_week == 0 {
                    v.add(&format!("{prefix}.DayOfWeek"), "DayOfWeek", "required");
                } else if s.day_of_week < 1 {
                    v.add(&format!("{prefix}.DayOfWeek"), "DayOfWeek", "min");
                } else if s.day_of_week > 7 {
                    v.add(&format!("{prefix}.DayOfWeek"), "DayOfWeek", "max");
                }
                if s.start_time.is_empty() {
                    v.add(&format!("{prefix}.StartTime"), "StartTime", "required");
                }
                if s.end_time.is_empty() {
                    v.add(&format!("{prefix}.EndTime"), "EndTime", "required");
                }
            }
        }
    }
    if req.note.as_ref().is_some_and(|n| gojson::runes(n) > 2000) {
        v.add(&format!("{key}.Note"), "Note", "max");
    }
    v.finish()?;
    Ok(req)
}

#[derive(Default)]
struct Reject {
    reason: Option<String>,
    recommended: Option<Vec<Slot>>,
}

fn bind_reject(body: &[u8]) -> Result<Reject, BindError> {
    if body.is_empty() {
        return Ok(Reject::default());
    }
    let mut d = Decoder::new();
    let req = match gojson::decode_body(
        body,
        "RejectPrivateScheduleRequest",
        "domain.RejectPrivateScheduleRequest",
    )? {
        Some(obj) => Reject {
            reason: obj.string(&mut d, "reason"),
            recommended: array_slots(&mut d, &obj, "recommended_slots"),
        },
        None => Reject::default(),
    };
    d.finish()?;
    let mut v = Violations::default();
    if req.reason.as_ref().is_some_and(|r| gojson::runes(r) > 2000) {
        v.add("RejectPrivateScheduleRequest.Reason", "Reason", "max");
    }
    v.finish()?;
    Ok(Reject {
        reason: req.reason.map(|r| r.trim().to_owned()),
        ..req
    })
}

#[derive(Default)]
struct Approval {
    indexes: Vec<i64>,
    snapshot: Vec<Slot>,
    expected_limit: Option<i64>,
}

fn bind_approval(body: &[u8]) -> Result<Option<Approval>, BindError> {
    if body.is_empty() {
        return Ok(None);
    }
    let mut d = Decoder::new();
    let req = match gojson::decode_body(
        body,
        "ApprovePrivateScheduleRequest",
        "domain.ApprovePrivateScheduleRequest",
    )? {
        Some(obj) => {
            let indexes = obj.array(&mut d, "selected_slot_indexes", "[]int").unwrap_or_default().iter().map(|raw| {
                if raw.get() == "null" { return 0; }
                raw.get().parse::<i64>().unwrap_or_else(|_| {
                    d.save("json: cannot unmarshal value into Go struct field ApprovePrivateScheduleRequest.selected_slot_indexes of type int".into());
                    0
                })
            }).collect();
            Approval {
                indexes,
                snapshot: array_slots(&mut d, &obj, "proposal_snapshot").unwrap_or_default(),
                expected_limit: obj.int(
                    &mut d,
                    "expected_private_slot_limit",
                    "int",
                    i64::MIN,
                    i64::MAX,
                ),
            }
        }
        None => Approval::default(),
    };
    d.finish()?;
    Ok(Some(req))
}

fn payment_method(method: &str) -> Result<&str, Error> {
    match method {
        "" => Ok("VC"),
        "VC" | "VA" | "BC" | "SP" | "NQ" => Ok(method),
        _ => Err(Error::Domain(400, "invalid payment method", "")),
    }
}

fn valid_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 8
        && b[2] == b':'
        && b[5] == b':'
        && [0, 1, 3, 4, 6, 7].iter().all(|&i| b[i].is_ascii_digit())
        && &b[..2] < b"24".as_slice()
        && &b[3..5] < b"60".as_slice()
        && &b[6..8] < b"60".as_slice()
}

fn validate_slots(slots: &[Slot]) -> Result<(), Error> {
    if slots.is_empty() || slots.len() > 50 {
        return Err(SLOTS);
    }
    let mut sorted = Vec::with_capacity(slots.len());
    for s in slots {
        if !(1..=7).contains(&s.day_of_week)
            || !valid_time(&s.start_time)
            || !valid_time(&s.end_time)
            || s.start_time >= s.end_time
        {
            return Err(SLOTS);
        }
        sorted.push(s);
    }
    sorted.sort_by(|a, b| (a.day_of_week, &a.start_time).cmp(&(b.day_of_week, &b.start_time)));
    if sorted.windows(2).any(|pair| {
        pair[0].day_of_week == pair[1].day_of_week && pair[1].start_time < pair[0].end_time
    }) {
        return Err(SLOTS);
    }
    Ok(())
}

fn select_slots(
    proposal: &[Slot],
    approved: Option<&[Slot]>,
    approval: Option<&Approval>,
) -> Result<Vec<Slot>, Error> {
    let Some(approval) = approval else {
        return Ok(approved
            .filter(|s| !s.is_empty())
            .unwrap_or(proposal)
            .to_vec());
    };
    if approval.snapshot != proposal {
        return Err(STALE);
    }
    if approval.indexes.is_empty() {
        return Err(REQUIRED);
    }
    let mut chosen = vec![false; proposal.len()];
    for &index in &approval.indexes {
        let flag = usize::try_from(index)
            .ok()
            .and_then(|i| chosen.get_mut(i))
            .ok_or(REQUIRED)?;
        if *flag {
            return Err(REQUIRED);
        }
        *flag = true;
    }
    Ok(proposal
        .iter()
        .zip(chosen)
        .filter(|(_, include)| *include)
        .map(|(s, _)| s.clone())
        .collect())
}

fn check_limit(slots: &[Slot], limit: Option<i32>) -> Result<(), Error> {
    if limit.is_some_and(|limit| slots.len() as i64 > i64::from(limit)) {
        Err(LIMIT)
    } else {
        Ok(())
    }
}

// ----- Route handlers (auth and permission precede UUID and body validation). -----

async fn create(
    State(app): State<App>,
    Path(class): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match http::authenticate_any(&headers, &app.jwt, app.jwt_previous.as_deref()) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let parent = match parent(&actor) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(class) = non_nil(&class) else {
        return bare_error(400, "Invalid class ID");
    };
    let req = match bind_create(&body) {
        Ok(req) => req,
        Err(e) => return bare_error(400, &format!("Invalid schedule request: {}", e.0)),
    };
    result(
        StatusCode::CREATED,
        create_request(&app, &actor, parent, class, req).await,
    )
}

async fn approve(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admin(&app, &headers, &request).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tenant = match tenant_context(&actor) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let id = match request_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let approval = match bind_approval(&body) {
        Ok(a) => a,
        Err(_) => return bare_error(400, "Invalid approval selection"),
    };
    result(
        StatusCode::OK,
        purchase(&app, &actor, Scope::Tenant(tenant), id, approval.as_ref()).await,
    )
}

async fn reject(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admin(&app, &headers, &request).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tenant = match tenant_context(&actor) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let id = match request_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    // Gin's reject handler binds only with a known positive ContentLength.
    let body =
        if headers.contains_key("transfer-encoding") && !headers.contains_key("content-length") {
            &[]
        } else {
            &body[..]
        };
    let req = match bind_reject(body) {
        Ok(r) => r,
        Err(_) => return bare_error(400, "Invalid rejection request"),
    };
    result(
        StatusCode::OK,
        reject_request(&app, &actor, tenant, id, req).await,
    )
}

async fn accept_recommendation(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match http::authenticate_any(&headers, &app.jwt, app.jwt_previous.as_deref()) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let parent = match parent(&actor) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let id = match request_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    result(
        StatusCode::OK,
        purchase(&app, &actor, Scope::Parent(parent), id, None).await,
    )
}

async fn decline_recommendation(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    parent_transition(&app, &headers, &id, true).await
}

async fn cancel(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    parent_transition(&app, &headers, &id, false).await
}

async fn parent_transition(app: &App, headers: &HeaderMap, id: &str, decline: bool) -> Response {
    let actor = match http::authenticate_any(headers, &app.jwt, app.jwt_previous.as_deref()) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let parent = match parent(&actor) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let id = match request_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    result(
        StatusCode::OK,
        store::parent_transition(&app.writer, parent, id, decline).await,
    )
}

async fn send_payment_link(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admin(&app, &headers, &request).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(r) = permission(&app, &actor, &request, Guard::Require("chat:manage")).await {
        return r;
    }
    let tenant = match tenant_context(&actor) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let id = match request_id(&id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if !body.is_empty() {
        return http::error_response(
            StatusCode::BAD_REQUEST,
            "This endpoint accepts no request body",
        );
    }
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    payment_link::send(&app, tenant, id, authorization).await
}

// ----- Use case transaction boundaries. -----

async fn create_request(
    app: &App,
    actor: &Actor,
    parent: Uuid,
    class_id: Uuid,
    req: Create,
) -> Result<Value, Error> {
    let slots = req.slots.unwrap_or_default();
    validate_slots(&slots)?;
    let method = payment_method(&req.payment_method)?;
    let mut conn = app.writer.acquire().await?;
    store::student_owner(&mut conn, req.student, parent, false).await?;
    let class = store::class(&mut conn, class_id, None, None).await?;
    class.enrollable()?;
    drop(conn);

    let mut tx = app.writer.begin().await?;
    // Same SHARE lock order as Go Create: student then class.
    store::student_owner(&mut tx, req.student, parent, true).await?;
    let locked = store::class(&mut tx, class_id, Some(class.tenant), Some(false)).await?;
    locked.enrollable()?;
    store::reject_live(&mut tx, req.student, class_id).await?;
    let request = store::create(
        &mut tx,
        store::NewRequest {
            tenant: class.tenant,
            class: class_id,
            student: req.student,
            parent,
            email: actor.email.trim(),
            billing_cycle: &req.billing_cycle,
            payment_method: method,
            slots: &slots,
            note: req.note.as_deref(),
        },
    )
    .await?;
    store::capture(&mut tx, actor, &request, "created", false).await?;
    tx.commit().await?;
    Ok(request.response())
}

async fn reject_request(
    app: &App,
    actor: &Actor,
    tenant: Uuid,
    id: Uuid,
    req: Reject,
) -> Result<Value, Error> {
    if let Some(slots) = &req.recommended {
        validate_slots(slots)?;
    }
    let mut tx = app.writer.begin().await?;
    let existing = store::request(&mut tx, Scope::Tenant(tenant), id, true).await?;
    if let Some(slots) = &req.recommended {
        let class = store::class(&mut tx, existing.class, None, Some(true)).await?;
        if class.tenant != tenant {
            return Err(NOT_FOUND);
        }
        check_limit(slots, class.slot_limit)?;
    }
    if existing.status != "pending" {
        return Err(TRANSITION);
    }
    let rejected = store::reject(
        &mut tx,
        &existing,
        req.reason.as_deref(),
        req.recommended.as_deref(),
    )
    .await?;
    store::capture(&mut tx, actor, &rejected, "rejected", true).await?;
    tx.commit().await?;
    Ok(rejected.response())
}

async fn prepare_purchase(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    scope: Scope,
    id: Uuid,
    approval: Option<&Approval>,
    key: &str,
) -> Result<(store::Request, store::Enrollment), Error> {
    let recommendation = matches!(scope, Scope::Parent(_));
    let mut req = store::request(tx, scope, id, true).await?;
    req.payment_method = payment_method(&req.payment_method)?.to_owned();
    let has_recommendation = req.recommended.as_ref().is_some_and(|s| !s.is_empty());
    if recommendation {
        if !has_recommendation || !matches!(req.status.as_str(), "rejected" | "approved") {
            return Err(TRANSITION);
        }
    } else if has_recommendation || !matches!(req.status.as_str(), "pending" | "approved") {
        return Err(TRANSITION);
    }

    let selected = if recommendation {
        req.recommended.clone().unwrap_or_default()
    } else {
        select_slots(&req.slots, req.approved.as_deref(), approval)?
    };
    let approved = req.approved.as_ref().filter(|s| !s.is_empty());
    if !recommendation
        && approval.is_some()
        && (approved.is_some_and(|s| &selected != s)
            || (req.status == "approved" && approved.is_none() && selected != req.slots))
    {
        return Err(SELECTION_CONFLICT);
    }

    let existing = store::enrollment(tx, req.parent, key).await?;
    if req.status == "approved" {
        let enrollment = existing.ok_or(NOT_FOUND)?;
        if enrollment.status == "dropped" && !enrollment.fee_rejected() {
            return Err(TRANSITION);
        }
        return Ok((req, enrollment));
    }
    if let Some(mut enrollment) = existing {
        if !recommendation && approval.is_some() && approved.is_none() && selected != req.slots {
            return Err(SELECTION_CONFLICT);
        }
        if !(enrollment.status == "pending" && enrollment.transaction.is_none()) {
            if !enrollment.fee_rejected() {
                return Err(TRANSITION);
            }
            store::restore_enrollment(tx, enrollment.id).await?;
            enrollment.status = "pending".into();
            enrollment.payment_status = "pending".into();
        }
        store::approve(tx, actor, &req).await?;
        return Ok((req, enrollment));
    }

    let class = store::class(tx, req.class, None, Some(true)).await?;
    if class.tenant != req.tenant {
        return Err(NOT_FOUND);
    }
    class.enrollable()?;
    // Go collapses every student lookup failure here into the ownership error.
    store::student_owner(tx, req.student, req.parent, false)
        .await
        .map_err(|_| STUDENT)?;
    if !recommendation {
        if approval.is_none() && class.slot_limit.is_some() {
            return Err(REQUIRED);
        }
        if approval.is_some_and(|a| a.expected_limit != class.slot_limit.map(i64::from)) {
            return Err(STALE);
        }
    }
    validate_slots(&selected)?;
    check_limit(&selected, class.slot_limit)?;
    if !recommendation {
        store::save_approved(tx, &req, &selected).await?;
        req.approved = Some(selected.clone());
    }
    store::reject_live(tx, req.student, req.class).await?;
    let enrollment = store::new_enrollment(tx, &req, class.price, key).await?;
    store::create_schedules(tx, req.class, enrollment.id, &selected).await?;
    store::approve(tx, actor, &req).await?;
    Ok((req, enrollment))
}

async fn purchase(
    app: &App,
    actor: &Actor,
    scope: Scope,
    id: Uuid,
    approval: Option<&Approval>,
) -> Result<Value, Error> {
    let key = format!("private-request:{id}");
    let mut tx = app.writer.begin().await?;
    let (req, mut enrollment) = prepare_purchase(&mut tx, actor, scope, id, approval, &key).await?;
    tx.commit().await?;

    if enrollment.fee_rejected() {
        return Err(FEE);
    }
    if enrollment.transaction.is_some() && enrollment.checkout.is_some() {
        return Ok(enrollment.response());
    }

    // Only after commit: retries can request the very same invoice, even if the
    // first network call timed out. Keep the request-derived key in both places.
    let class_name = sqlx::query_scalar::<_, String>(
        "SELECT name FROM classes WHERE id=$1 AND deleted_at IS NULL",
    )
    .bind(req.class)
    .fetch_one(&app.writer)
    .await?;
    let mut body = json!({"tenant_id":req.tenant, "student_id":req.student, "class_id":req.class,
        "enrollment_id":enrollment.id, "parent_id":req.parent, "billing_cycle":req.billing_cycle,
        "subtotal_amount":enrollment.gross, "idempotency_key":key, "title":class_name,
        "payment_method":req.payment_method, "private_schedule_request":true});
    if !req.email.is_empty() {
        body["sender_email"] = json!(req.email);
    }
    let data = match app
        .billing
        .call("/internal/billing/transactions", &body, Some(&key))
        .await
    {
        Ok(data) => data,
        Err(WriteError::PlatformFeeRejected) => {
            store::drop_rejected(&app.writer, enrollment.id, "platform_fee_rejected").await?;
            let mut tx = app.writer.begin().await?;
            let current = store::request(&mut tx, scope, id, true).await?;
            if store::enrollment(&mut tx, req.parent, &key)
                .await?
                .ok_or(NOT_FOUND)?
                .fee_rejected()
            {
                store::reopen(&mut tx, &current, matches!(scope, Scope::Parent(_))).await?;
            }
            tx.commit().await?;
            return Err(FEE);
        }
        Err(WriteError::VoucherRejected) => {
            store::drop_rejected(&app.writer, enrollment.id, "voucher_rejected").await?;
            return Err(Error::Internal);
        }
        Err(_) => return Err(Error::Internal),
    };
    let transaction = data
        .get("transaction_id")
        .and_then(Value::as_str)
        .and_then(non_nil)
        .ok_or(Error::Internal)?;
    let checkout = data
        .get("checkout_session_url")
        .and_then(Value::as_str)
        .filter(|url| payment_link::valid_checkout(url, false))
        .ok_or(Error::Internal)?;
    let instructions = crate::ops_billing::PaymentInstructions::from_value(&data);
    if !store::save_payment(&app.writer, enrollment.id, transaction, checkout).await? {
        let mut conn = app.writer.acquire().await?;
        let current = store::enrollment(&mut conn, req.parent, &key)
            .await?
            .ok_or(Error::Internal)?;
        if current.transaction != Some(transaction) || current.checkout.as_deref() != Some(checkout)
        {
            return Err(Error::Internal);
        }
        return Ok(current.response_with(&instructions));
    }
    enrollment.transaction = Some(transaction);
    enrollment.checkout = Some(checkout.into());
    Ok(enrollment.response_with(&instructions))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn slot(day: i64, start: &str, end: &str) -> Slot {
        Slot {
            day_of_week: day,
            start_time: start.into(),
            end_time: end.into(),
        }
    }

    #[test]
    fn exact_time_and_overlap_validation() {
        assert!(
            validate_slots(&[
                slot(1, "09:00:00", "10:00:00"),
                slot(1, "10:00:00", "11:00:00")
            ])
            .is_ok()
        );
        for slots in [
            vec![],
            vec![slot(1, "09:00", "10:00:00")],
            vec![slot(1, "24:00:00", "25:00:00")],
            vec![
                slot(1, "09:00:00", "10:00:00"),
                slot(1, "09:30:00", "11:00:00"),
            ],
        ] {
            assert!(validate_slots(&slots).is_err());
        }
    }

    #[test]
    fn approval_distinguishes_null_limit_and_no_body() {
        assert!(bind_approval(b"").unwrap().is_none());
        let a =
            bind_approval(br#"{"expected_private_slot_limit":null,"selected_slot_indexes":[1,0]}"#)
                .unwrap()
                .unwrap();
        assert_eq!(a.expected_limit, None);
        assert_eq!(a.indexes, [1, 0]);
        assert_eq!(
            bind_approval(br#"{"expected_private_slot_limit":2}"#)
                .unwrap()
                .unwrap()
                .expected_limit,
            Some(2)
        );
    }

    #[test]
    fn selected_slots_are_snapshot_qualified_and_keep_proposal_order() {
        let proposal = vec![
            slot(1, "09:00:00", "10:00:00"),
            slot(2, "10:00:00", "11:00:00"),
        ];
        let mut approval = Approval {
            indexes: vec![1, 0],
            snapshot: proposal.clone(),
            expected_limit: Some(2),
        };
        assert_eq!(
            select_slots(&proposal, None, Some(&approval)).unwrap(),
            proposal
        );
        approval.indexes = vec![0, 0];
        assert!(matches!(
            select_slots(&proposal, None, Some(&approval)),
            Err(Error::Domain(422, _, "private_selection_required"))
        ));
        approval.snapshot.reverse();
        assert!(matches!(
            select_slots(&proposal, None, Some(&approval)),
            Err(Error::Domain(409, _, "private_selection_stale"))
        ));
        assert_eq!(
            select_slots(&proposal, Some(&proposal[1..]), None).unwrap(),
            proposal[1..]
        );
        assert!(check_limit(&proposal, Some(1)).is_err());
        assert!(check_limit(&proposal, None).is_ok());
    }

    #[test]
    fn creation_validator_uses_go_field_names() {
        let err = bind_create(b"{}").err().unwrap().0;
        assert!(err.contains("CreatePrivateScheduleRequest.StudentID"));
        assert!(err.contains("CreatePrivateScheduleRequest.BillingCycle"));
        assert!(err.contains("CreatePrivateScheduleRequest.Slots"));
    }
}
