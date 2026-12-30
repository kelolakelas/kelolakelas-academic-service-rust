//! KEL-263 group checkout and enrollment mutations, ported from Go b5b197a.
//! Reserve seats in PostgreSQL before calling Billing; never hold transaction locks
//! across network calls. Mutations of existing enrollments serialize on their row.

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{patch, post, put},
};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Row, Transaction, postgres::PgRow};
use std::{
    collections::HashSet,
    sync::{LazyLock, Mutex},
};
use time::{Date, PrimitiveDateTime};
use uuid::Uuid;

use crate::{
    gojson::{self, BindError, Decoder, Violations, go_stamp, runes},
    http::{self, Actor, RequestId, json_response},
    ops_billing::WriteError,
    ops_routes::{Guard, go_uuid, guard, internal, internal_auth, tenant_context},
    ops_store::{self, Scope},
    routes::App,
    writes::{bad_bind, fail, success, today_utc},
};

const CREATE_FAILED: &str = "Failed to create enrollment";
const CREATED: &str = "Enrollment created and invoice generated";
const PARENT_REQUIRED: &str = "Parent authentication is required";
const CANCEL_FAILED: &str = "Failed to cancel enrollment";
const CANCEL_CONFLICT: &str = "Enrollment can no longer be cancelled";
const ASSIGN_FAILED: &str = "Failed to assign schedule";
const REVIEW_FAILED: &str = "Failed to save review";
const PREVIEW_FAILED: &str = "Failed to preview voucher";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Internal,
    Missing,
    ParentRequired,
    ClassMissing,
    StudentMissing,
    Ownership,
    Private,
    Closed,
    ScheduleMissing,
    ScheduleMismatch,
    ScheduleRequired,
    ScheduleEnded,
    Full,
    Duplicate,
    KeyConflict,
    InvalidTransition,
    ResumeConflict,
    Voucher,
    PlatformFee,
}

impl Failure {
    fn message(self) -> &'static str {
        match self {
            Self::Internal => CREATE_FAILED,
            Self::Missing => "enrollment not found",
            Self::ParentRequired => "parent authentication is required",
            Self::ClassMissing => "class not found",
            Self::StudentMissing => "student not found",
            Self::Ownership => "student does not belong to parent",
            Self::Private => {
                "private classes require an approved schedule request; direct checkout is unavailable"
            }
            Self::Closed => "class is not enrollable",
            Self::ScheduleMissing => "schedule not found",
            Self::ScheduleMismatch => "schedule does not belong to enrollment class",
            Self::ScheduleRequired => "a schedule is required for group enrollment",
            Self::ScheduleEnded => "schedule has ended",
            Self::Full => "schedule capacity is full",
            Self::Duplicate => "student already has a pending or active enrollment in this class",
            Self::KeyConflict => "idempotency key already used with a different request",
            Self::InvalidTransition => "invalid enrollment transition",
            Self::ResumeConflict => "enrollment cannot resume: no seat available",
            Self::Voucher => "Voucher tidak dapat digunakan. Mulai checkout baru tanpa voucher.",
            Self::PlatformFee => "Biaya platform melebihi jumlah pembayaran",
        }
    }

    fn code(self) -> Option<&'static str> {
        match self {
            Self::Private => Some("private_schedule_request_required"),
            Self::Duplicate => Some("duplicate_enrollment"),
            Self::Voucher => Some("voucher_rejected"),
            Self::PlatformFee => Some("platform_fee_exceeds_gross"),
            _ => None,
        }
    }

    fn catalog_status(self) -> u16 {
        match self {
            Self::KeyConflict | Self::Full | Self::Duplicate => 409,
            Self::Private
            | Self::Ownership
            | Self::Closed
            | Self::ScheduleMismatch
            | Self::ScheduleRequired
            | Self::ScheduleEnded
            | Self::Voucher
            | Self::PlatformFee => 422,
            Self::ClassMissing | Self::StudentMissing => 404,
            Self::ParentRequired => 401,
            _ => 500,
        }
    }
}

impl From<sqlx::Error> for Failure {
    fn from(error: sqlx::Error) -> Self {
        // A concurrent signup on another schedule is excluded by the pinned
        // partial unique index even when the duplicate pre-check raced.
        if error.as_database_error().and_then(|e| e.constraint())
            == Some("idx_student_class_active")
        {
            return Self::Duplicate;
        }
        internal("enrollment write", &error);
        Self::Internal
    }
}

fn error(code: u16, message: &str, machine_code: Option<&str>, with_data: bool) -> Response {
    let mut body = json!({"status":"error", "message":message});
    if with_data {
        body["data"] = Value::Null;
    }
    if let Some(machine_code) = machine_code {
        body["code"] = json!(machine_code);
    }
    json_response(StatusCode::from_u16(code).unwrap(), body)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckoutMode {
    Catalog,
    ParentTenant,
    Tenant(Uuid),
}

impl CheckoutMode {
    fn is_public(self) -> bool {
        !matches!(self, Self::Tenant(_))
    }

    fn error(self, failure: Failure) -> Response {
        let (status, message, machine_code) = match self {
            Self::Tenant(_) => match failure {
                Failure::KeyConflict => (409, CREATE_FAILED, None),
                Failure::Duplicate => (409, failure.message(), failure.code()),
                Failure::Private | Failure::PlatformFee => (422, failure.message(), failure.code()),
                _ => (500, CREATE_FAILED, None),
            },
            Self::Catalog | Self::ParentTenant => {
                let catalog = failure.catalog_status();
                if catalog == 500 {
                    (500, CREATE_FAILED, None)
                } else {
                    (
                        if self == Self::ParentTenant {
                            422
                        } else {
                            catalog
                        },
                        failure.message(),
                        failure.code(),
                    )
                }
            }
        };
        error(status, message, machine_code, self.is_public())
    }
}

fn parent(app: &App, headers: &HeaderMap) -> Result<Actor, Response> {
    let actor = http::authenticate_any(headers, &app.jwt, app.jwt_previous.as_deref())?;
    if !actor.is_parent || go_uuid(&actor.user_id).is_none() {
        return Err(fail(403, PARENT_REQUIRED));
    }
    Ok(actor)
}

#[derive(Debug)]
struct Checkout {
    student: Uuid,
    class: Uuid,
    cycle: String,
    schedule: Option<Uuid>,
    method: String,
    voucher: String,
}

fn bind_checkout(body: &[u8], catalog_class: Option<Uuid>) -> Result<Checkout, BindError> {
    let ty = if catalog_class.is_some() {
        "PublicEnrollmentRequest"
    } else {
        "EnrollStudentRequest"
    };
    let obj = gojson::decode_body(body, ty, &format!("domain.{ty}"))?;
    let mut decoder = Decoder::new();
    let mut out = Checkout {
        student: Uuid::nil(),
        class: catalog_class.unwrap_or_default(),
        cycle: String::new(),
        schedule: None,
        method: String::new(),
        voucher: String::new(),
    };
    if let Some(obj) = obj {
        if catalog_class.is_some() {
            out.voucher = obj.string(&mut decoder, "voucher_code").unwrap_or_default();
        }
        out.student = obj.uuid(&mut decoder, "student_id").unwrap_or_default();
        if catalog_class.is_none() {
            out.class = obj.uuid(&mut decoder, "class_id").unwrap_or_default();
        }
        out.cycle = obj
            .string(&mut decoder, "billing_cycle")
            .unwrap_or_default();
        out.schedule = obj.uuid(&mut decoder, "schedule_id");
        out.method = obj
            .string(&mut decoder, "payment_method")
            .unwrap_or_default();
    }
    decoder.finish()?;
    let mut violations = Violations::default();
    let mut add = |field: &str, tag| violations.add(&format!("{ty}.{field}"), field, tag);
    if runes(&out.voucher) > 255 {
        add("VoucherCode", "max");
    }
    if out.student.is_nil() {
        add("StudentID", "required");
    }
    if catalog_class.is_none() && out.class.is_nil() {
        add("ClassID", "required");
    }
    if out.cycle.is_empty() {
        add("BillingCycle", "required");
    } else if !matches!(out.cycle.as_str(), "monthly" | "quarterly" | "yearly") {
        add("BillingCycle", "oneof");
    }
    if !matches!(out.method.as_str(), "" | "VC" | "VA" | "BC" | "SP" | "NQ") {
        add("PaymentMethod", "oneof");
    }
    violations.finish()?;
    Ok(out)
}

fn idempotency_key(headers: &HeaderMap) -> &str {
    headers
        .get("idempotency-key")
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
}

struct Class {
    tenant: Uuid,
    name: String,
    kind: String,
    price: i64,
    published: bool,
    enrollment_status: String,
}

impl Class {
    fn ensure_open(&self) -> Result<(), Failure> {
        if self.published && self.enrollment_status == "open" {
            Ok(())
        } else {
            Err(Failure::Closed)
        }
    }
}

async fn class(db: &mut PgConnection, id: Uuid) -> Result<Option<Class>, Failure> {
    let row = sqlx::query("SELECT tenant_id,name,type,price,is_published,enrollment_status FROM classes WHERE id=$1 AND deleted_at IS NULL")
        .bind(id).fetch_optional(db).await?;
    Ok(row.map(|r| Class {
        tenant: r.get("tenant_id"),
        name: r.get("name"),
        kind: r.get("type"),
        price: r.get("price"),
        published: r.get("is_published"),
        enrollment_status: r.get("enrollment_status"),
    }))
}

async fn student_parent(db: &mut PgConnection, id: Uuid) -> Result<Option<Uuid>, Failure> {
    Ok(
        sqlx::query_scalar("SELECT parent_id FROM students WHERE id=$1 AND deleted_at IS NULL")
            .bind(id)
            .fetch_optional(db)
            .await?,
    )
}

struct Enrollment {
    id: Uuid,
    tenant: Uuid,
    student: Uuid,
    class: Uuid,
    schedule: Option<Uuid>,
    status: String,
    cycle: String,
    joined_at: PrimitiveDateTime,
    updated_at: PrimitiveDateTime,
    payment_id: Option<Uuid>,
    checkout_url: Option<String>,
    payment_status: Option<String>,
    gross: i64,
    instructions: crate::ops_billing::PaymentInstructions,
}

// All SQL fragments are static; only parameters carry caller values.
macro_rules! enrollment_columns {
    () => { "e.id,e.tenant_id,e.student_id,e.class_id,e.schedule_id,e.status,e.billing_cycle,e.joined_at,e.updated_at,e.payment_transaction_id,e.checkout_session_url,e.payment_status,e.gross_amount" };
}

impl Enrollment {
    fn from_row(row: PgRow) -> Self {
        Self {
            id: row.get("id"),
            tenant: row.get("tenant_id"),
            student: row.get("student_id"),
            class: row.get("class_id"),
            schedule: row.get("schedule_id"),
            status: row.get("status"),
            cycle: row.get("billing_cycle"),
            joined_at: row.get("joined_at"),
            updated_at: row.get("updated_at"),
            payment_id: row.get("payment_transaction_id"),
            checkout_url: row.get("checkout_session_url"),
            payment_status: row.get("payment_status"),
            gross: row.get("gross_amount"),
            instructions: Default::default(),
        }
    }

    fn enrollment_response(&self) -> Value {
        let mut data = json!({"id":self.id,"tenant_id":self.tenant,"student_id":self.student,"class_id":self.class,"status":self.status,"billing_cycle":self.cycle,"joined_at":go_stamp(self.joined_at),"updated_at":go_stamp(self.updated_at)});
        if let Some(schedule) = self.schedule {
            data["schedule_id"] = json!(schedule);
        }
        data
    }

    fn response(&self, mode: CheckoutMode) -> Value {
        let enrollment = self.enrollment_response();
        if mode.is_public() {
            let mut payment = json!({"transaction_id":self.payment_id.unwrap_or_default(), "checkout_session_url":self.checkout_url.as_deref().unwrap_or_default(), "gross_amount":self.gross, "status":self.payment_status.as_deref().unwrap_or_default()});
            self.instructions.apply_to(&mut payment);
            json!({"enrollment": enrollment, "payment": payment})
        } else {
            enrollment
        }
    }

    fn check_replay(&self, req: &Checkout) -> Result<(), Failure> {
        if self.class != req.class || self.student != req.student || self.cycle != req.cycle {
            return Err(Failure::KeyConflict);
        }
        self.check_rejected()
    }

    fn check_rejected(&self) -> Result<(), Failure> {
        if self.status == "dropped" {
            match self.payment_status.as_deref() {
                Some("voucher_rejected") => return Err(Failure::Voucher),
                Some("platform_fee_rejected") => return Err(Failure::PlatformFee),
                _ => (),
            }
        }
        Ok(())
    }
}

/// Scope every idempotency lookup, including the recovery after a uniqueness
/// race. The index is global, but a foreign key must not reveal that row.
async fn by_key(
    db: &mut PgConnection,
    mode: CheckoutMode,
    parent: Uuid,
    key: &str,
) -> Result<Option<Enrollment>, Failure> {
    let sql = match mode {
        CheckoutMode::Tenant(_) => concat!(
            "SELECT ",
            enrollment_columns!(),
            " FROM enrollments e WHERE e.idempotency_key=$1 AND e.tenant_id=$2 AND e.deleted_at IS NULL"
        ),
        _ => concat!(
            "SELECT ",
            enrollment_columns!(),
            " FROM enrollments e JOIN students s ON s.id=e.student_id WHERE e.idempotency_key=$1 AND s.parent_id=$2 AND e.deleted_at IS NULL AND s.deleted_at IS NULL"
        ),
    };
    let scope = match mode {
        CheckoutMode::Tenant(tenant) => tenant,
        _ => parent,
    };
    Ok(sqlx::query(sql)
        .bind(key)
        .bind(scope)
        .fetch_optional(db)
        .await?
        .map(Enrollment::from_row))
}

async fn lock_enrollment(
    tx: &mut PgConnection,
    id: Uuid,
    parent: Option<Uuid>,
) -> Result<Enrollment, Failure> {
    let sql = concat!(
        "SELECT ",
        enrollment_columns!(),
        " FROM enrollments e WHERE e.id=$1 AND e.deleted_at IS NULL AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM students s WHERE s.id=e.student_id AND s.parent_id=$2 AND s.deleted_at IS NULL)) FOR UPDATE OF e"
    );
    sqlx::query(sql)
        .bind(id)
        .bind(parent)
        .fetch_optional(tx)
        .await?
        .map(Enrollment::from_row)
        .ok_or(Failure::Missing)
}

/// Go Save on a loaded string field turns NULL into the Go zero value. Keep
/// those persisted effects, without rewriting stale status/payment fields.
async fn save_status(
    tx: &mut PgConnection,
    enrollment: &Enrollment,
    status: &str,
    payment: Option<&str>,
) -> Result<Enrollment, Failure> {
    let sql = concat!(
        "UPDATE enrollments e SET status=$2, payment_status=COALESCE($3,payment_status,''), parent_email=COALESCE(parent_email,''), updated_at=now() WHERE id=$1 RETURNING ",
        enrollment_columns!()
    );
    Ok(Enrollment::from_row(
        sqlx::query(sql)
            .bind(enrollment.id)
            .bind(status)
            .bind(payment)
            .fetch_one(tx)
            .await?,
    ))
}

async fn lock_schedule(
    tx: &mut PgConnection,
    id: Uuid,
    class: Uuid,
    missing: Failure,
) -> Result<i32, Failure> {
    // For assignment Go distinguishes a missing schedule from a mismatched
    // one; for checkout and resume only rows in the enrollment's own class
    // may be locked.
    let sql = if missing == Failure::ScheduleMissing {
        "SELECT class_id,capacity,valid_until FROM class_schedules WHERE id=$1 AND deleted_at IS NULL FOR UPDATE"
    } else {
        "SELECT class_id,capacity,valid_until FROM class_schedules WHERE id=$1 AND class_id=$2 AND deleted_at IS NULL FOR UPDATE"
    };
    let mut query = sqlx::query(sql).bind(id);
    if missing != Failure::ScheduleMissing {
        query = query.bind(class);
    }
    let row = query.fetch_optional(tx).await?.ok_or(missing)?;
    if row.get::<Uuid, _>("class_id") != class {
        return Err(Failure::ScheduleMismatch);
    }
    if row
        .get::<Option<Date>, _>("valid_until")
        .is_some_and(|end| end < today_utc())
    {
        return Err(Failure::ScheduleEnded);
    }
    Ok(row.get("capacity"))
}

async fn check_capacity(
    tx: &mut PgConnection,
    schedule: Uuid,
    capacity: i32,
) -> Result<(), Failure> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM enrollments WHERE schedule_id=$1 AND status IN ('pending','active') AND deleted_at IS NULL")
        .bind(schedule).fetch_one(tx).await?;
    if count >= i64::from(capacity) {
        Err(Failure::Full)
    } else {
        Ok(())
    }
}

async fn check_duplicate(tx: &mut PgConnection, student: Uuid, class: Uuid) -> Result<(), Failure> {
    let duplicate: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM enrollments WHERE student_id=$1 AND class_id=$2 AND status IN ('pending','active') AND deleted_at IS NULL)")
        .bind(student).bind(class).fetch_one(tx).await?;
    if duplicate {
        Err(Failure::Duplicate)
    } else {
        Ok(())
    }
}

async fn reserve(
    tx: &mut PgConnection,
    req: &Checkout,
    tenant: Uuid,
    key: &str,
    email: &str,
    price: i64,
) -> Result<Enrollment, Failure> {
    let current = class(tx, req.class).await?.ok_or(Failure::Internal)?;
    current.ensure_open()?;
    if current.tenant != tenant {
        return Err(Failure::Internal);
    }
    if current.kind == "private" {
        return Err(Failure::Private);
    }
    if let Some(schedule) = req.schedule {
        let capacity = lock_schedule(tx, schedule, req.class, Failure::ScheduleMismatch).await?;
        check_duplicate(tx, req.student, req.class).await?;
        check_capacity(tx, schedule, capacity).await?;
    } else if current.kind == "group" {
        return Err(Failure::ScheduleRequired);
    } else {
        check_duplicate(tx, req.student, req.class).await?;
    }

    let sql = concat!(
        "INSERT INTO enrollments AS e (id,tenant_id,student_id,class_id,schedule_id,status,billing_cycle,idempotency_key,payment_status,gross_amount,parent_email) VALUES ($1,$2,$3,$4,$5,'pending',$6,$7,'pending',$8,NULLIF($9,'')) RETURNING ",
        enrollment_columns!()
    );
    Ok(Enrollment::from_row(
        sqlx::query(sql)
            .bind(Uuid::new_v4())
            .bind(tenant)
            .bind(req.student)
            .bind(req.class)
            .bind(req.schedule)
            .bind(&req.cycle)
            .bind(key)
            .bind(price)
            .bind(email)
            .fetch_one(tx)
            .await?,
    ))
}

// Avoid starting a second invoice while the winner is still generating the
// first one. Register before the enrollment commit makes it visible. A retry
// after the call has exited can recover a failed invoice with its stable key.
// Billing remains the cross-process authority, keyed by enrollment ID.
static IN_FLIGHT: LazyLock<Mutex<HashSet<Uuid>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

struct Flight(Uuid);

impl Flight {
    fn claim(id: Uuid) -> Option<Self> {
        if IN_FLIGHT.lock().unwrap().insert(id) {
            Some(Self(id))
        } else {
            None
        }
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        IN_FLIGHT.lock().unwrap().remove(&self.0);
    }
}

struct InvoiceContext<'a> {
    req: &'a Checkout,
    class: &'a Class,
    parent: Uuid,
    key: &'a str,
    email: &'a str,
    mode: CheckoutMode,
}

async fn invoice(
    app: &App,
    enrollment: Enrollment,
    context: InvoiceContext<'_>,
    _claim: Flight,
) -> Result<Enrollment, Failure> {
    let InvoiceContext {
        req,
        class,
        parent,
        key,
        email,
        mode,
    } = context;
    let mut body = json!({"tenant_id":enrollment.tenant,"student_id":enrollment.student,"class_id":enrollment.class,"enrollment_id":enrollment.id,"parent_id":parent,"billing_cycle":enrollment.cycle,"subtotal_amount":class.price,"idempotency_key":key,"title":class.name});
    for (field, value) in [
        ("sender_email", email),
        ("payment_method", req.method.as_str()),
        ("voucher_code", req.voucher.as_str()),
    ] {
        if !value.is_empty() {
            body[field] = json!(value);
        }
    }
    let data = match app
        .billing
        .call("/internal/billing/transactions", &body, Some(key))
        .await
    {
        Ok(data) => data,
        Err(err) => {
            let (failure, payment_status) = match err {
                WriteError::VoucherRejected => (Failure::Voucher, "voucher_rejected"),
                WriteError::PlatformFeeRejected => (Failure::PlatformFee, "platform_fee_rejected"),
                _ => return Err(Failure::Internal),
            };
            let mut tx = app.writer.begin().await?;
            let current = lock_enrollment(&mut tx, enrollment.id, None).await?;
            if current.status == "pending" {
                save_status(&mut tx, &current, "dropped", Some(payment_status)).await?;
            }
            tx.commit().await?;
            return Err(failure);
        }
    };
    let payment_id = data
        .get("transaction_id")
        .and_then(Value::as_str)
        .and_then(go_uuid)
        .filter(|id| !id.is_nil())
        .ok_or(Failure::Internal)?;
    let url = data
        .get("checkout_session_url")
        .and_then(Value::as_str)
        .ok_or(Failure::Internal)?;
    let gross = if mode.is_public() {
        data.get("gross_amount")
            .and_then(Value::as_i64)
            .ok_or(Failure::Internal)?
    } else {
        enrollment.gross
    };
    let instructions = crate::ops_billing::PaymentInstructions::from_value(&data);
    // Invoice creation can race the paid/failed callback. Never replace a
    // lifecycle transition with the original pending snapshot. Same-key retries
    // may have completed this write already; keep their first stored result.
    let mut tx = app.writer.begin().await?;
    let current = lock_enrollment(&mut tx, enrollment.id, None).await?;
    let mut saved = if current.payment_id.is_some() {
        current
    } else {
        let sql = concat!(
            "UPDATE enrollments e SET payment_transaction_id=$2,checkout_session_url=$3,gross_amount=$4,parent_email=COALESCE(parent_email,''),payment_status=COALESCE(payment_status,'pending'),updated_at=now() WHERE id=$1 RETURNING ",
            enrollment_columns!()
        );
        Enrollment::from_row(
            sqlx::query(sql)
                .bind(enrollment.id)
                .bind(payment_id)
                .bind(url)
                .bind(gross)
                .fetch_one(&mut *tx)
                .await?,
        )
    };
    tx.commit().await?;
    saved.instructions = instructions;
    Ok(saved)
}

async fn attach_replay_instructions(
    app: &App,
    enrollment: &mut Enrollment,
    mode: CheckoutMode,
    parent: Uuid,
) {
    if mode.is_public()
        && enrollment.status == "pending"
        && enrollment.payment_status.as_deref().unwrap_or("pending") == "pending"
        && let Some(transaction_id) = enrollment.payment_id
    {
        let scope = crate::ops_billing::InvoiceScope {
            transaction_id,
            enrollment_id: enrollment.id,
            tenant_id: enrollment.tenant,
            parent_id: parent,
            student_id: enrollment.student,
        };
        if let Some(instructions) = app.billing.instructions(&scope).await {
            enrollment.instructions = instructions;
        }
    }
}

async fn checkout(
    app: &App,
    req: &Checkout,
    mode: CheckoutMode,
    actor: &Actor,
    key: &str,
) -> Result<Value, Failure> {
    let parent = go_uuid(&actor.user_id).unwrap_or_default();
    if mode.is_public() && parent.is_nil() {
        return Err(Failure::ParentRequired);
    }
    if key.is_empty() {
        return Err(Failure::Internal);
    }
    let mut db = app.writer.acquire().await?;
    let email = if mode.is_public() {
        actor.email.as_str()
    } else {
        ""
    };
    if let Some(existing) = by_key(&mut db, mode, parent, key).await? {
        if existing.class != req.class
            || existing.student != req.student
            || existing.cycle != req.cycle
        {
            return Err(Failure::KeyConflict);
        }
        let class = class(&mut db, req.class).await?.ok_or(Failure::Internal)?;
        if class.kind == "private" {
            return Err(Failure::Private);
        }
        existing.check_rejected()?;
        if !mode.is_public() || existing.payment_id.is_some() {
            let mut existing = existing;
            attach_replay_instructions(app, &mut existing, mode, parent).await;
            return Ok(existing.response(mode));
        }
        let owner = student_parent(&mut db, req.student)
            .await?
            .ok_or(Failure::Internal)?;
        if owner != parent {
            return Err(Failure::Ownership);
        }
        let Some(claim) = Flight::claim(existing.id) else {
            return Ok(existing.response(mode));
        };
        // The previous invoice may have completed since the first lookup.
        let current = by_key(&mut db, mode, parent, key)
            .await?
            .ok_or(Failure::Internal)?;
        current.check_replay(req)?;
        if current.payment_id.is_some() {
            let mut current = current;
            attach_replay_instructions(app, &mut current, mode, parent).await;
            return Ok(current.response(mode));
        }
        drop(db);
        return Ok(invoice(
            app,
            current,
            InvoiceContext {
                req,
                class: &class,
                parent: owner,
                key,
                email,
                mode,
            },
            claim,
        )
        .await?
        .response(mode));
    }
    // Public checkout rejects private classes before fetching the student.
    let public_class = if mode.is_public() {
        let class = class(&mut db, req.class).await?.ok_or(Failure::Internal)?;
        if class.kind == "private" {
            return Err(Failure::Private);
        }
        Some(class)
    } else {
        None
    };
    let owner = student_parent(&mut db, req.student)
        .await?
        .ok_or(Failure::StudentMissing)?;
    if mode.is_public() && owner != parent {
        return Err(Failure::Ownership);
    }
    let class = match public_class {
        Some(class) => class,
        None => class(&mut db, req.class)
            .await?
            .ok_or(Failure::ClassMissing)?,
    };
    if let CheckoutMode::Tenant(tenant) = mode
        && class.tenant != tenant
    {
        return Err(Failure::Internal);
    }
    if class.kind == "private" {
        return Err(Failure::Private);
    }
    class.ensure_open()?;
    if mode.is_public() && class.kind == "group" && req.schedule.is_none() {
        return Err(Failure::ScheduleRequired);
    }
    drop(db);
    let mut tx = app.writer.begin().await?;
    let (enrollment, claim) =
        match reserve(&mut tx, req, class.tenant, key, email, class.price).await {
            Ok(enrollment) => {
                let claim = Flight::claim(enrollment.id).ok_or(Failure::Internal)?;
                tx.commit().await?;
                (enrollment, claim)
            }
            Err(err) => {
                tx.rollback().await?;
                if mode.is_public() {
                    // The winner's row is committed; it may still be waiting on
                    // Billing. Return the same pending snapshot, as Go's race
                    // recovery does, and never start another invoice in this branch.
                    let mut db = app.writer.acquire().await?;
                    if let Some(existing) = by_key(&mut db, mode, parent, key).await? {
                        existing.check_replay(req)?;
                        return Ok(existing.response(mode));
                    }
                }
                return Err(err);
            }
        };
    Ok(invoice(
        app,
        enrollment,
        InvoiceContext {
            req,
            class: &class,
            parent: owner,
            key,
            email,
            mode,
        },
        claim,
    )
    .await?
    .response(mode))
}

async fn enroll_catalog(
    State(app): State<App>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match parent(&app, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(class) = go_uuid(&path) else {
        return fail(400, "Invalid class ID");
    };
    let key = idempotency_key(&headers);
    if key.is_empty() || key.len() > 255 {
        return fail(400, "Idempotency-Key is required");
    }
    let Ok(req) = bind_checkout(&body, Some(class)) else {
        return fail(400, "Invalid enrollment request");
    };
    let mode = CheckoutMode::Catalog;
    match checkout(&app, &req, mode, &actor, key).await {
        Ok(data) => success(201, CREATED, data),
        Err(err) => mode.error(err),
    }
}

async fn enroll_tenant(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::UnlessParent("enrollment:create"),
    )
    .await
    {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(path_tenant) = go_uuid(&path) else {
        return error(400, "Invalid tenant ID format", None, false);
    };
    let req = match bind_checkout(&body, None) {
        Ok(req) => req,
        Err(err) => return error(400, &err.0, None, false),
    };
    let mode = if actor.is_parent {
        if go_uuid(&actor.user_id).is_none() {
            return fail(401, "Invalid parent context");
        }
        CheckoutMode::ParentTenant
    } else {
        let tenant = match tenant_context(&actor) {
            Ok(t) => t,
            Err(r) => return r,
        };
        if tenant != path_tenant {
            return fail(
                403,
                "Tenant mismatch: enrollment is not allowed for another tenant",
            );
        }
        CheckoutMode::Tenant(tenant)
    };
    match checkout(&app, &req, mode, &actor, idempotency_key(&headers)).await {
        Ok(data) => success(201, CREATED, data),
        Err(err) => mode.error(err),
    }
}

async fn preview(app: &App, class_id: Uuid, code: &str) -> Result<Value, Failure> {
    if code.trim().is_empty() {
        return Err(Failure::Voucher);
    }
    let mut db = app.db.acquire().await?;
    let class = class(&mut db, class_id)
        .await?
        .ok_or(Failure::ClassMissing)?;
    if class.kind != "group" {
        return Err(Failure::Private);
    }
    class.ensure_open()?;
    drop(db);
    let body = json!({"tenant_id":class.tenant,"subtotal_amount":class.price,"voucher_code":code});
    let data = app
        .billing
        .call("/internal/billing/vouchers/preview", &body, None)
        .await
        .map_err(|e| match e {
            WriteError::VoucherRejected => Failure::Voucher,
            _ => Failure::Internal,
        })?;
    let discount = data
        .get("discount_amount")
        .and_then(Value::as_i64)
        .filter(|n| *n >= 0)
        .ok_or(Failure::Internal)?;
    let gross = data
        .get("gross_amount")
        .and_then(Value::as_i64)
        .filter(|n| *n >= 0)
        .ok_or(Failure::Internal)?;
    Ok(json!({"discount_amount":discount,"gross_amount":gross}))
}

fn bind_preview(body: &[u8]) -> Result<String, BindError> {
    let mut d = Decoder::new();
    let code = gojson::decode_body(
        body,
        "VoucherPreviewRequest",
        "domain.VoucherPreviewRequest",
    )?
    .and_then(|obj| obj.string(&mut d, "voucher_code"))
    .unwrap_or_default();
    d.finish()?;
    if code.is_empty() || runes(&code) > 255 {
        return Err(BindError("Invalid voucher preview request".into()));
    }
    Ok(code)
}

async fn voucher_preview(
    State(app): State<App>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match parent(&app, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if go_uuid(&actor.user_id).is_some_and(|id| id.is_nil()) {
        return fail(403, PARENT_REQUIRED);
    }
    let Some(class) = go_uuid(&path) else {
        return fail(400, "Invalid class ID");
    };
    let Ok(code) = bind_preview(&body) else {
        return fail(400, "Invalid voucher preview request");
    };
    match preview(&app, class, &code).await {
        Ok(data) => success(200, "Voucher preview", data),
        Err(err) => {
            let status = err.catalog_status();
            error(
                status,
                if status == 500 {
                    PREVIEW_FAILED
                } else {
                    err.message()
                },
                err.code(),
                true,
            )
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Transition {
    Activate,
    Release,
    Suspend,
    Resume,
    End,
}

impl Transition {
    fn target(self, state: &str) -> Result<Option<&'static str>, Failure> {
        match (self, state) {
            (Self::Activate, "pending") | (Self::Resume, "suspended") => Ok(Some("active")),
            (Self::Release, "pending") | (Self::End, "active" | "suspended") => Ok(Some("dropped")),
            (Self::Suspend, "active") => Ok(Some("suspended")),
            (Self::Activate | Self::Resume | Self::Release, "active")
            | (Self::Release | Self::End, "dropped")
            | (Self::Suspend, "suspended") => Ok(None),
            _ => Err(Failure::InvalidTransition),
        }
    }
    fn failed(self) -> &'static str {
        match self {
            Self::Activate => "Failed to update enrollment status",
            Self::Release => "Failed to release enrollment",
            Self::Suspend => "Failed to suspend enrollment",
            Self::Resume => "Failed to resume enrollment",
            Self::End => "Failed to end enrollment",
        }
    }
    fn success(self) -> &'static str {
        match self {
            Self::Activate => "Enrollment activated successfully",
            Self::Release => "Enrollment released successfully",
            Self::Suspend => "Enrollment suspended successfully",
            Self::Resume => "Enrollment resumed successfully",
            Self::End => "Enrollment ended successfully",
        }
    }
}

async fn resume_checks(tx: &mut PgConnection, enrollment: &Enrollment) -> Result<(), Failure> {
    if let Some(schedule) = enrollment.schedule {
        let capacity = lock_schedule(tx, schedule, enrollment.class, Failure::ResumeConflict)
            .await
            .map_err(|_| Failure::ResumeConflict)?;
        check_capacity(tx, schedule, capacity).await?;
    }
    check_duplicate(tx, enrollment.student, enrollment.class)
        .await
        .map_err(|e| {
            if e == Failure::Duplicate {
                Failure::ResumeConflict
            } else {
                e
            }
        })
}

async fn transition(app: &App, id: Uuid, op: Transition) -> Result<Value, Failure> {
    let mut tx = app.writer.begin().await?;
    let found = lock_enrollment(&mut tx, id, None).await?;
    let out = match op.target(&found.status)? {
        None => found,
        Some(status) => {
            if matches!(op, Transition::Resume) {
                resume_checks(&mut tx, &found).await?;
            }
            save_status(&mut tx, &found, status, None)
                .await
                .map_err(|e| {
                    if matches!(op, Transition::Resume) && e == Failure::Duplicate {
                        Failure::ResumeConflict
                    } else {
                        e
                    }
                })?
        }
    };
    tx.commit().await?;
    Ok(out.enrollment_response())
}

async fn internal_transition(
    app: App,
    path: String,
    headers: HeaderMap,
    op: Transition,
) -> Response {
    if let Some(response) = internal_auth(&app, &headers) {
        return response;
    }
    let Some(id) = go_uuid(&path) else {
        return fail(400, "Invalid enrollment ID format");
    };
    match transition(&app, id, op).await {
        Ok(data) => success(200, op.success(), data),
        Err(Failure::Missing) => fail(404, Failure::Missing.message()),
        Err(err @ (Failure::InvalidTransition | Failure::Full | Failure::ResumeConflict)) => {
            fail(409, &format!("{}: {}", op.failed(), err.message()))
        }
        Err(_) => fail(500, op.failed()),
    }
}

macro_rules! transition_handler {
    ($name:ident, $op:ident) => {
        async fn $name(
            State(app): State<App>,
            Path(path): Path<String>,
            headers: HeaderMap,
        ) -> Response {
            internal_transition(app, path, headers, Transition::$op).await
        }
    };
}
transition_handler!(activate, Activate);
transition_handler!(release, Release);
transition_handler!(suspend, Suspend);
transition_handler!(resume, Resume);
transition_handler!(end, End);

async fn cancel(app: &App, id: Uuid, parent: Uuid) -> Result<Value, Failure> {
    // The Billing withdrawal must happen first, without holding the enrollment
    // lock. Billing may call back into this same service during withdrawal.
    let visible = ops_store::enrollment_by_id(&app.writer, Scope::Parent(parent), id)
        .await?
        .ok_or(Failure::Missing)?;
    if matches!(
        visible["status"].as_str(),
        Some("active" | "suspended" | "completed")
    ) {
        return Err(Failure::InvalidTransition);
    }
    match app
        .billing
        .call(
            "/internal/billing/transactions/cancel",
            &json!({"enrollment_id":id}),
            None,
        )
        .await
    {
        Ok(_) | Err(WriteError::Missing) => (),
        Err(WriteError::Conflict) => return Err(Failure::InvalidTransition),
        Err(_) => return Err(Failure::Internal),
    }
    let mut tx = app.writer.begin().await?;
    let current = lock_enrollment(&mut tx, id, Some(parent)).await?;
    if current.status != "pending" {
        return Err(Failure::InvalidTransition);
    }
    let dropped = save_status(&mut tx, &current, "dropped", None).await?;
    tx.commit().await?;
    Ok(dropped.enrollment_response())
}

async fn cancel_handler(
    State(app): State<App>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match parent(&app, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(id) = go_uuid(&path) else {
        return fail(400, "Invalid enrollment ID");
    };
    let parent = go_uuid(&actor.user_id).unwrap_or_default();
    if parent.is_nil() {
        return fail(403, PARENT_REQUIRED);
    }
    match cancel(&app, id, parent).await {
        Ok(data) => success(200, "Enrollment cancelled successfully", data),
        Err(Failure::Missing) => fail(404, "Enrollment not found"),
        Err(Failure::InvalidTransition) => fail(409, CANCEL_CONFLICT),
        Err(_) => fail(500, CANCEL_FAILED),
    }
}

fn bind_schedule(body: &[u8]) -> Result<Uuid, BindError> {
    let ty = "AssignEnrollmentScheduleRequest";
    let mut d = Decoder::new();
    let id = gojson::decode_body(body, ty, "domain.AssignEnrollmentScheduleRequest")?
        .and_then(|obj| obj.uuid(&mut d, "schedule_id"))
        .unwrap_or_default();
    d.finish()?;
    let mut v = Violations::default();
    if id.is_nil() {
        v.add(
            "AssignEnrollmentScheduleRequest.ScheduleID",
            "ScheduleID",
            "required",
        );
    }
    v.finish()?;
    Ok(id)
}

async fn assign(app: &App, id: Uuid, parent: Uuid, schedule: Uuid) -> Result<Value, Failure> {
    // Go returns the preloaded, pre-update snapshot with only schedule_id set:
    // updated_at and the schedule summary remain those of the original read.
    let mut visible = ops_store::enrollment_by_id(&app.writer, Scope::Parent(parent), id)
        .await?
        .ok_or(Failure::Missing)?;
    let mut tx = app.writer.begin().await?;
    let current = lock_enrollment(&mut tx, id, Some(parent)).await?;
    if current.status != "pending" || current.schedule.is_some() {
        return Err(Failure::InvalidTransition);
    }
    let capacity =
        lock_schedule(&mut tx, schedule, current.class, Failure::ScheduleMissing).await?;
    check_capacity(&mut tx, schedule, capacity).await?;
    sqlx::query("UPDATE enrollments SET schedule_id=$2,parent_email=COALESCE(parent_email,''),payment_status=COALESCE(payment_status,''),updated_at=now() WHERE id=$1")
        .bind(id).bind(schedule).execute(&mut *tx).await?;
    tx.commit().await?;
    visible["schedule_id"] = json!(schedule);
    Ok(visible)
}

async fn assign_handler(
    State(app): State<App>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match parent(&app, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(id) = go_uuid(&path) else {
        return fail(400, "Invalid enrollment ID");
    };
    let schedule = match bind_schedule(&body) {
        Ok(id) => id,
        Err(e) => return bad_bind(e),
    };
    match assign(
        &app,
        id,
        go_uuid(&actor.user_id).unwrap_or_default(),
        schedule,
    )
    .await
    {
        Ok(data) => success(200, "Schedule assigned successfully", data),
        Err(err @ (Failure::Full | Failure::InvalidTransition)) => fail(409, err.message()),
        Err(
            err @ (Failure::ScheduleMissing | Failure::ScheduleMismatch | Failure::ScheduleEnded),
        ) => fail(422, err.message()),
        Err(_) => fail(500, ASSIGN_FAILED),
    }
}

fn bind_review(body: &[u8]) -> Result<(i16, String), BindError> {
    let mut d = Decoder::new();
    let obj = gojson::decode_body(body, "ReviewRequest", "domain.ReviewRequest")?;
    let rating = obj
        .as_ref()
        .and_then(|obj| obj.int(&mut d, "rating", "int", i64::MIN, i64::MAX))
        .unwrap_or_default();
    let comment = obj
        .and_then(|obj| obj.string(&mut d, "comment"))
        .unwrap_or_default();
    d.finish()?;
    if !(1..=5).contains(&rating) || runes(&comment) > 2000 {
        return Err(BindError("Invalid review".into()));
    }
    Ok((rating as i16, comment))
}

async fn review(
    app: &App,
    id: Uuid,
    parent: Uuid,
    rating: i16,
    comment: &str,
) -> Result<(), Failure> {
    let mut tx = app.writer.begin().await?;
    let owned_id: Option<Uuid> = sqlx::query_scalar("SELECT e.id FROM enrollments e JOIN students s ON s.id=e.student_id WHERE e.id=$1 AND s.parent_id=$2 AND e.deleted_at IS NULL AND s.deleted_at IS NULL AND e.status IN ('active','completed') FOR UPDATE OF e")
        .bind(id).bind(parent).fetch_optional(&mut *tx).await?;
    if owned_id.is_none() {
        return Err(Failure::Missing);
    }
    upsert_review(&mut tx, id, parent, rating, comment).await?;
    tx.commit().await?;
    Ok(())
}

async fn upsert_review(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    parent: Uuid,
    rating: i16,
    comment: &str,
) -> Result<(), Failure> {
    let result = sqlx::query("INSERT INTO class_reviews (enrollment_id,class_id,rating,comment) SELECT e.id,e.class_id,$1,$2 FROM enrollments e JOIN students s ON s.id=e.student_id WHERE e.id=$3 AND s.parent_id=$4 AND e.deleted_at IS NULL AND s.deleted_at IS NULL AND e.status IN ('active','completed') ON CONFLICT (enrollment_id) DO UPDATE SET rating=EXCLUDED.rating,comment=EXCLUDED.comment,updated_at=now() WHERE EXISTS (SELECT 1 FROM enrollments e JOIN students s ON s.id=e.student_id WHERE e.id=EXCLUDED.enrollment_id AND s.parent_id=$4 AND e.deleted_at IS NULL AND s.deleted_at IS NULL AND e.status IN ('active','completed'))")
        .bind(rating).bind(comment).bind(id).bind(parent).execute(&mut **tx).await?;
    if result.rows_affected() == 0 {
        Err(Failure::Missing)
    } else {
        Ok(())
    }
}

async fn review_handler(
    State(app): State<App>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match parent(&app, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(id) = go_uuid(&path) else {
        return fail(400, "Invalid enrollment ID");
    };
    let Ok((rating, comment)) = bind_review(&body) else {
        return fail(
            400,
            "Rating must be 1-5 and comment at most 2000 characters",
        );
    };
    match review(
        &app,
        id,
        go_uuid(&actor.user_id).unwrap_or_default(),
        rating,
        &comment,
    )
    .await
    {
        Ok(()) => success(200, "Review saved", Value::Null),
        Err(Failure::Missing) => fail(404, "Eligible enrollment not found"),
        Err(_) => fail(500, REVIEW_FAILED),
    }
}

pub fn router() -> Router<App> {
    Router::new()
        .route(
            "/api/v1/tenants/{tenant_id}/enrollments",
            post(enroll_tenant),
        )
        .route(
            "/api/v1/catalog/classes/{class_id}/enrollments",
            post(enroll_catalog),
        )
        .route(
            "/api/v1/catalog/classes/{class_id}/voucher-preview",
            post(voucher_preview),
        )
        .route("/api/v1/enrollments/{id}/cancel", post(cancel_handler))
        .route("/api/v1/enrollments/{id}/review", put(review_handler))
        .route("/api/v1/enrollments/{id}/schedule", patch(assign_handler))
        .route("/internal/enrollments/{id}/activate", put(activate))
        .route("/internal/enrollments/{id}/release", put(release))
        .route("/internal/enrollments/{id}/suspend", put(suspend))
        .route("/internal/enrollments/{id}/resume", put(resume))
        .route("/internal/enrollments/{id}/end", put(end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invoice_claim_is_released_after_the_request() {
        let id = Uuid::new_v4();
        let first = Flight::claim(id).unwrap();
        assert!(Flight::claim(id).is_none());
        assert!(Flight::claim(id).is_none());
        drop(first);
        assert!(Flight::claim(id).is_some());
    }

    /// Database-backed test against a disposable, migrated Postgres.
    /// All test rows are inside a transaction and are rolled back.
    #[tokio::test]
    #[ignore = "requires PostgreSQL"]
    async fn postgres_enrollment_mutations() {
        let url = std::env::var("ENROLLMENT_TEST_DATABASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var("TEST_DATABASE_URL")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            });
        let Some(url) = url else {
            if std::env::var("CI_REQUIRE_DB_TESTS").as_deref() == Ok("1") {
                panic!(
                    "CI_REQUIRE_DB_TESTS=1 but ENROLLMENT_TEST_DATABASE_URL/TEST_DATABASE_URL is not set"
                );
            }
            return;
        };
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        let (tenant, category, class_id, parent_id, student, student2, schedule) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        sqlx::query("INSERT INTO categories (id,tenant_id,name) VALUES ($1,$2,'test')")
            .bind(category)
            .bind(tenant)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO classes (id,tenant_id,category_id,name,type,price,is_published) VALUES ($1,$2,$3,'test','group',20000,true)").bind(class_id).bind(tenant).bind(category).execute(&mut *tx).await.unwrap();
        sqlx::query(
            "INSERT INTO students (id,parent_id,first_name) VALUES ($1,$3,'test'),($2,$3,'test2')",
        )
        .bind(student)
        .bind(student2)
        .bind(parent_id)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("INSERT INTO class_schedules (id,class_id,capacity,day_of_week,start_time,end_time) VALUES ($1,$2,1,1,'09:00:00','10:00:00')").bind(schedule).bind(class_id).execute(&mut *tx).await.unwrap();
        let req = Checkout {
            student,
            class: class_id,
            cycle: "monthly".into(),
            schedule: Some(schedule),
            method: String::new(),
            voucher: String::new(),
        };
        let other_req = Checkout {
            student: student2,
            class: class_id,
            cycle: "monthly".into(),
            schedule: Some(schedule),
            method: String::new(),
            voucher: String::new(),
        };
        let key = Uuid::new_v4().to_string();
        let enrollment = reserve(&mut tx, &req, tenant, &key, "parent@example.test", 20000)
            .await
            .unwrap();
        assert_eq!(enrollment.status, "pending");
        assert_eq!(
            enrollment.response(CheckoutMode::Catalog)["payment"]["transaction_id"],
            json!(Uuid::nil())
        );
        assert!(matches!(
            reserve(&mut tx, &req, tenant, "duplicate", "", 20000).await,
            Err(Failure::Duplicate)
        ));
        assert!(matches!(
            reserve(&mut tx, &other_req, tenant, "full", "", 20000).await,
            Err(Failure::Full)
        ));
        let scoped = by_key(&mut tx, CheckoutMode::Catalog, parent_id, &key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(scoped.id, enrollment.id);
        assert!(
            by_key(&mut tx, CheckoutMode::Catalog, Uuid::new_v4(), &key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            by_key(
                &mut tx,
                CheckoutMode::Tenant(Uuid::new_v4()),
                parent_id,
                &key
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(matches!(
            lock_enrollment(&mut tx, enrollment.id, Some(Uuid::new_v4())).await,
            Err(Failure::Missing)
        ));
        let active = save_status(&mut tx, &enrollment, "active", None)
            .await
            .unwrap();
        assert_eq!(active.status, "active");
        upsert_review(&mut tx, active.id, parent_id, 5, "first")
            .await
            .unwrap();
        upsert_review(&mut tx, active.id, parent_id, 2, "second")
            .await
            .unwrap();
        let row = sqlx::query("SELECT rating,comment FROM class_reviews WHERE enrollment_id=$1")
            .bind(active.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(row.get::<i16, _>("rating"), 2);
        assert_eq!(row.get::<String, _>("comment"), "second");
        let suspended = save_status(&mut tx, &active, "suspended", None)
            .await
            .unwrap();
        resume_checks(&mut tx, &suspended).await.unwrap();
        let other_key = Uuid::new_v4().to_string();
        let other = reserve(&mut tx, &other_req, tenant, &other_key, "", 20000)
            .await
            .unwrap();
        assert_eq!(resume_checks(&mut tx, &suspended).await, Err(Failure::Full));
        let dropped = save_status(&mut tx, &other, "dropped", Some("voucher_rejected"))
            .await
            .unwrap();
        assert_eq!(dropped.check_rejected(), Err(Failure::Voucher));
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT parent_email FROM enrollments WHERE id=$1")
                .bind(dropped.id)
                .fetch_one(&mut *tx)
                .await
                .unwrap(),
            ""
        );
        resume_checks(&mut tx, &suspended).await.unwrap();
        tx.rollback().await.unwrap();
    }

    #[test]
    fn lifecycle_matrix() {
        use Transition::*;
        let states = ["pending", "active", "suspended", "completed", "dropped"];
        for (op, targets) in [
            (
                Activate,
                [Some("active"), None, Some("!"), Some("!"), Some("!")],
            ),
            (Release, [Some("dropped"), None, Some("!"), Some("!"), None]),
            (
                Suspend,
                [Some("!"), Some("suspended"), None, Some("!"), Some("!")],
            ),
            (
                Resume,
                [Some("!"), None, Some("active"), Some("!"), Some("!")],
            ),
            (
                End,
                [Some("!"), Some("dropped"), Some("dropped"), Some("!"), None],
            ),
        ] {
            for (state, target) in states.into_iter().zip(targets) {
                assert_eq!(
                    op.target(state),
                    if target == Some("!") {
                        Err(Failure::InvalidTransition)
                    } else {
                        Ok(target)
                    },
                    "{op:?} {state}"
                );
            }
        }
    }

    #[test]
    fn binding_uses_go_validation_and_ignores_untrusted_email() {
        let student = Uuid::new_v4();
        let class = Uuid::new_v4();
        let schedule = Uuid::new_v4();
        let body = json!({"student_id":student,"class_id":class,"schedule_id":schedule,"billing_cycle":"monthly", "payment_method":"XX"});
        assert_eq!(
            bind_checkout(&serde_json::to_vec(&body).unwrap(), None)
                .unwrap_err()
                .0,
            "Key: 'EnrollStudentRequest.PaymentMethod' Error:Field validation for 'PaymentMethod' failed on the 'oneof' tag"
        );
        let body = json!({"student_id":student,"class_id":class,"schedule_id":null,"billing_cycle":"quarterly","payment_method":null,"sender_email":"evil@example.test","voucher_code":"Y6HEMAT"});
        let bytes = serde_json::to_vec(&body).unwrap();
        let tenant = bind_checkout(&bytes, None).unwrap();
        assert!(tenant.method.is_empty() && tenant.voucher.is_empty() && tenant.schedule.is_none());
        let public = bind_checkout(&bytes, Some(class)).unwrap();
        assert_eq!(public.voucher, "Y6HEMAT");
        assert_eq!(public.student, student);
        assert!(bind_checkout(b"{", None).is_err());
        assert!(bind_preview(b"{}").is_err());
        assert!(bind_schedule(b"{}").is_err());
    }

    #[test]
    fn review_lengths_count_unicode_scalars() {
        let body =
            |count| serde_json::to_vec(&json!({"rating":4,"comment":"é".repeat(count)})).unwrap();
        assert!(bind_review(&body(2000)).is_ok());
        assert!(bind_review(&body(2001)).is_err());
        assert!(bind_review(br#"{"rating":0,"comment":""}"#).is_err());
        assert!(bind_review(br#"{"rating":6,"comment":""}"#).is_err());
        assert_eq!(bind_review(br#"{"rating":5}"#).unwrap(), (5, String::new()));
    }

    #[tokio::test]
    async fn status_and_envelope_differ_by_checkout_mode() {
        use axum::body::to_bytes;
        let tenant = CheckoutMode::Tenant(Uuid::new_v4());
        let parent = CheckoutMode::Catalog;
        for (mode, err, status, with_data, code) in [
            (tenant, Failure::Full, 500, false, None),
            (
                tenant,
                Failure::Duplicate,
                409,
                false,
                Some("duplicate_enrollment"),
            ),
            (parent, Failure::Full, 409, true, None),
            (
                parent,
                Failure::Voucher,
                422,
                true,
                Some("voucher_rejected"),
            ),
            (
                CheckoutMode::ParentTenant,
                Failure::Duplicate,
                422,
                true,
                Some("duplicate_enrollment"),
            ),
        ] {
            let response = mode.error(err);
            assert_eq!(response.status().as_u16(), status);
            let body: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 10000).await.unwrap())
                    .unwrap();
            assert_eq!(body.get("data").is_some(), with_data);
            assert_eq!(body.get("code").and_then(Value::as_str), code);
        }
    }
}
