//! SQL for private-request decisions. Each mutation operates on the writer;
//! caller-owned transactions keep business state and durable chat intent atomic.

use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction, postgres::PgRow, types::Json};
use time::{Date, OffsetDateTime, PrimitiveDateTime};
use uuid::Uuid;

use super::{
    Actor, CHAT_ACTOR, CLASS_CLOSED, CLASS_REQUIRED, DUPLICATE, Error, NOT_FOUND,
    SELECTION_CONFLICT, STUDENT, Scope, Slot, TRANSITION, non_nil,
};
use crate::gojson::go_stamp;

pub(super) struct Request {
    pub(super) id: Uuid,
    pub(super) tenant: Uuid,
    pub(super) class: Uuid,
    pub(super) student: Uuid,
    pub(super) parent: Uuid,
    pub(super) email: String,
    pub(super) billing_cycle: String,
    pub(super) payment_method: String,
    pub(super) slots: Vec<Slot>,
    pub(super) approved: Option<Vec<Slot>>,
    pub(super) recommended: Option<Vec<Slot>>,
    pub(super) note: Option<String>,
    pub(super) reason: Option<String>,
    pub(super) status: String,
    pub(super) created: PrimitiveDateTime,
    pub(super) decided: Option<PrimitiveDateTime>,
    version: i64,
}

impl Request {
    fn from_row(r: PgRow) -> Result<Self, sqlx::Error> {
        let approved: Option<Json<Option<Vec<Slot>>>> = r.try_get("approved_slots")?;
        let recommended: Option<Json<Option<Vec<Slot>>>> = r.try_get("recommended_slots")?;
        let slots: Json<Vec<Slot>> = r.try_get("slots")?;
        Ok(Self {
            id: r.try_get("id")?,
            tenant: r.try_get("tenant_id")?,
            class: r.try_get("class_id")?,
            student: r.try_get("student_id")?,
            parent: r.try_get("parent_id")?,
            email: r.try_get("parent_email")?,
            billing_cycle: r.try_get("billing_cycle")?,
            payment_method: r.try_get("payment_method")?,
            slots: slots.0,
            approved: approved.and_then(|j| j.0),
            recommended: recommended.and_then(|j| j.0),
            note: r.try_get("note")?,
            reason: r.try_get("rejection_reason")?,
            status: r.try_get("status")?,
            created: r.try_get("created_at")?,
            decided: r.try_get("decided_at")?,
            version: r.try_get("chat_version")?,
        })
    }

    pub(super) fn response(&self) -> Value {
        let mut v = json!({"id":self.id,"tenant_id":self.tenant,"class_id":self.class,"student_id":self.student,
            "parent_id":self.parent,"parent_email":self.email,"billing_cycle":self.billing_cycle,
            "payment_method":self.payment_method,"slots":self.slots,"status":self.status,"created_at":go_stamp(self.created)});
        if let Some(slots) = &self.approved
            && !slots.is_empty()
        {
            v["approved_slots"] = json!(slots);
        }
        if let Some(slots) = &self.recommended
            && !slots.is_empty()
        {
            v["recommended_slots"] = json!(slots);
        }
        if let Some(note) = &self.note {
            v["note"] = json!(note);
        }
        if let Some(reason) = &self.reason {
            v["rejection_reason"] = json!(reason);
        }
        if let Some(decided) = self.decided {
            v["decided_at"] = json!(go_stamp(decided));
        }
        v
    }
}

pub(super) async fn request(
    conn: &mut PgConnection,
    scope: Scope,
    id: Uuid,
    lock: bool,
) -> Result<Request, Error> {
    let (column, owner) = match scope {
        Scope::Tenant(id) => ("tenant_id", id),
        Scope::Parent(id) => ("parent_id", id),
    };
    let lock_sql = if lock { " FOR UPDATE" } else { "" };
    let sql =
        format!("SELECT * FROM private_schedule_requests WHERE id=$1 AND {column}=$2{lock_sql}");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(owner)
        .fetch_optional(conn)
        .await?
        .ok_or(NOT_FOUND)?;
    Ok(Request::from_row(row)?)
}

pub(super) struct Class {
    pub(super) tenant: Uuid,
    kind: String,
    published: bool,
    status: String,
    pub(super) slot_limit: Option<i32>,
    pub(super) price: i64,
}

impl Class {
    pub(super) fn enrollable(&self) -> Result<(), Error> {
        if self.kind != "private" {
            return Err(CLASS_REQUIRED);
        }
        if !self.published || self.status != "open" {
            return Err(CLASS_CLOSED);
        }
        Ok(())
    }
}

/// `lock = Some(true)` is the decision's FOR UPDATE; `Some(false)` is
/// creation's tenant-qualified FOR SHARE. No unlocked class snapshot is used
/// for a purchase decision.
pub(super) async fn class(
    conn: &mut PgConnection,
    id: Uuid,
    tenant: Option<Uuid>,
    lock: Option<bool>,
) -> Result<Class, Error> {
    let lock_sql = match lock {
        Some(true) => " FOR UPDATE",
        Some(false) => " FOR SHARE",
        None => "",
    };
    let sql = format!(
        "SELECT tenant_id,type,is_published,enrollment_status,private_slot_limit,price FROM classes WHERE id=$1 AND deleted_at IS NULL AND ($2::uuid IS NULL OR tenant_id=$2){lock_sql}"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(tenant)
        .fetch_optional(conn)
        .await?
        .ok_or(NOT_FOUND)?;
    Ok(Class {
        tenant: row.try_get("tenant_id")?,
        kind: row.try_get("type")?,
        published: row.try_get("is_published")?,
        status: row.try_get("enrollment_status")?,
        slot_limit: row.try_get("private_slot_limit")?,
        price: row.try_get("price")?,
    })
}

pub(super) async fn student_owner(
    conn: &mut PgConnection,
    student: Uuid,
    parent: Uuid,
    lock: bool,
) -> Result<(), Error> {
    let sql = if lock {
        "SELECT parent_id FROM students WHERE id=$1 AND parent_id=$2 AND deleted_at IS NULL FOR SHARE"
    } else {
        "SELECT parent_id FROM students WHERE id=$1 AND parent_id=$2 AND deleted_at IS NULL"
    };
    let actual: Option<Uuid> = sqlx::query_scalar(sql)
        .bind(student)
        .bind(parent)
        .fetch_optional(conn)
        .await?;
    if actual.is_none() {
        Err(STUDENT)
    } else {
        Ok(())
    }
}

pub(super) async fn reject_live(
    conn: &mut PgConnection,
    student: Uuid,
    class: Uuid,
) -> Result<(), Error> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM enrollments WHERE student_id=$1 AND class_id=$2 AND status IN ($3,$4) AND deleted_at IS NULL")
        .bind(student).bind(class).bind("pending").bind("active").fetch_one(conn).await?;
    if count > 0 { Err(DUPLICATE) } else { Ok(()) }
}

pub(super) struct NewRequest<'a> {
    pub(super) tenant: Uuid,
    pub(super) class: Uuid,
    pub(super) student: Uuid,
    pub(super) parent: Uuid,
    pub(super) email: &'a str,
    pub(super) billing_cycle: &'a str,
    pub(super) payment_method: &'a str,
    pub(super) slots: &'a [Slot],
    pub(super) note: Option<&'a str>,
}

pub(super) async fn create(conn: &mut PgConnection, p: NewRequest<'_>) -> Result<Request, Error> {
    let at = OffsetDateTime::now_utc();
    let row = sqlx::query("INSERT INTO private_schedule_requests (id,tenant_id,class_id,student_id,parent_id,parent_email,billing_cycle,payment_method,slots,note,status,created_at,chat_version) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *")
        .bind(Uuid::new_v4()).bind(p.tenant).bind(p.class).bind(p.student).bind(p.parent).bind(p.email).bind(p.billing_cycle).bind(p.payment_method)
        .bind(Json(p.slots)).bind(p.note).bind("pending").bind(PrimitiveDateTime::new(at.date(),at.time())).bind(0_i64)
        .fetch_one(conn).await?;
    Ok(Request::from_row(row)?)
}

pub(super) async fn reject(
    conn: &mut PgConnection,
    r: &Request,
    reason: Option<&str>,
    slots: Option<&[Slot]>,
) -> Result<Request, Error> {
    let row = if let Some(slots) = slots {
        sqlx::query("UPDATE private_schedule_requests SET status=$1,rejection_reason=$2,recommended_slots=$3,decided_at=now() WHERE id=$4 AND tenant_id=$5 AND status=$6 RETURNING *")
            .bind("rejected").bind(reason).bind(Json(slots)).bind(r.id).bind(r.tenant).bind("pending").fetch_optional(conn).await?
    } else {
        sqlx::query("UPDATE private_schedule_requests SET status=$1,rejection_reason=$2,decided_at=now() WHERE id=$3 AND tenant_id=$4 AND status=$5 RETURNING *")
            .bind("rejected").bind(reason).bind(r.id).bind(r.tenant).bind("pending").fetch_optional(conn).await?
    };
    Ok(Request::from_row(row.ok_or(TRANSITION)?)?)
}

pub(super) async fn parent_transition(
    db: &PgPool,
    parent: Uuid,
    id: Uuid,
    decline: bool,
) -> Result<Value, Error> {
    let mut tx = db.begin().await?;
    let req = request(&mut tx, Scope::Parent(parent), id, true).await?;
    let row = if decline {
        // Decline intentionally does not update decided_at and does not emit a
        // private-chat event; Go tests/repository preserve the rejection date.
        if req.status != "rejected" || req.recommended.is_none() {
            return Err(TRANSITION);
        }
        sqlx::query("UPDATE private_schedule_requests SET status=$1 WHERE id=$2 AND parent_id=$3 AND status=$4 AND recommended_slots IS NOT NULL RETURNING *")
            .bind("declined").bind(id).bind(parent).bind("rejected").fetch_optional(&mut *tx).await?
    } else {
        if req.status != "pending" {
            return Err(TRANSITION);
        }
        sqlx::query("UPDATE private_schedule_requests SET status=$1,rejection_reason=NULL,decided_at=now() WHERE id=$2 AND parent_id=$3 AND status=$4 RETURNING *")
            .bind("cancelled").bind(id).bind(parent).bind("pending").fetch_optional(&mut *tx).await?
    };
    let data = Request::from_row(row.ok_or(TRANSITION)?)?.response();
    tx.commit().await?;
    Ok(data)
}

pub(super) async fn save_approved(
    conn: &mut PgConnection,
    r: &Request,
    slots: &[Slot],
) -> Result<(), Error> {
    let changed = sqlx::query("UPDATE private_schedule_requests SET approved_slots=$1 WHERE id=$2 AND tenant_id=$3 AND approved_slots IS NULL")
        .bind(Json(slots)).bind(r.id).bind(r.tenant).execute(conn).await?.rows_affected();
    if changed != 1 {
        return Err(SELECTION_CONFLICT);
    }
    Ok(())
}

pub(super) async fn approve(
    conn: &mut PgConnection,
    actor: &Actor,
    req: &Request,
) -> Result<(), Error> {
    if req.status == "approved" {
        return Ok(());
    }
    let changed = sqlx::query("UPDATE private_schedule_requests SET status=$1,decided_at=now() WHERE id=$2 AND tenant_id=$3")
        .bind("approved").bind(req.id).bind(req.tenant).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(NOT_FOUND);
    }
    capture(conn, actor, req, "approved", true).await
}

/// A platform fee refusal reverses only the request's temporary approval and
/// supersedes its unsent event, retaining the materialized immutable slots.
pub(super) async fn reopen(
    conn: &mut PgConnection,
    req: &Request,
    recommendation: bool,
) -> Result<(), Error> {
    let status = if recommendation {
        "rejected"
    } else {
        "pending"
    };
    if req.status == status {
        return Ok(());
    }
    let changed = sqlx::query("UPDATE private_schedule_requests SET status=$1,decided_at=now() WHERE id=$2 AND tenant_id=$3")
        .bind(status).bind(req.id).bind(req.tenant).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(NOT_FOUND);
    }
    if req.status == "approved" {
        sqlx::query("UPDATE private_request_chat_outbox o SET status=$1,lease_token=NULL,last_error=$2 FROM private_request_chat_events e WHERE o.event_id=e.id AND e.request_id=$3 AND e.version=$4 AND o.status<>$5")
            .bind("superseded").bind("approval_reopened").bind(req.id).bind(req.version).bind("sent").execute(&mut *conn).await?;
        sqlx::query("UPDATE private_schedule_requests SET chat_version=chat_version+1 WHERE id=$1")
            .bind(req.id)
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// Port of privateChatRequests.capture. The actor and subject snapshot is
/// immutable and inserted in the same transaction as the decision.
pub(super) async fn capture(
    conn: &mut PgConnection,
    actor: &Actor,
    req: &Request,
    mut kind: &'static str,
    bump: bool,
) -> Result<(), Error> {
    let user = non_nil(&actor.user_id).ok_or(CHAT_ACTOR)?;
    let (actor_kind, role, member) = if kind == "created" {
        if !actor.is_parent || user != req.parent {
            return Err(CHAT_ACTOR);
        }
        ("parent", None, None)
    } else if kind == "approved" && actor.is_parent {
        if user != req.parent
            || req.status != "rejected"
            || req.recommended.as_ref().is_none_or(|s| s.is_empty())
        {
            return Err(CHAT_ACTOR);
        }
        kind = "recommendation_accepted";
        ("parent", None, None)
    } else {
        if actor.is_parent || non_nil(&actor.tenant_id) != Some(req.tenant) {
            return Err(CHAT_ACTOR);
        }
        (
            "member",
            Some(non_nil(&actor.role_id).ok_or(CHAT_ACTOR)?),
            Some(non_nil(&actor.member_id).ok_or(CHAT_ACTOR)?),
        )
    };
    let version = if bump {
        sqlx::query_scalar("UPDATE private_schedule_requests SET chat_version=chat_version+1 WHERE id=$1 RETURNING chat_version")
            .bind(req.id).fetch_one(&mut *conn).await?
    } else {
        req.version
    };
    let class: String = sqlx::query_scalar(
        "SELECT name FROM classes WHERE id=$1 AND tenant_id=$2 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(req.class)
    .bind(req.tenant)
    .fetch_one(&mut *conn)
    .await?;
    let student: String = sqlx::query_scalar("SELECT first_name FROM students WHERE id=$1 AND parent_id=$2 AND deleted_at IS NULL FOR SHARE")
        .bind(req.student).bind(req.parent).fetch_one(&mut *conn).await?;
    let mut slots = &req.slots;
    if kind == "approved"
        && let Some(approved) = req.approved.as_ref().filter(|s| !s.is_empty())
    {
        slots = approved;
    }
    if matches!(kind, "approved" | "recommendation_accepted")
        && let Some(recommended) = req.recommended.as_ref().filter(|s| !s.is_empty())
    {
        slots = recommended;
    }
    let event_id = Uuid::new_v4();
    sqlx::query("INSERT INTO private_request_chat_events (id,request_id,version,kind,tenant_id,parent_id,student_id,class_id,actor_user_id,actor_kind,transition_user_id,actor_role_id,actor_member_id,class_name,student_first_name,slots,recommended_slots,reason,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$9,$11,$12,$13,$14,$15,$16,$17,$18)")
        .bind(event_id).bind(req.id).bind(version).bind(kind).bind(req.tenant).bind(req.parent).bind(req.student).bind(req.class)
        .bind(user).bind(actor_kind).bind(role).bind(member).bind(class).bind(student).bind(Json(slots)).bind(req.recommended.as_ref().map(Json)).bind(req.reason.as_deref()).bind(OffsetDateTime::now_utc())
        .execute(&mut *conn).await?;
    sqlx::query("INSERT INTO private_request_chat_outbox (event_id) VALUES ($1)")
        .bind(event_id)
        .execute(conn)
        .await?;
    Ok(())
}

pub(super) struct Enrollment {
    pub(super) id: Uuid,
    pub(super) tenant: Uuid,
    pub(super) student: Uuid,
    pub(super) class: Uuid,
    pub(super) status: String,
    pub(super) key: Option<String>,
    pub(super) transaction: Option<Uuid>,
    pub(super) checkout: Option<String>,
    pub(super) payment_status: String,
    pub(super) gross: i64,
    schedule: Option<Uuid>,
    billing_cycle: String,
    joined: PrimitiveDateTime,
    updated: PrimitiveDateTime,
}

impl Enrollment {
    fn from_row(r: PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: r.try_get("id")?,
            tenant: r.try_get("tenant_id")?,
            student: r.try_get("student_id")?,
            class: r.try_get("class_id")?,
            status: r.try_get("status")?,
            key: r.try_get("idempotency_key")?,
            transaction: r.try_get("payment_transaction_id")?,
            checkout: r.try_get("checkout_session_url")?,
            payment_status: r
                .try_get::<Option<String>, _>("payment_status")?
                .unwrap_or_default(),
            gross: r.try_get("gross_amount")?,
            schedule: r.try_get("schedule_id")?,
            billing_cycle: r.try_get("billing_cycle")?,
            joined: r.try_get("joined_at")?,
            updated: r.try_get("updated_at")?,
        })
    }

    pub(super) fn response(&self) -> Value {
        self.response_with(&crate::ops_billing::PaymentInstructions::default())
    }

    pub(super) fn response_with(
        &self,
        instructions: &crate::ops_billing::PaymentInstructions,
    ) -> Value {
        let mut enrollment = json!({"id":self.id,"tenant_id":self.tenant,"student_id":self.student,"class_id":self.class,
            "status":self.status,"joined_at":go_stamp(self.joined),"updated_at":go_stamp(self.updated),"billing_cycle":self.billing_cycle});
        if let Some(schedule) = self.schedule {
            enrollment["schedule_id"] = json!(schedule);
        }
        let mut payment = json!({"transaction_id":self.transaction.unwrap_or_default(),"checkout_session_url":self.checkout.as_deref().unwrap_or_default(),"gross_amount":self.gross,"status":self.payment_status});
        instructions.apply_to(&mut payment);
        json!({"enrollment":enrollment,"payment":payment})
    }

    pub(super) fn fee_rejected(&self) -> bool {
        self.status == "dropped" && self.payment_status == "platform_fee_rejected"
    }
}

pub(super) async fn enrollment(
    conn: &mut PgConnection,
    parent: Uuid,
    key: &str,
) -> Result<Option<Enrollment>, Error> {
    let row = sqlx::query("SELECT e.* FROM enrollments e JOIN students s ON s.id=e.student_id WHERE e.idempotency_key=$1 AND s.parent_id=$2 AND e.deleted_at IS NULL ORDER BY e.id LIMIT 1")
        .bind(key).bind(parent).fetch_optional(conn).await?;
    Ok(row.map(Enrollment::from_row).transpose()?)
}

pub(super) async fn new_enrollment(
    conn: &mut PgConnection,
    req: &Request,
    gross: i64,
    key: &str,
) -> Result<Enrollment, Error> {
    let row = sqlx::query("INSERT INTO enrollments (id,tenant_id,student_id,class_id,parent_email,status,billing_cycle,idempotency_key,payment_status,gross_amount,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()) RETURNING *")
        .bind(Uuid::new_v4()).bind(req.tenant).bind(req.student).bind(req.class).bind((!req.email.is_empty()).then_some(req.email.as_str()))
        .bind("pending").bind(&req.billing_cycle).bind(key).bind("pending").bind(gross).fetch_one(conn).await?;
    Ok(Enrollment::from_row(row)?)
}

pub(super) async fn restore_enrollment(conn: &mut PgConnection, id: Uuid) -> Result<(), Error> {
    let changed = sqlx::query("UPDATE enrollments SET status=$1,payment_status=$1,updated_at=now() WHERE id=$2 AND status=$3 AND payment_status=$4 AND deleted_at IS NULL")
        .bind("pending").bind(id).bind("dropped").bind("platform_fee_rejected").execute(conn).await?.rows_affected();
    if changed != 1 {
        return Err(TRANSITION);
    }
    Ok(())
}

pub(super) async fn drop_rejected(db: &PgPool, id: Uuid, status: &str) -> Result<(), Error> {
    let mut tx = db.begin().await?;
    let current: String = sqlx::query_scalar(
        "SELECT status FROM enrollments WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if current == "pending" {
        sqlx::query("UPDATE enrollments SET status=$1,payment_status=$2,updated_at=now() WHERE id=$3 AND deleted_at IS NULL")
            .bind("dropped").bind(status).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// No stale enrollment status is written back: an activation may commit while
/// billing is still returning the invoice response.
pub(super) async fn save_payment(
    db: &PgPool,
    id: Uuid,
    transaction: Uuid,
    checkout: &str,
) -> Result<bool, Error> {
    let result = sqlx::query("UPDATE enrollments SET payment_transaction_id=$1,checkout_session_url=$2,updated_at=now() WHERE id=$3 AND payment_transaction_id IS NULL AND status IN ($4,$5) AND deleted_at IS NULL")
        .bind(transaction).bind(checkout).bind(id).bind("pending").bind("active").execute(db).await?;
    Ok(result.rows_affected() == 1)
}

fn month_end(date: Date) -> Date {
    // A Date read from a DATE column represents a calendar day, not an instant.
    Date::from_calendar_date(date.year(), date.month(), date.month().length(date.year()))
        .unwrap_or(date)
}

pub(super) async fn create_schedules(
    tx: &mut Transaction<'_, Postgres>,
    class: Uuid,
    enrollment: Uuid,
    slots: &[Slot],
) -> Result<(), Error> {
    let today = OffsetDateTime::now_utc().date();
    let end = month_end(today);
    for slot in slots {
        let schedule = Uuid::new_v4();
        sqlx::query("INSERT INTO class_schedules (id,class_id,enrollment_id,capacity,day_of_week,start_time,end_time,valid_from,sessions_generated_until) VALUES ($1,$2,$3,$4,$5,$6::time,$7::time,$8,$9)")
            .bind(schedule).bind(class).bind(enrollment).bind(1_i32).bind(slot.day_of_week as i32).bind(&slot.start_time).bind(&slot.end_time).bind(today).bind(end).execute(&mut **tx).await?;
        let mut day = today;
        while day <= end {
            if i64::from(day.weekday().number_from_monday()) == slot.day_of_week {
                sqlx::query("INSERT INTO class_sessions (id,class_id,schedule_id,enrollment_id,tutor_id,session_date,start_time,end_time,status) VALUES ($1,$2,$3,$4,$5,$6,$7::time,$8::time,$9)")
                    .bind(Uuid::new_v4()).bind(class).bind(schedule).bind(enrollment).bind(Uuid::nil()).bind(day).bind(&slot.start_time).bind(&slot.end_time).bind("scheduled").execute(&mut **tx).await?;
            }
            let Some(next) = day.next_day() else {
                break;
            };
            day = next;
        }
    }
    Ok(())
}
