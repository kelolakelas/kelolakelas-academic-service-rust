//! KEL-264 write surface: attendance (create / by-session / bulk / update), reports
//! (create / update / soft delete) and class sessions (soft delete / reschedule /
//! substitute tutor), ported from Go b5b197a. Every handler keeps the Go order:
//! authentication, route permission middleware, tenant/member context, path id, JSON bind
//! and validation, then the use case. Every value is bound; deletes are soft (UPDATE).

use axum::{
    Extension,
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use serde_json::{Map, Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder, Row, Transaction, types::Json};
use time::{OffsetDateTime, PrimitiveDateTime, macros::datetime};
use uuid::Uuid;

use crate::{
    gojson::{self, BindError, Decoder, Obj, Raw, Violations, go_date, go_stamp, go_time, runes},
    http::{Actor, RequestId},
    ops_routes::{Guard, go_uuid, guard, internal},
    ops_store::{self, Scope},
    routes::App,
    writes::{
        TUTOR_NOT_ELIGIBLE, TUTOR_UNAVAILABLE, bad_bind, fail, parse_day, success, tenant_guard,
    },
};

const STATUSES: [&str; 4] = ["present", "absent", "late", "excused"];
const SUSPENDED: &str = "suspended";
const PENDING: &str = "pending";
const ACTIVE: &str = "active";
const CANCELLED: &str = "cancelled";
const RESCHEDULED: &str = "rescheduled";
const SCHEDULED: &str = "scheduled";
const SESSION_NOT_FOUND: &str = "class session not found";

// ---------------------------------------------------------------- shared helpers

/// `RequirePermissionForTenantResourceDenyParent` + `uuid.Parse(tenant_id)` (401 on failure).
async fn deny_parent_guard(
    app: &App,
    headers: &HeaderMap,
    request: &RequestId,
    name: &'static str,
) -> Result<(Actor, Uuid), Response> {
    let actor = guard(app, headers, request, Guard::TenantResourceDenyParent(name)).await?;
    match go_uuid(&actor.tenant_id) {
        Some(tenant) => Ok((actor, tenant)),
        None => Err(fail(401, "Invalid tenant context")),
    }
}

fn member_of(actor: &Actor, message: &str) -> Result<Uuid, Response> {
    go_uuid(&actor.member_id).ok_or_else(|| fail(401, message))
}

fn kind(raw: &str) -> &'static str {
    match raw.as_bytes().first() {
        Some(b'[') => "array",
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        _ => "number",
    }
}

fn status_rule(v: &mut Violations, key: &str, status: &str) {
    if status.is_empty() {
        v.add(&format!("{key}.Status"), "Status", "required");
    } else if !STATUSES.contains(&status) {
        v.add(&format!("{key}.Status"), "Status", "oneof");
    }
}

fn required_uuid(v: &mut Violations, key: &str, field: &str, id: Uuid) {
    if id.is_nil() {
        v.add(&format!("{key}.{field}"), field, "required");
    }
}

/// Go `json.Marshal(float64)` for the in-range values validation admits.
fn go_float(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        json!(value as i64)
    } else {
        json!(value)
    }
}

fn json_uuid(value: &Value, key: &str) -> Option<Uuid> {
    value.get(key).and_then(Value::as_str).and_then(go_uuid)
}

/// `IsTutorForSession`: raw `Table("class_sessions cs")` count (no soft-delete scope).
async fn tutor_for_session(
    db: &PgPool,
    tenant: Uuid,
    session: Uuid,
    member: Uuid,
) -> Result<bool, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM class_sessions cs JOIN classes c ON c.id = cs.class_id \
         WHERE cs.id = $1 AND cs.tutor_id = $2 AND c.tenant_id = $3",
    )
    .bind(session)
    .bind(member)
    .bind(tenant)
    .fetch_one(db)
    .await?;
    Ok(count > 0)
}

/// `IsTutorForEnrollment`: raw `Table("enrollments e")` count joined to `class_teachers`.
async fn tutor_for_enrollment(
    db: &PgPool,
    enrollment: Uuid,
    member: Uuid,
) -> Result<bool, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM enrollments e JOIN class_teachers ct ON ct.class_id = e.class_id \
         WHERE e.id = $1 AND ct.teacher_id = $2",
    )
    .bind(enrollment)
    .bind(member)
    .fetch_one(db)
    .await?;
    Ok(count > 0)
}

/// `GetByIDForAccess(&tenant, nil, id)`: the enrollment status, or `None` (record not found).
async fn enrollment_status(
    db: &PgPool,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT enrollments.status FROM enrollments WHERE enrollments.id = $1 \
         AND enrollments.tenant_id = $2 AND enrollments.deleted_at IS NULL \
         ORDER BY enrollments.id LIMIT 1",
    )
    .bind(id)
    .bind(tenant)
    .fetch_optional(db)
    .await
}

// ---------------------------------------------------------------- attendance

/// Attendance use-case errors (sentinels the Go handlers map).
enum AttErr {
    Forbidden,
    Duplicate,
    SessionNotFound,
    Cancelled,
    Mismatch,
    Other,
}

impl From<sqlx::Error> for AttErr {
    fn from(_: sqlx::Error) -> Self {
        AttErr::Other
    }
}

/// `writeAttendanceCreateResult` (create / by-session) and the bulk mapping.
fn attendance_failure(error: AttErr) -> Response {
    match error {
        AttErr::Forbidden => fail(403, "Tutor is not assigned to this session"),
        AttErr::Duplicate => fail(409, "Attendance already exists"),
        AttErr::SessionNotFound => fail(404, "Class session not found"),
        AttErr::Cancelled => fail(400, "class session is cancelled"),
        AttErr::Mismatch => fail(400, "enrollment does not belong to this session"),
        AttErr::Other => fail(400, "Invalid attendance"),
    }
}

/// The attendance row a successful create returns (`Enrollment`/`Session` nil, omitted).
fn attendance_json(
    id: Uuid,
    enrollment: Uuid,
    session: Uuid,
    date: time::Date,
    status: &str,
    created: PrimitiveDateTime,
    updated: PrimitiveDateTime,
) -> Value {
    json!({
        "id": id,
        "enrollment_id": enrollment,
        "session_id": session,
        "date": go_date(date),
        "status": status,
        "created_at": go_stamp(created),
        "updated_at": go_stamp(updated),
    })
}

struct CohortSession {
    id: Uuid,
    class_id: Uuid,
    schedule: Option<Uuid>,
    enrollment: Option<Uuid>,
    origin: Option<Uuid>,
    status: String,
    date: time::Date,
}

type CohortTuple = (
    Uuid,
    Uuid,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    String,
    time::Date,
);

/// `FindSessionForAttendance`: tenant-scoped, soft-delete scoped.
async fn find_session(
    db: &PgPool,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<CohortSession>, sqlx::Error> {
    let row: Option<CohortTuple> = sqlx::query_as(
        "SELECT class_sessions.id, class_sessions.class_id, class_sessions.schedule_id, \
         class_sessions.enrollment_id, class_sessions.rescheduled_from_session_id, \
         class_sessions.status, class_sessions.session_date FROM class_sessions \
         JOIN classes c ON c.id = class_sessions.class_id WHERE class_sessions.id = $1 \
         AND c.tenant_id = $2 AND class_sessions.deleted_at IS NULL \
         ORDER BY class_sessions.id LIMIT 1",
    )
    .bind(id)
    .bind(tenant)
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(id, class_id, schedule, enrollment, origin, status, date)| CohortSession {
            id,
            class_id,
            schedule,
            enrollment,
            origin,
            status,
            date,
        },
    ))
}

/// `resolveSessionCohort`: the session and the schedule whose enrollments form its cohort.
async fn resolve_cohort(
    db: &PgPool,
    tenant: Uuid,
    id: Uuid,
) -> Result<(CohortSession, Option<Uuid>), AttErr> {
    let Some(session) = find_session(db, tenant, id).await? else {
        return Err(AttErr::SessionNotFound);
    };
    if session.status == CANCELLED {
        return Err(AttErr::Cancelled);
    }
    if session.enrollment.is_some() {
        return Ok((session, None));
    }
    if let Some(schedule) = session.schedule {
        return Ok((session, Some(schedule)));
    }
    if let Some(origin) = session.origin {
        let origin = find_session(db, tenant, origin).await?;
        return match origin.and_then(|o| o.schedule) {
            Some(schedule) => Ok((session, Some(schedule))),
            None => Err(AttErr::SessionNotFound),
        };
    }
    let origins = ops_store::rescheduled_origins(db, tenant, session.class_id).await?;
    match origins.as_slice() {
        [Some(schedule)] => {
            let schedule = *schedule;
            Ok((session, Some(schedule)))
        }
        _ => Err(AttErr::SessionNotFound),
    }
}

/// `checkCohort`.
async fn check_cohort(
    db: &PgPool,
    tenant: Uuid,
    session: &CohortSession,
    cohort: Option<Uuid>,
    enrollments: &[Uuid],
) -> Result<(), AttErr> {
    if let Some(private) = session.enrollment {
        if enrollments.iter().any(|id| *id != private) {
            return Err(AttErr::Mismatch);
        }
        return match enrollment_status(db, tenant, private).await? {
            Some(status) if status != SUSPENDED => Ok(()),
            _ => Err(AttErr::Mismatch),
        };
    }
    let Some(schedule) = cohort else {
        return Err(AttErr::SessionNotFound);
    };
    let members: Vec<Uuid> = sqlx::query_scalar(
        "SELECT enrollments.id FROM enrollments WHERE enrollments.schedule_id = $1 \
         AND enrollments.tenant_id = $2 AND enrollments.status IN ($3, $4) \
         AND enrollments.deleted_at IS NULL",
    )
    .bind(schedule)
    .bind(tenant)
    .bind(PENDING)
    .bind(ACTIVE)
    .fetch_all(db)
    .await?;
    if enrollments.iter().all(|id| members.contains(id)) {
        Ok(())
    } else {
        Err(AttErr::Mismatch)
    }
}

async fn existing_attendance(
    db: &PgPool,
    session: Uuid,
    enrollment: Uuid,
) -> Result<bool, sqlx::Error> {
    let found: Option<Uuid> = sqlx::query_scalar(
        "SELECT attendances.id FROM attendances WHERE attendances.session_id = $1 \
         AND attendances.enrollment_id = $2 ORDER BY attendances.id LIMIT 1",
    )
    .bind(session)
    .bind(enrollment)
    .fetch_optional(db)
    .await?;
    Ok(found.is_some())
}

async fn insert_attendance(
    db: &PgPool,
    enrollment: Uuid,
    session: Uuid,
    date: time::Date,
    status: &str,
) -> Result<Value, AttErr> {
    let id = Uuid::new_v4();
    let row = sqlx::query(
        "INSERT INTO attendances (id, enrollment_id, session_id, date, status, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, now(), now()) RETURNING created_at, updated_at",
    )
    .bind(id)
    .bind(enrollment)
    .bind(session)
    .bind(date)
    .bind(status)
    .fetch_one(db)
    .await?;
    // GORM's TranslateError is off: a unique violation is a plain error (400 "Invalid attendance").
    Ok(attendance_json(
        id,
        enrollment,
        session,
        date,
        status,
        row.get(0),
        row.get(1),
    ))
}

/// `createForSession`.
async fn create_for_session(
    db: &PgPool,
    tenant: Uuid,
    member: Uuid,
    enrollment: Uuid,
    session: Uuid,
    status: &str,
) -> Result<Value, AttErr> {
    let (session, cohort) = resolve_cohort(db, tenant, session).await?;
    if !tutor_for_session(db, tenant, session.id, member).await? {
        return Err(AttErr::Forbidden);
    }
    check_cohort(db, tenant, &session, cohort, &[enrollment]).await?;
    if existing_attendance(db, session.id, enrollment).await? {
        return Err(AttErr::Duplicate);
    }
    insert_attendance(db, enrollment, session.id, session.date, status).await
}

struct AttCreate {
    enrollment: Uuid,
    schedule: Option<Uuid>,
    session: Option<Uuid>,
    date: String,
    status: String,
}

fn bind_att_create(body: &[u8]) -> Result<AttCreate, BindError> {
    const TY: &str = "CreateAttendanceRequest";
    let obj = gojson::decode_body(body, TY, "domain.CreateAttendanceRequest")?;
    let mut d = Decoder::new();
    let mut req = AttCreate {
        enrollment: Uuid::nil(),
        schedule: None,
        session: None,
        date: String::new(),
        status: String::new(),
    };
    if let Some(obj) = &obj {
        req.enrollment = obj.uuid(&mut d, "enrollment_id").unwrap_or_else(Uuid::nil);
        req.schedule = obj.uuid(&mut d, "schedule_id");
        req.session = obj.uuid(&mut d, "session_id");
        req.date = obj.string(&mut d, "date").unwrap_or_default();
        req.status = obj.string(&mut d, "status").unwrap_or_default();
    }
    d.finish()?;
    let mut v = Violations::default();
    required_uuid(&mut v, TY, "EnrollmentID", req.enrollment);
    if !req.date.is_empty() && parse_day(&req.date).is_none() {
        v.add(&format!("{TY}.Date"), "Date", "datetime");
    }
    status_rule(&mut v, TY, &req.status);
    v.finish()?;
    Ok(req)
}

/// `FindForAttendance` (legacy schedule_id + date addressing).
async fn find_for_attendance(
    db: &PgPool,
    tenant: Uuid,
    schedule: Uuid,
    enrollment: Uuid,
    date: time::Date,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT class_sessions.id FROM class_sessions JOIN classes c ON c.id = class_sessions.class_id \
         WHERE c.tenant_id = $1 AND class_sessions.schedule_id = $2 AND class_sessions.session_date = $3 \
         AND ((class_sessions.enrollment_id = $4 AND class_sessions.enrollment_id IS NOT NULL \
         AND NOT EXISTS (SELECT 1 FROM enrollments pe WHERE pe.id = class_sessions.enrollment_id \
         AND pe.status = $5)) OR (class_sessions.enrollment_id IS NULL AND EXISTS (SELECT 1 FROM \
         enrollments e WHERE e.id = $4 AND e.schedule_id = $2 AND e.status <> $5 \
         AND e.deleted_at IS NULL))) AND class_sessions.deleted_at IS NULL \
         ORDER BY class_sessions.id LIMIT 1",
    )
    .bind(tenant)
    .bind(schedule)
    .bind(date)
    .bind(enrollment)
    .bind(SUSPENDED)
    .fetch_optional(db)
    .await
}

async fn create_attendance_uc(
    db: &PgPool,
    tenant: Uuid,
    member: Uuid,
    req: AttCreate,
) -> Result<Value, AttErr> {
    if let Some(session) = req.session {
        if req.schedule.is_some() || !req.date.is_empty() {
            return Err(AttErr::Other);
        }
        return create_for_session(db, tenant, member, req.enrollment, session, &req.status).await;
    }
    let (Some(schedule), Some(date)) = (req.schedule, parse_day(&req.date)) else {
        return Err(AttErr::Other);
    };
    let Some(session) = find_for_attendance(db, tenant, schedule, req.enrollment, date).await?
    else {
        return Err(AttErr::SessionNotFound);
    };
    if !tutor_for_session(db, tenant, session, member).await? {
        return Err(AttErr::Forbidden);
    }
    let duplicate: Option<Uuid> = sqlx::query_scalar(
        "SELECT attendances.id FROM attendances WHERE enrollment_id = $1 AND session_id = $2 \
         AND date = $3 ORDER BY attendances.id LIMIT 1",
    )
    .bind(req.enrollment)
    .bind(session)
    .bind(date)
    .fetch_optional(db)
    .await?;
    if duplicate.is_some() {
        return Err(AttErr::Duplicate);
    }
    insert_attendance(db, req.enrollment, session, date, &req.status).await
}

pub async fn create_attendance(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (actor, tenant) =
        match deny_parent_guard(&app, &headers, &request, "attendance:create").await {
            Ok(ok) => ok,
            Err(response) => return response,
        };
    let member = match member_of(&actor, "Invalid user context") {
        Ok(member) => member,
        Err(response) => return response,
    };
    let req = match bind_att_create(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    match create_attendance_uc(&app.writer, tenant, member, req).await {
        Ok(data) => success(201, "Attendance created successfully", data),
        Err(error) => attendance_failure(error),
    }
}

fn bind_att_by_session(body: &[u8]) -> Result<(Uuid, Uuid, String), BindError> {
    const TY: &str = "CreateAttendanceBySessionRequest";
    let obj = gojson::decode_body(body, TY, "domain.CreateAttendanceBySessionRequest")?;
    let mut d = Decoder::new();
    let (mut enrollment, mut session, mut status) = (Uuid::nil(), Uuid::nil(), String::new());
    if let Some(obj) = &obj {
        enrollment = obj.uuid(&mut d, "enrollment_id").unwrap_or_else(Uuid::nil);
        session = obj.uuid(&mut d, "session_id").unwrap_or_else(Uuid::nil);
        status = obj.string(&mut d, "status").unwrap_or_default();
    }
    d.finish()?;
    let mut v = Violations::default();
    required_uuid(&mut v, TY, "EnrollmentID", enrollment);
    required_uuid(&mut v, TY, "SessionID", session);
    status_rule(&mut v, TY, &status);
    v.finish()?;
    Ok((enrollment, session, status))
}

pub async fn create_attendance_by_session(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (actor, tenant) =
        match deny_parent_guard(&app, &headers, &request, "attendance:create").await {
            Ok(ok) => ok,
            Err(response) => return response,
        };
    let member = match member_of(&actor, "Invalid user context") {
        Ok(member) => member,
        Err(response) => return response,
    };
    let (enrollment, session, status) = match bind_att_by_session(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    match create_for_session(&app.writer, tenant, member, enrollment, session, &status).await {
        Ok(data) => success(201, "Attendance created successfully", data),
        Err(error) => attendance_failure(error),
    }
}

struct BulkItem {
    enrollment: Uuid,
    status: String,
}

fn bind_bulk(body: &[u8]) -> Result<(Uuid, Vec<BulkItem>), BindError> {
    const TY: &str = "BulkAttendanceRequest";
    let obj = gojson::decode_body(body, TY, "domain.BulkAttendanceRequest")?;
    let mut d = Decoder::new();
    let mut session = Uuid::nil();
    let mut items: Option<Vec<BulkItem>> = None;
    if let Some(obj) = &obj {
        session = obj.uuid(&mut d, "session_id").unwrap_or_else(Uuid::nil);
        items = obj
            .array(&mut d, "items", "[]domain.BulkAttendanceItem")
            .map(|raw| bulk_items(&mut d, &raw));
    }
    d.finish()?;
    let mut v = Violations::default();
    required_uuid(&mut v, TY, "SessionID", session);
    match &items {
        None => v.add(&format!("{TY}.Items"), "Items", "required"),
        Some(list) if list.is_empty() => v.add(&format!("{TY}.Items"), "Items", "min"),
        Some(list) if list.len() > 200 => v.add(&format!("{TY}.Items"), "Items", "max"),
        Some(list) => {
            for (i, item) in list.iter().enumerate() {
                let key = format!("{TY}.Items[{i}]");
                required_uuid(&mut v, &key, "EnrollmentID", item.enrollment);
                status_rule(&mut v, &key, &item.status);
            }
        }
    }
    v.finish()?;
    Ok((session, items.unwrap_or_default()))
}

fn bulk_items(d: &mut Decoder, raw: &[Raw]) -> Vec<BulkItem> {
    let mut out = Vec::with_capacity(raw.len());
    for value in raw {
        match gojson::object(value, "BulkAttendanceRequest.items") {
            Some(item) => out.push(BulkItem {
                enrollment: item.uuid(d, "enrollment_id").unwrap_or_else(Uuid::nil),
                status: item.string(d, "status").unwrap_or_default(),
            }),
            None => {
                if value.get() != "null" {
                    d.save(format!(
                        "json: cannot unmarshal {} into Go struct field BulkAttendanceRequest.items \
                         of type domain.BulkAttendanceItem",
                        kind(value.get())
                    ));
                }
                out.push(BulkItem {
                    enrollment: Uuid::nil(),
                    status: String::new(),
                });
            }
        }
    }
    out
}

/// `dedupeBulkItems`: one row per enrollment, the last status wins, first position kept.
fn dedupe(items: Vec<BulkItem>) -> Vec<BulkItem> {
    let mut out: Vec<BulkItem> = Vec::with_capacity(items.len());
    for item in items {
        match out
            .iter_mut()
            .find(|seen| seen.enrollment == item.enrollment)
        {
            Some(seen) => seen.status = item.status,
            None => out.push(item),
        }
    }
    out
}

async fn bulk_uc(
    db: &PgPool,
    tenant: Uuid,
    member: Uuid,
    session: Uuid,
    items: Vec<BulkItem>,
) -> Result<Value, AttErr> {
    let (session, cohort) = resolve_cohort(db, tenant, session).await?;
    if !tutor_for_session(db, tenant, session.id, member).await? {
        return Err(AttErr::Forbidden);
    }
    let items = dedupe(items);
    let enrollments: Vec<Uuid> = items.iter().map(|i| i.enrollment).collect();
    check_cohort(db, tenant, &session, cohort, &enrollments).await?;
    let mut tx = db.begin().await?;
    // Tenant-scoped guard first (raw Table: no soft-delete scope); nothing written on a miss.
    let guard: Option<time::Date> = sqlx::query_scalar(
        "SELECT cs.session_date FROM class_sessions cs JOIN classes c ON c.id = cs.class_id \
         WHERE cs.id = $1 AND c.tenant_id = $2",
    )
    .bind(session.id)
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    if guard.is_none() {
        return Err(AttErr::SessionNotFound);
    }
    let ids: Vec<Uuid> = items.iter().map(|_| Uuid::new_v4()).collect();
    let statuses: Vec<String> = items.iter().map(|i| i.status.clone()).collect();
    // The tenant predicate stays in the write statement (Go `UpsertBulk`).
    sqlx::query(
        "INSERT INTO attendances (id, enrollment_id, session_id, date, status, created_at, updated_at) \
         SELECT v.id, v.enrollment_id, s.id, s.session_date, v.status, now(), now() \
         FROM unnest($1::uuid[], $2::uuid[], $3::text[]) AS v(id, enrollment_id, status) \
         JOIN (SELECT cs.id, cs.session_date FROM class_sessions cs JOIN classes c ON c.id = cs.class_id \
         WHERE cs.id = $4 AND c.tenant_id = $5) AS s ON true \
         ON CONFLICT (session_id, enrollment_id) DO UPDATE SET status = EXCLUDED.status, \
         date = EXCLUDED.date, updated_at = now()",
    )
    .bind(&ids)
    .bind(&enrollments)
    .bind(&statuses)
    .bind(session.id)
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    let mut select = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} FROM attendances a WHERE a.session_id = ",
        ops_store::attendance("a", false)
    ));
    select
        .push_bind(session.id)
        .push(" AND a.enrollment_id = ANY(")
        .push_bind(&enrollments)
        .push(") ORDER BY a.enrollment_id");
    let rows: Vec<Json<Value>> = select.build_query_scalar().fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(json!({
        "session_id": session.id,
        "attendances": rows.into_iter().map(|row| row.0).collect::<Vec<_>>(),
    }))
}

pub async fn create_attendance_bulk(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (actor, tenant) =
        match deny_parent_guard(&app, &headers, &request, "attendance:create").await {
            Ok(ok) => ok,
            Err(response) => return response,
        };
    let member = match member_of(&actor, "Invalid user context") {
        Ok(member) => member,
        Err(response) => return response,
    };
    let (session, items) = match bind_bulk(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    match bulk_uc(&app.writer, tenant, member, session, items).await {
        Ok(data) => success(201, "Bulk attendance recorded successfully", data),
        Err(AttErr::Duplicate) => attendance_failure(AttErr::Other),
        Err(error) => attendance_failure(error),
    }
}

fn bind_status(body: &[u8]) -> Result<String, BindError> {
    const TY: &str = "UpdateAttendanceRequest";
    let obj = gojson::decode_body(body, TY, "domain.UpdateAttendanceRequest")?;
    let mut d = Decoder::new();
    let status = obj
        .as_ref()
        .and_then(|obj| obj.string(&mut d, "status"))
        .unwrap_or_default();
    d.finish()?;
    let mut v = Violations::default();
    status_rule(&mut v, TY, &status);
    v.finish()?;
    Ok(status)
}

enum UpdateErr {
    NotFound,
    Forbidden,
    Internal,
}

impl From<sqlx::Error> for UpdateErr {
    fn from(error: sqlx::Error) -> Self {
        internal("academic write", &error);
        UpdateErr::Internal
    }
}

pub async fn update_attendance(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> Response {
    let (actor, tenant) =
        match deny_parent_guard(&app, &headers, &request, "attendance:update").await {
            Ok(ok) => ok,
            Err(response) => return response,
        };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid attendance ID");
    };
    let status = match bind_status(&body) {
        Ok(status) => status,
        Err(error) => return bad_bind(error),
    };
    let member = match member_of(&actor, "Invalid member context") {
        Ok(member) => member,
        Err(response) => return response,
    };
    let result: Result<Value, UpdateErr> = async {
        let db = &app.writer;
        let Some(mut item) = ops_store::attendance_by_id(db, Scope::Tenant(tenant), id).await?
        else {
            return Err(UpdateErr::NotFound);
        };
        let session = json_uuid(&item, "session_id").ok_or(UpdateErr::Internal)?;
        if !tutor_for_session(db, tenant, session, member).await? {
            return Err(UpdateErr::Forbidden);
        }
        let updated: PrimitiveDateTime = sqlx::query_scalar(
            "UPDATE attendances SET status = $1, updated_at = now() WHERE id = $2 RETURNING updated_at",
        )
        .bind(&status)
        .bind(id)
        .fetch_one(db)
        .await?;
        item["status"] = json!(status);
        item["updated_at"] = json!(go_stamp(updated));
        Ok(item)
    }
    .await;
    match result {
        Ok(data) => success(200, "Attendance updated successfully", data),
        Err(UpdateErr::Forbidden) => fail(403, "Tutor is not assigned to this session"),
        Err(UpdateErr::NotFound) => fail(404, "Attendance not found"),
        Err(UpdateErr::Internal) => fail(500, "Failed to update attendance"),
    }
}

// ---------------------------------------------------------------- reports

struct ReportReq {
    enrollment: Uuid,
    title: String,
    notes: Option<String>,
    score: Option<f64>,
}

fn bind_report(body: &[u8], create: bool) -> Result<ReportReq, BindError> {
    let (ty, go) = if create {
        ("CreateReportRequest", "domain.CreateReportRequest")
    } else {
        ("UpdateReportRequest", "domain.UpdateReportRequest")
    };
    let obj = gojson::decode_body(body, ty, go)?;
    let mut d = Decoder::new();
    let mut req = ReportReq {
        enrollment: Uuid::nil(),
        title: String::new(),
        notes: None,
        score: None,
    };
    if let Some(obj) = &obj {
        report_fields(&mut d, obj, create, &mut req);
    }
    d.finish()?;
    let mut v = Violations::default();
    if create {
        required_uuid(&mut v, ty, "EnrollmentID", req.enrollment);
    }
    if req.title.is_empty() {
        v.add(&format!("{ty}.Title"), "Title", "required");
    } else if runes(&req.title) > 255 {
        v.add(&format!("{ty}.Title"), "Title", "max");
    }
    if let Some(score) = req.score {
        if score < 0.0 {
            v.add(&format!("{ty}.Score"), "Score", "gte");
        } else if score > 100.0 {
            v.add(&format!("{ty}.Score"), "Score", "lte");
        }
    }
    v.finish()?;
    Ok(req)
}

fn report_fields(d: &mut Decoder, obj: &Obj, create: bool, req: &mut ReportReq) {
    if create {
        req.enrollment = obj.uuid(d, "enrollment_id").unwrap_or_else(Uuid::nil);
    }
    req.title = obj.string(d, "title").unwrap_or_default();
    req.notes = obj.string(d, "evaluation_notes");
    req.score = obj.float(d, "score");
}

/// Go `strconv.FormatFloat(v, 'f', -1, 64)`: pgx's text form of a float64 bound to `numeric`.
fn numeric_text(score: Option<f64>) -> Option<String> {
    score.map(|s| format!("{s}"))
}

fn set_optional(item: &mut Value, key: &str, value: Option<Value>) {
    if let Value::Object(map) = item {
        match value {
            Some(value) => {
                map.insert(key.into(), value);
            }
            None => {
                map.remove(key);
            }
        }
    }
}

pub async fn create_report(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (actor, tenant) = match deny_parent_guard(&app, &headers, &request, "report:create").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let reporter = match member_of(&actor, "Invalid user context") {
        Ok(member) => member,
        Err(response) => return response,
    };
    let req = match bind_report(&body, true) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    enum Err {
        Forbidden,
        Other,
    }
    let result: Result<Value, Err> = async {
        let db = &app.writer;
        let other = |_| Err::Other;
        if enrollment_status(db, tenant, req.enrollment)
            .await
            .map_err(other)?
            .is_none()
        {
            return Err(Err::Other);
        }
        if !tutor_for_enrollment(db, req.enrollment, reporter)
            .await
            .map_err(other)?
        {
            return Err(Err::Forbidden);
        }
        let id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO reports (id, tenant_id, enrollment_id, reporter_id, title, evaluation_notes, \
             score, created_at, updated_at, deleted_at) VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, \
             now(), now(), NULL) RETURNING created_at, updated_at",
        )
        .bind(id)
        .bind(tenant)
        .bind(req.enrollment)
        .bind(reporter)
        .bind(&req.title)
        .bind(req.notes.as_deref())
        .bind(numeric_text(req.score))
        .fetch_one(db)
        .await
        .map_err(other)?;
        let created: PrimitiveDateTime = row.get(0);
        let updated: PrimitiveDateTime = row.get(1);
        let mut item = json!({
            "id": id,
            "tenant_id": tenant,
            "enrollment_id": req.enrollment,
            "reporter_id": reporter,
            "title": req.title,
            "created_at": go_stamp(created),
            "updated_at": go_stamp(updated),
            "deleted_at": null,
        });
        set_optional(&mut item, "evaluation_notes", req.notes.map(Value::String));
        set_optional(&mut item, "score", req.score.map(go_float));
        Ok(item)
    }
    .await;
    match result {
        Ok(data) => success(201, "Report created successfully", data),
        Err(Err::Forbidden) => fail(403, "Tutor is not assigned to this enrollment"),
        Err(Err::Other) => fail(400, "Invalid report"),
    }
}

/// `Get` + `IsTutorForEnrollment` shared by report update and delete.
async fn owned_report(
    db: &PgPool,
    tenant: Uuid,
    member: Uuid,
    id: Uuid,
) -> Result<Value, UpdateErr> {
    let Some(item) = ops_store::report_by_id(db, Scope::Tenant(tenant), id).await? else {
        return Err(UpdateErr::NotFound);
    };
    let enrollment = json_uuid(&item, "enrollment_id").ok_or(UpdateErr::Internal)?;
    if !tutor_for_enrollment(db, enrollment, member).await? {
        return Err(UpdateErr::Forbidden);
    }
    Ok(item)
}

fn report_result(result: Result<Value, UpdateErr>, ok: &str, failed: &str) -> Response {
    match result {
        Ok(data) => success(200, ok, data),
        Err(UpdateErr::NotFound) => fail(404, "Report not found"),
        Err(UpdateErr::Forbidden) => fail(403, "Tutor is not assigned to this enrollment"),
        Err(UpdateErr::Internal) => fail(500, failed),
    }
}

pub async fn update_report(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> Response {
    let (actor, tenant) = match deny_parent_guard(&app, &headers, &request, "report:update").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid report ID");
    };
    let req = match bind_report(&body, false) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    let member = match member_of(&actor, "Invalid user context") {
        Ok(member) => member,
        Err(response) => return response,
    };
    let result = async {
        let db = &app.writer;
        let mut item = owned_report(db, tenant, member, id).await?;
        let updated: PrimitiveDateTime = sqlx::query_scalar(
            "UPDATE reports SET title = $1, evaluation_notes = $2, score = $3::numeric, \
             updated_at = now() WHERE id = $4 AND deleted_at IS NULL RETURNING updated_at",
        )
        .bind(&req.title)
        .bind(req.notes.as_deref())
        .bind(numeric_text(req.score))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(UpdateErr::NotFound)?;
        item["title"] = json!(req.title);
        set_optional(&mut item, "evaluation_notes", req.notes.map(Value::String));
        set_optional(&mut item, "score", req.score.map(go_float));
        item["updated_at"] = json!(go_stamp(updated));
        Ok(item)
    }
    .await;
    report_result(
        result,
        "Report updated successfully",
        "Failed to update report",
    )
}

pub async fn delete_report(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let (actor, tenant) = match deny_parent_guard(&app, &headers, &request, "report:delete").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid report ID");
    };
    let member = match member_of(&actor, "Invalid user context") {
        Ok(member) => member,
        Err(response) => return response,
    };
    let result = async {
        let db = &app.writer;
        owned_report(db, tenant, member, id).await?;
        sqlx::query("UPDATE reports SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .execute(db)
            .await?;
        Ok(Value::Null)
    }
    .await;
    report_result(
        result,
        "Report deleted successfully",
        "Failed to delete report",
    )
}

// ---------------------------------------------------------------- sessions

/// `DELETE /sessions/:id` (`SessionHandler.DeleteSession`).
pub async fn delete_session(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let actor = match guard(&app, &headers, &request, Guard::Require("schedule:update")).await {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid session ID");
    };
    let Some(tenant) = go_uuid(&actor.tenant_id) else {
        return fail(401, "Invalid tenant context");
    };
    let result: Result<(), UpdateErr> = async {
        let mut tx = app.writer.begin().await?;
        // `GetByID` (soft-delete scoped) with the `Class` preload (also soft-delete scoped).
        let found: Option<(Option<Uuid>,)> = sqlx::query_as(
            "SELECT c.tenant_id FROM class_sessions cs LEFT JOIN classes c ON c.id = cs.class_id \
             AND c.deleted_at IS NULL WHERE cs.id = $1 AND cs.deleted_at IS NULL \
             ORDER BY cs.id LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((owner,)) = found else {
            return Err(UpdateErr::NotFound);
        };
        if owner != Some(tenant) {
            return Err(UpdateErr::Forbidden);
        }
        sqlx::query(
            "UPDATE class_sessions SET deleted_at = now() WHERE id = $1 AND class_id IN \
             (SELECT id FROM classes WHERE tenant_id = $2) AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    match result {
        Ok(()) => success(200, "Session deleted successfully", Value::Null),
        Err(UpdateErr::Forbidden) => fail(403, "class session access forbidden"),
        Err(UpdateErr::NotFound) => fail(404, SESSION_NOT_FOUND),
        Err(UpdateErr::Internal) => fail(500, "Failed to delete session"),
    }
}

/// A `GetByIDForTenant` session: its Go JSON (with preloads) and the columns `Save` writes back.
struct Loaded {
    json: Value,
    class_id: Uuid,
    schedule: Option<Uuid>,
    enrollment: Option<Uuid>,
    origin: Option<Uuid>,
    tutor: Uuid,
    date: time::Date,
    start: String,
    end: String,
    status: String,
}

type LoadedTuple = (
    Json<Value>,
    Uuid,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Uuid,
    time::Date,
    String,
    String,
    String,
);

async fn load_session(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<Loaded>, sqlx::Error> {
    let mut select = QueryBuilder::<Postgres>::new(format!(
        "SELECT {}, cs.class_id, cs.schedule_id, cs.enrollment_id, cs.rescheduled_from_session_id, \
         cs.tutor_id, cs.session_date, cs.start_time::text, cs.end_time::text, cs.status \
         FROM class_sessions cs JOIN classes c ON c.id = cs.class_id WHERE cs.id = ",
        ops_store::session("cs")
    ));
    select
        .push_bind(id)
        .push(" AND c.tenant_id = ")
        .push_bind(tenant)
        .push(" AND cs.deleted_at IS NULL ORDER BY cs.id LIMIT 1");
    let row: Option<LoadedTuple> = select.build_query_as().fetch_optional(&mut **tx).await?;
    Ok(row.map(
        |(json, class_id, schedule, enrollment, origin, tutor, date, start, end, status)| Loaded {
            json: json.0,
            class_id,
            schedule,
            enrollment,
            origin,
            tutor,
            date,
            start,
            end,
            status,
        },
    ))
}

/// gorm `Save(session)`: every column written back from the loaded struct (no row lock, as Go).
async fn save_session(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    s: &Loaded,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE class_sessions SET class_id = $1, schedule_id = $2, enrollment_id = $3, \
         rescheduled_from_session_id = $4, tutor_id = $5, session_date = $6, start_time = $7::time, \
         end_time = $8::time, status = $9, deleted_at = NULL WHERE deleted_at IS NULL AND id = $10",
    )
    .bind(s.class_id)
    .bind(s.schedule)
    .bind(s.enrollment)
    .bind(s.origin)
    .bind(s.tutor)
    .bind(s.date)
    .bind(&s.start)
    .bind(&s.end)
    .bind(&s.status)
    .bind(id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

struct Reschedule {
    session: Uuid,
    date: Option<OffsetDateTime>,
    start: String,
    end: String,
}

fn bind_reschedule(body: &[u8]) -> Result<Reschedule, BindError> {
    const TY: &str = "RescheduleSessionRequest";
    let obj = gojson::decode_body(body, TY, "domain.RescheduleSessionRequest")?;
    let mut d = Decoder::new();
    let mut req = Reschedule {
        session: Uuid::nil(),
        date: None,
        start: String::new(),
        end: String::new(),
    };
    let mut location = None;
    if let Some(obj) = &obj {
        req.session = obj.uuid(&mut d, "session_id").unwrap_or_else(Uuid::nil);
        req.date = obj.time(&mut d, "new_session_date");
        req.start = obj.string(&mut d, "new_start_time").unwrap_or_default();
        req.end = obj.string(&mut d, "new_end_time").unwrap_or_default();
        location = obj.string(&mut d, "new_location");
    }
    d.finish()?;
    let mut v = Violations::default();
    required_uuid(&mut v, TY, "SessionID", req.session);
    if req
        .date
        .is_none_or(|at| at == datetime!(0001-01-01 0:00 UTC))
    {
        v.add(
            &format!("{TY}.NewSessionDate"),
            "NewSessionDate",
            "required",
        );
    }
    if req.start.is_empty() {
        v.add(&format!("{TY}.NewStartTime"), "NewStartTime", "required");
    }
    if req.end.is_empty() {
        v.add(&format!("{TY}.NewEndTime"), "NewEndTime", "required");
    }
    if location.as_deref().is_some_and(|l| runes(l) > 255) {
        v.add(&format!("{TY}.NewLocation"), "NewLocation", "max");
    }
    v.finish()?;
    Ok(req)
}

async fn reschedule_tx(app: &App, tenant: Uuid, req: Reschedule) -> Result<Value, UpdateErr> {
    let mut tx = app.writer.begin().await?;
    let Some(mut target) = load_session(&mut tx, tenant, req.session).await? else {
        return Err(UpdateErr::NotFound);
    };
    target.status = RESCHEDULED.into();
    save_session(&mut tx, req.session, &target).await?;
    // `normalizeDate(req.NewSessionDate)`: midnight in the request's own offset.
    let date = req
        .date
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .replace_time(time::Time::MIDNIGHT);
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO class_sessions (id, class_id, schedule_id, enrollment_id, \
         rescheduled_from_session_id, tutor_id, session_date, start_time, end_time, status, \
         deleted_at) VALUES ($1, $2, NULL, $3, $4, $5, $6, $7::time, $8::time, $9, NULL)",
    )
    .bind(id)
    .bind(target.class_id)
    .bind(target.enrollment)
    .bind(req.session)
    .bind(target.tutor)
    .bind(date.date())
    .bind(&req.start)
    .bind(&req.end)
    .bind(SCHEDULED)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut original = target.json;
    original["status"] = json!(RESCHEDULED);
    let mut new = Map::new();
    new.insert("id".into(), json!(id));
    new.insert("class_id".into(), json!(target.class_id));
    if let Some(enrollment) = target.enrollment {
        new.insert("enrollment_id".into(), json!(enrollment));
    }
    new.insert("rescheduled_from_session_id".into(), json!(req.session));
    new.insert("tutor_id".into(), json!(target.tutor));
    new.insert("session_date".into(), json!(go_time(date)));
    new.insert("start_time".into(), json!(req.start));
    new.insert("end_time".into(), json!(req.end));
    new.insert("status".into(), json!(SCHEDULED));
    new.insert("deleted_at".into(), Value::Null);
    Ok(json!({"original_session": original, "new_session": Value::Object(new)}))
}

async fn reschedule(
    app: App,
    request: RequestId,
    headers: HeaderMap,
    path_id: Option<String>,
    body: Bytes,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "schedule:update").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let mut req = match bind_reschedule(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if req.session.is_nil()
        && let Some(id) = path_id.as_deref().and_then(go_uuid)
    {
        req.session = id;
    }
    match reschedule_tx(&app, tenant, req).await {
        Ok(data) => success(200, "Session rescheduled successfully", data),
        Err(UpdateErr::NotFound) => fail(404, SESSION_NOT_FOUND),
        Err(UpdateErr::Forbidden | UpdateErr::Internal) => {
            fail(500, "Failed to reschedule session")
        }
    }
}

pub async fn reschedule_body(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    reschedule(app, request, headers, None, body).await
}

pub async fn reschedule_path(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    reschedule(app, request, headers, Some(id), body).await
}

fn bind_substitute(body: &[u8]) -> Result<(Uuid, Uuid), BindError> {
    const TY: &str = "SubstituteTutorRequest";
    let obj = gojson::decode_body(body, TY, "domain.SubstituteTutorRequest")?;
    let mut d = Decoder::new();
    let (mut session, mut tutor) = (Uuid::nil(), Uuid::nil());
    if let Some(obj) = &obj {
        session = obj.uuid(&mut d, "session_id").unwrap_or_else(Uuid::nil);
        tutor = obj
            .uuid(&mut d, "substitute_tutor_id")
            .unwrap_or_else(Uuid::nil);
    }
    d.finish()?;
    let mut v = Violations::default();
    required_uuid(&mut v, TY, "SessionID", session);
    required_uuid(&mut v, TY, "SubstituteTutorID", tutor);
    v.finish()?;
    Ok((session, tutor))
}

enum SubstErr {
    NotFound,
    NotEligible,
    Unavailable,
    Internal,
}

impl From<sqlx::Error> for SubstErr {
    fn from(error: sqlx::Error) -> Self {
        internal("update substitute tutor", &error);
        SubstErr::Internal
    }
}

async fn substitute_uc(
    app: &App,
    tenant: Uuid,
    session: Uuid,
    tutor: Uuid,
) -> Result<Value, SubstErr> {
    // Resolve the session first (outside the write transaction), then the membership probe.
    let mut probe = app.writer.begin().await?;
    let exists = load_session(&mut probe, tenant, session).await?.is_some();
    probe.rollback().await?;
    if !exists {
        return Err(SubstErr::NotFound);
    }
    match app
        .permissions
        .check_active_member(&tenant.to_string(), &tutor.to_string(), None)
        .await
    {
        Err(_) => return Err(SubstErr::Unavailable),
        Ok(false) => return Err(SubstErr::NotEligible),
        Ok(true) => {}
    }
    let mut tx = app.writer.begin().await?;
    let Some(mut loaded) = load_session(&mut tx, tenant, session).await? else {
        return Err(SubstErr::NotFound);
    };
    loaded.tutor = tutor;
    save_session(&mut tx, session, &loaded).await?;
    tx.commit().await?;
    let mut json = loaded.json;
    json["tutor_id"] = json!(tutor);
    Ok(json!({"session": json}))
}

async fn substitute(
    app: App,
    request: RequestId,
    headers: HeaderMap,
    path_id: Option<String>,
    body: Bytes,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "schedule:update").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let (mut session, tutor) = match bind_substitute(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if session.is_nil()
        && let Some(id) = path_id.as_deref().and_then(go_uuid)
    {
        session = id;
    }
    match substitute_uc(&app, tenant, session, tutor).await {
        Ok(data) => success(200, "Substitute tutor assigned successfully", data),
        Err(SubstErr::NotFound) => fail(404, SESSION_NOT_FOUND),
        Err(SubstErr::NotEligible) => fail(400, TUTOR_NOT_ELIGIBLE),
        Err(SubstErr::Unavailable) => fail(503, TUTOR_UNAVAILABLE),
        Err(SubstErr::Internal) => fail(500, "Failed to update substitute tutor"),
    }
}

pub async fn substitute_body(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    substitute(app, request, headers, None, body).await
}

pub async fn substitute_path(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    substitute(app, request, headers, Some(id), body).await
}

/// KEL-264 write routes (merged into the read router; methods do not overlap).
pub fn router() -> axum::Router<App> {
    use axum::routing::{delete, patch, post};
    axum::Router::new()
        .route("/api/v1/attendance", post(create_attendance))
        .route(
            "/api/v1/attendance/by-session",
            post(create_attendance_by_session),
        )
        .route("/api/v1/attendance/bulk", post(create_attendance_bulk))
        .route("/api/v1/attendance/{id}", patch(update_attendance))
        .route("/api/v1/reports", post(create_report))
        .route(
            "/api/v1/reports/{id}",
            patch(update_report).delete(delete_report),
        )
        .route("/api/v1/sessions/{id}", delete(delete_session))
        .route("/api/v1/sessions/reschedule", post(reschedule_body))
        .route("/api/v1/sessions/{id}/reschedule", post(reschedule_path))
        .route("/api/v1/sessions/substitute-tutor", patch(substitute_body))
        .route(
            "/api/v1/sessions/{id}/substitute-tutor",
            patch(substitute_path),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attendance_create_validation_follows_go() {
        let err = bind_att_create(br#"{"enrollment_id":"00000000-0000-0000-0000-000000000000","date":"16-01-2040","status":"sick"}"#)
            .err()
            .unwrap()
            .0;
        assert_eq!(
            err,
            "Key: 'CreateAttendanceRequest.EnrollmentID' Error:Field validation for 'EnrollmentID' failed on the 'required' tag\n\
             Key: 'CreateAttendanceRequest.Date' Error:Field validation for 'Date' failed on the 'datetime' tag\n\
             Key: 'CreateAttendanceRequest.Status' Error:Field validation for 'Status' failed on the 'oneof' tag"
        );
        let ok = bind_att_create(br#"{"enrollment_id":"11111111-1111-4111-8111-111111111111","session_id":null,"status":"absent"}"#)
            .unwrap();
        assert!(ok.session.is_none());
    }

    #[test]
    fn bulk_validation_follows_go() {
        assert_eq!(
            bind_bulk(br#"{"session_id":"11111111-1111-4111-8111-111111111111","items":[]}"#)
                .err()
                .unwrap()
                .0,
            "Key: 'BulkAttendanceRequest.Items' Error:Field validation for 'Items' failed on the 'min' tag"
        );
        assert_eq!(
            bind_bulk(br#"{"session_id":"11111111-1111-4111-8111-111111111111"}"#)
                .err()
                .unwrap()
                .0,
            "Key: 'BulkAttendanceRequest.Items' Error:Field validation for 'Items' failed on the 'required' tag"
        );
        assert_eq!(
            bind_bulk(br#"{"session_id":"11111111-1111-4111-8111-111111111111","items":[{"enrollment_id":"11111111-1111-4111-8111-111111111111","status":"sick"}]}"#)
                .err()
                .unwrap()
                .0,
            "Key: 'BulkAttendanceRequest.Items[0].Status' Error:Field validation for 'Status' failed on the 'oneof' tag"
        );
    }

    #[test]
    fn dedupe_keeps_first_position_and_last_status() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let items = dedupe(vec![
            BulkItem {
                enrollment: a,
                status: "absent".into(),
            },
            BulkItem {
                enrollment: b,
                status: "present".into(),
            },
            BulkItem {
                enrollment: a,
                status: "late".into(),
            },
        ]);
        assert_eq!(items.len(), 2);
        assert_eq!((items[0].enrollment, items[0].status.as_str()), (a, "late"));
        assert_eq!(items[1].enrollment, b);
    }

    #[test]
    fn report_score_and_title_rules() {
        let long = format!(
            r#"{{"enrollment_id":"11111111-1111-4111-8111-111111111111","title":"{}","score":100.5}}"#,
            "y".repeat(256)
        );
        assert_eq!(
            bind_report(long.as_bytes(), true).err().unwrap().0,
            "Key: 'CreateReportRequest.Title' Error:Field validation for 'Title' failed on the 'max' tag\n\
             Key: 'CreateReportRequest.Score' Error:Field validation for 'Score' failed on the 'lte' tag"
        );
        let req = bind_report(br#"{"title":"x","score":0}"#, false).unwrap();
        assert_eq!(req.score, Some(0.0));
        assert_eq!(go_float(87.5), json!(87.5));
        assert_eq!(go_float(100.0).to_string(), "100");
        assert_eq!(numeric_text(Some(87.5)).as_deref(), Some("87.5"));
    }

    #[test]
    fn reschedule_requires_a_strict_rfc3339_date() {
        let err = bind_reschedule(br#"{"session_id":"11111111-1111-4111-8111-111111111111","new_session_date":"2040-01-18","new_start_time":"13:00","new_end_time":"14:00"}"#)
            .err()
            .unwrap()
            .0;
        assert_eq!(
            err,
            r#"parsing time "2040-01-18" as "2006-01-02T15:04:05Z07:00": cannot parse "" as "T""#
        );
        let err = bind_reschedule(br#"{"new_session_date":"2040-01-18T00:00:00+07:00","new_start_time":"13:00","new_end_time":"14:00"}"#)
            .err()
            .unwrap()
            .0;
        assert_eq!(
            err,
            "Key: 'RescheduleSessionRequest.SessionID' Error:Field validation for 'SessionID' failed on the 'required' tag"
        );
    }
}
