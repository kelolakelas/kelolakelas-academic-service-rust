//! KEL-262 write surface, part 2: the class-create wizard (`POST /classes/with-category`,
//! idempotent through `class_creation_requests`) and the schedule mutations, ported from Go
//! b5b197a (`class_creation_usecase.go`, `schedule_usecase.go`, `schedule_change_guard.go`).
//!
//! Dates follow Go `time.Time` semantics: a request instant keeps its UTC offset (it is
//! echoed back with that offset and its calendar day is what reaches a `date` column), and
//! a `date` read from PostgreSQL is midnight UTC. Instant comparisons against `date`
//! columns bind a `timestamptz`, exactly like pgx does for a Go `time.Time`.

use std::collections::HashSet;

use axum::{
    Extension,
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use ring::digest::{SHA256, digest};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Row, Transaction};
use time::{Date, Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset};
use uuid::Uuid;

use crate::{
    gojson::{self, BindError, Decoder, Obj, Violations, go_stamp, go_string, go_time, runes},
    http::RequestId,
    ops_routes::{go_uuid, internal},
    routes::App,
    writes::{
        self, ACTIVE, CANCELLED, ClassRow, Failure, SCHEDULED, TUTOR_NOT_ELIGIBLE,
        TUTOR_UNAVAILABLE, authorize, bad_bind, class_entity, epoch, fail, insert_class,
        insert_description, success, tenant_active, tenant_guard,
    },
};

const PENDING: &str = "pending";
const COMPLETED: &str = "completed";
const INVALID_CHANGE: &str = "invalid schedule capacity, weekday, time or location";
const INVALID_EFFECTIVE: &str = "effective_date outside schedule validity";
const PRIVATE_CAPACITY: &str = "private class schedules must have capacity 1";
const SCHEDULE_NOT_FOUND: &str = "class schedule not found";
const HISTORY_CONFLICT: &str =
    "effective date would change completed sessions or attendance history";
const SEATS_CONFLICT: &str = "schedule capacity or deletion conflicts with reserved enrollments";
const KEY_CONFLICT: &str = "idempotency key already used with a different payload";
const INVALID_CREATION: &str = "invalid class creation payload";

fn wib() -> UtcOffset {
    UtcOffset::from_hms(7, 0, 0).unwrap_or(UtcOffset::UTC)
}

/// Go `normalizeDate`: midnight of the same calendar day, same offset.
fn midnight(at: OffsetDateTime) -> OffsetDateTime {
    at.replace_time(time::Time::MIDNIGHT)
}

/// A `date` column as Go reads it (midnight UTC).
fn utc_day(date: Date) -> OffsetDateTime {
    date.midnight().assume_utc()
}

fn end_of_month(date: Date) -> Date {
    let (year, month) = match date.month() {
        time::Month::December => (date.year() + 1, time::Month::January),
        m => (date.year(), m.next()),
    };
    Date::from_calendar_date(year, month, 1).map_or(date, |first| first - Duration::days(1))
}

/// Go `normalizeDate(time.Now())` in a UTC process.
fn now_day() -> OffsetDateTime {
    midnight(OffsetDateTime::now_utc())
}

/// Go `parseScheduleTime` (layouts `15:04:05` then `15:04`); returns `(h, m, s)`.
fn parse_clock(value: &str) -> Option<(u32, u32, u32)> {
    let bytes = value.as_bytes();
    let mut i = 0;
    let mut hour = 0u32;
    while i < bytes.len() && i < 2 && bytes[i].is_ascii_digit() {
        hour = hour * 10 + u32::from(bytes[i] - b'0');
        i += 1;
    }
    if i == 0 || hour > 23 || bytes.get(i) != Some(&b':') {
        return None;
    }
    let two = |at: usize| -> Option<u32> {
        let (a, b) = (*bytes.get(at)?, *bytes.get(at + 1)?);
        (a.is_ascii_digit() && b.is_ascii_digit())
            .then(|| u32::from(a - b'0') * 10 + u32::from(b - b'0'))
    };
    let minute = two(i + 1).filter(|m| *m < 60)?;
    i += 3;
    if i == bytes.len() {
        return Some((hour, minute, 0));
    }
    if bytes[i] != b':' {
        return None;
    }
    let second = two(i + 1).filter(|s| *s < 60)?;
    i += 3;
    if i < bytes.len() && bytes[i] == b'.' {
        let digits = bytes[i + 1..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        i += 1 + digits;
    }
    (i == bytes.len()).then_some((hour, minute, second))
}

fn clock_text((h, m, s): (u32, u32, u32)) -> String {
    format!("{h:02}:{m:02}:{s:02}")
}

fn clock_before(a: &str, b: &str) -> Option<bool> {
    Some(parse_clock(a)? < parse_clock(b)?)
}

// ---------------------------------------------------------------- schedule model

#[derive(Clone)]
struct Schedule {
    id: Uuid,
    class_id: Uuid,
    enrollment: Option<Uuid>,
    tutor: Option<Uuid>,
    capacity: i64,
    location: Option<String>,
    day_of_week: i64,
    start: String,
    end: String,
    valid_from: Option<OffsetDateTime>,
    valid_until: Option<OffsetDateTime>,
    generated_until: Option<Date>,
    class: Option<Value>,
    class_type: String,
}

fn schedule_json(s: &Schedule) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), json!(s.id));
    map.insert("class_id".into(), json!(s.class_id));
    if let Some(id) = s.enrollment {
        map.insert("enrollment_id".into(), json!(id));
    }
    if let Some(id) = s.tutor {
        map.insert("tutor_id".into(), json!(id));
    }
    map.insert("capacity".into(), json!(s.capacity));
    if let Some(location) = &s.location {
        map.insert("location".into(), json!(location));
    }
    map.insert("day_of_week".into(), json!(s.day_of_week));
    map.insert("start_time".into(), json!(s.start));
    map.insert("end_time".into(), json!(s.end));
    if let Some(at) = s.valid_from {
        map.insert("valid_from".into(), json!(go_time(at)));
    }
    if let Some(at) = s.valid_until {
        map.insert("valid_until".into(), json!(go_time(at)));
    }
    map.insert("deleted_at".into(), Value::Null);
    if let Some(class) = &s.class {
        map.insert("class".into(), class.clone());
    }
    Value::Object(map)
}

struct Session {
    id: Uuid,
    class_id: Uuid,
    schedule_id: Uuid,
    enrollment: Option<Uuid>,
    tutor: Uuid,
    date: OffsetDateTime,
    start: String,
    end: String,
}

fn session_json(s: &Session) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), json!(s.id));
    map.insert("class_id".into(), json!(s.class_id));
    map.insert("schedule_id".into(), json!(s.schedule_id));
    if let Some(id) = s.enrollment {
        map.insert("enrollment_id".into(), json!(id));
    }
    map.insert("tutor_id".into(), json!(s.tutor));
    map.insert("session_date".into(), json!(go_time(s.date)));
    map.insert("start_time".into(), json!(s.start));
    map.insert("end_time".into(), json!(s.end));
    map.insert("status".into(), json!(SCHEDULED));
    map.insert("deleted_at".into(), Value::Null);
    Value::Object(map)
}

/// Go `generateSessionsForSchedule(schedule, from)`.
fn generate(s: &Schedule, from: OffsetDateTime) -> Vec<Session> {
    let from = midnight(from);
    let offset = from.offset();
    let mut day = from.date();
    let mut last = end_of_month(day);
    if let Some(valid_from) = s.valid_from
        && valid_from.date() > day
    {
        day = valid_from.date();
    }
    if let Some(valid_until) = s.valid_until
        && valid_until.date() < last
    {
        last = valid_until.date();
    }
    let mut sessions = Vec::new();
    while day <= last {
        if i64::from(day.weekday().number_from_monday()) == s.day_of_week {
            sessions.push(Session {
                id: Uuid::new_v4(),
                class_id: s.class_id,
                schedule_id: s.id,
                enrollment: s.enrollment,
                tutor: s.tutor.unwrap_or_else(Uuid::nil),
                date: day.midnight().assume_offset(offset),
                start: s.start.clone(),
                end: s.end.clone(),
            });
        }
        match day.next_day() {
            Some(next) => day = next,
            None => break,
        }
    }
    sessions
}

async fn insert_schedule(
    tx: &mut Transaction<'_, Postgres>,
    s: &Schedule,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO class_schedules (id, class_id, enrollment_id, tutor_id, capacity, location, \
         day_of_week, start_time, end_time, valid_from, valid_until, sessions_generated_until, \
         deleted_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::time, $9::time, $10, $11, $12, NULL)",
    )
    .bind(s.id)
    .bind(s.class_id)
    .bind(s.enrollment)
    .bind(s.tutor)
    .bind(s.capacity as i32)
    .bind(s.location.as_deref())
    .bind(s.day_of_week as i32)
    .bind(&s.start)
    .bind(&s.end)
    .bind(s.valid_from.map(|at| at.date()))
    .bind(s.valid_until.map(|at| at.date()))
    .bind(s.generated_until)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn insert_sessions(
    tx: &mut Transaction<'_, Postgres>,
    sessions: &[Session],
) -> Result<(), sqlx::Error> {
    for s in sessions {
        sqlx::query(
            "INSERT INTO class_sessions (id, class_id, schedule_id, enrollment_id, \
             rescheduled_from_session_id, tutor_id, session_date, start_time, end_time, status, \
             deleted_at) VALUES ($1, $2, $3, $4, NULL, $5, $6, $7::time, $8::time, $9, NULL)",
        )
        .bind(s.id)
        .bind(s.class_id)
        .bind(s.schedule_id)
        .bind(s.enrollment)
        .bind(s.tutor)
        .bind(s.date.date())
        .bind(&s.start)
        .bind(&s.end)
        .bind(SCHEDULED)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

const SCHEDULE_FOR_UPDATE: &str = "SELECT class_schedules.id, class_schedules.class_id, \
     class_schedules.enrollment_id, class_schedules.tutor_id, class_schedules.capacity, \
     class_schedules.location, class_schedules.day_of_week, class_schedules.start_time::text AS st, \
     class_schedules.end_time::text AS et, class_schedules.valid_from, class_schedules.valid_until, \
     class_schedules.sessions_generated_until FROM class_schedules JOIN classes c ON \
     c.id = class_schedules.class_id WHERE class_schedules.id = $1 AND c.tenant_id = $2 AND \
     class_schedules.deleted_at IS NULL ORDER BY class_schedules.id LIMIT 1 FOR UPDATE";

const SCHEDULE_FOR_TENANT: &str = "SELECT class_schedules.id FROM class_schedules JOIN classes c \
     ON c.id = class_schedules.class_id WHERE class_schedules.id = $1 AND c.tenant_id = $2 AND \
     class_schedules.deleted_at IS NULL ORDER BY class_schedules.id LIMIT 1";

/// `scheduleRepository.GetByIDForTenantForUpdate` with its `Class` preload.
async fn locked_schedule(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<Schedule>, sqlx::Error> {
    let Some(row) = sqlx::query(SCHEDULE_FOR_UPDATE)
        .bind(id)
        .bind(tenant)
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Ok(None);
    };
    let class_id: Uuid = row.get("class_id");
    let class = writes::class_row(tx, class_id, false).await?;
    Ok(Some(Schedule {
        id: row.get("id"),
        class_id,
        enrollment: row.get("enrollment_id"),
        tutor: row.get("tutor_id"),
        capacity: i64::from(row.get::<i32, _>("capacity")),
        location: row.get("location"),
        day_of_week: i64::from(row.get::<i32, _>("day_of_week")),
        start: row.get("st"),
        end: row.get("et"),
        valid_from: row.get::<Option<Date>, _>("valid_from").map(utc_day),
        valid_until: row.get::<Option<Date>, _>("valid_until").map(utc_day),
        generated_until: row.get("sessions_generated_until"),
        class_type: class
            .as_ref()
            .map(|c| c.class_type.clone())
            .unwrap_or_default(),
        class: class.as_ref().map(class_entity),
    }))
}

/// `scheduleRepository.ValidateChange` (the Go schedule change guard).
async fn validate_change(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    id: Uuid,
    effective: Date,
    capacity: i64,
    deleting: bool,
) -> Result<(), Failure> {
    let today = OffsetDateTime::now_utc().to_offset(wib()).date();
    if effective < today {
        return Err(Failure::Domain(409, HISTORY_CONFLICT));
    }
    sqlx::query(
        "SELECT id FROM class_sessions WHERE schedule_id = $1 AND session_date >= $2 \
         AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .bind(effective)
    .fetch_all(&mut **tx)
    .await?;
    let history: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM class_sessions s WHERE s.schedule_id = $1 AND s.session_date >= $2 \
         AND s.deleted_at IS NULL AND (s.status = $3 OR EXISTS (SELECT 1 FROM attendances a \
         WHERE a.session_id = s.id))",
    )
    .bind(id)
    .bind(effective)
    .bind(COMPLETED)
    .fetch_one(&mut **tx)
    .await?;
    if history > 0 {
        return Err(Failure::Domain(409, HISTORY_CONFLICT));
    }
    let occupied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM enrollments WHERE tenant_id = $1 AND schedule_id = $2 \
         AND status IN ($3, $4) AND enrollments.deleted_at IS NULL",
    )
    .bind(tenant)
    .bind(id)
    .bind(PENDING)
    .bind(ACTIVE)
    .fetch_one(&mut **tx)
    .await?;
    if occupied > capacity || (deleting && occupied > 0) {
        return Err(Failure::Domain(409, SEATS_CONFLICT));
    }
    Ok(())
}

async fn cancel_future(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    schedule: Uuid,
    from: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE class_sessions SET status = $1 WHERE schedule_id = $2 AND session_date >= $3 \
         AND status = $4 AND class_id IN (SELECT id FROM classes WHERE tenant_id = $5) \
         AND class_sessions.deleted_at IS NULL",
    )
    .bind(CANCELLED)
    .bind(schedule)
    .bind(from)
    .bind(SCHEDULED)
    .bind(tenant)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn transfer_enrollments(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    class: Uuid,
    old: Uuid,
    new: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE enrollments SET schedule_id = $1, updated_at = now() WHERE tenant_id = $2 \
         AND class_id = $3 AND schedule_id = $4 AND status IN ($5, $6) \
         AND enrollments.deleted_at IS NULL",
    )
    .bind(new)
    .bind(tenant)
    .bind(class)
    .bind(old)
    .bind(PENDING)
    .bind(ACTIVE)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn move_future_tutor(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    schedule: Uuid,
    tutor: Uuid,
    new_schedule: Uuid,
    from: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE class_sessions SET schedule_id = $1, tutor_id = $2 WHERE schedule_id = $3 \
         AND session_date >= $4 AND status = $5 AND class_id IN (SELECT id FROM classes \
         WHERE tenant_id = $6) AND class_sessions.deleted_at IS NULL",
    )
    .bind(new_schedule)
    .bind(tutor)
    .bind(schedule)
    .bind(from)
    .bind(SCHEDULED)
    .bind(tenant)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) enum MemberErr {
    Unavailable,
    NotEligible,
}

pub(crate) async fn check_members(app: &App, tenant: Uuid, ids: &[Uuid]) -> Result<(), MemberErr> {
    let mut seen = HashSet::new();
    let unique: Vec<Uuid> = ids.iter().copied().filter(|id| seen.insert(*id)).collect();
    if unique.is_empty() {
        return Ok(());
    }
    let count = unique.len();
    let tenant_str = tenant.to_string();
    let mut set = tokio::task::JoinSet::new();
    for (idx, id) in unique.into_iter().enumerate() {
        let permissions = app.permissions.clone();
        let tenant_str = tenant_str.clone();
        let id_str = id.to_string();
        set.spawn(async move {
            let result = permissions
                .check_active_member(&tenant_str, &id_str, None)
                .await;
            (idx, result)
        });
    }
    let mut results: Vec<Option<Result<bool, ()>>> = vec![None; count];
    while let Some(joined) = set.join_next().await {
        let (idx, res) = joined.map_err(|_| MemberErr::Unavailable)?;
        results[idx] = Some(res.map_err(|_| ()));
    }
    for slot in results {
        match slot.unwrap_or(Err(())) {
            Err(()) => return Err(MemberErr::Unavailable),
            Ok(false) => return Err(MemberErr::NotEligible),
            Ok(true) => {}
        }
    }
    Ok(())
}

async fn member(app: &App, tenant: Uuid, member: Uuid) -> Result<bool, ()> {
    app.permissions
        .check_active_member(&tenant.to_string(), &member.to_string(), None)
        .await
        .map_err(|_| ())
}

// ---------------------------------------------------------------- schedule items

struct Item {
    enrollment: Option<Uuid>,
    tutor: Option<Uuid>,
    capacity: i64,
    location: Option<String>,
    day_of_week: i64,
    start: String,
    end: String,
    valid_from: Option<OffsetDateTime>,
    valid_until: Option<OffsetDateTime>,
}

fn items(d: &mut Decoder, obj: &Obj, ty: &str) -> Option<Vec<Item>> {
    let raw = obj.array(d, "schedules", "[]domain.ScheduleItemRequest")?;
    let mut out = Vec::with_capacity(raw.len());
    for value in &raw {
        let Some(item) = gojson::object(value, "ScheduleItemRequest") else {
            if value.get() != "null" {
                let kind = if value.get().starts_with('[') {
                    "array"
                } else {
                    "string"
                };
                d.save(format!(
                    "json: cannot unmarshal {kind} into Go struct field {ty}.schedules of type \
                     domain.ScheduleItemRequest"
                ));
            }
            out.push(Item {
                enrollment: None,
                tutor: None,
                capacity: 0,
                location: None,
                day_of_week: 0,
                start: String::new(),
                end: String::new(),
                valid_from: None,
                valid_until: None,
            });
            continue;
        };
        out.push(Item {
            enrollment: item.uuid(d, "enrollment_id"),
            tutor: item.uuid(d, "tutor_id"),
            capacity: item
                .int(d, "capacity", "int", i64::MIN, i64::MAX)
                .unwrap_or(0),
            location: item.string(d, "location"),
            day_of_week: item
                .int(d, "day_of_week", "int", i64::MIN, i64::MAX)
                .unwrap_or(0),
            start: item.string(d, "start_time").unwrap_or_default(),
            end: item.string(d, "end_time").unwrap_or_default(),
            valid_from: item.time(d, "valid_from"),
            valid_until: item.time(d, "valid_until"),
        });
    }
    Some(out)
}

fn validate_items(v: &mut Violations, key: &str, items: &[Item]) {
    for (i, item) in items.iter().enumerate() {
        let k = format!("{key}.Schedules[{i}]");
        if item.capacity == 0 {
            v.add(&format!("{k}.Capacity"), "Capacity", "required");
        } else if item.capacity < 1 {
            v.add(&format!("{k}.Capacity"), "Capacity", "min");
        } else if item.capacity > 2_147_483_647 {
            v.add(&format!("{k}.Capacity"), "Capacity", "max");
        }
        if item.location.as_deref().is_some_and(|l| runes(l) > 255) {
            v.add(&format!("{k}.Location"), "Location", "max");
        }
        if item.day_of_week == 0 {
            v.add(&format!("{k}.DayOfWeek"), "DayOfWeek", "required");
        } else if item.day_of_week < 1 {
            v.add(&format!("{k}.DayOfWeek"), "DayOfWeek", "min");
        } else if item.day_of_week > 7 {
            v.add(&format!("{k}.DayOfWeek"), "DayOfWeek", "max");
        }
        if item.start.is_empty() {
            v.add(&format!("{k}.StartTime"), "StartTime", "required");
        }
        if item.end.is_empty() {
            v.add(&format!("{k}.EndTime"), "EndTime", "required");
        }
    }
}

// ---------------------------------------------------------------- POST /schedules

pub async fn create_schedules(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "schedule:create").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let (class_id, items) = match bind_create(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    match create_schedules_tx(&app, tenant, class_id, items).await {
        Ok(data) => success(201, "Schedules and sessions created successfully", data),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to create initial schedules"),
    }
}

fn bind_create(body: &[u8]) -> Result<(Uuid, Vec<Item>), BindError> {
    const TY: &str = "CreateInitialSchedulesRequest";
    let obj = gojson::decode_body(body, TY, "domain.CreateInitialSchedulesRequest")?;
    let mut d = Decoder::new();
    let (class_id, items) = match &obj {
        Some(obj) => (
            obj.uuid(&mut d, "class_id").unwrap_or_else(Uuid::nil),
            items(&mut d, obj, TY),
        ),
        None => (Uuid::nil(), None),
    };
    d.finish()?;
    let mut v = Violations::default();
    if class_id.is_nil() {
        v.add(&format!("{TY}.ClassID"), "ClassID", "required");
    }
    match &items {
        None => v.add(&format!("{TY}.Schedules"), "Schedules", "required"),
        Some(list) if list.is_empty() => v.add(&format!("{TY}.Schedules"), "Schedules", "min"),
        Some(list) => validate_items(&mut v, TY, list),
    }
    v.finish()?;
    Ok((class_id, items.unwrap_or_default()))
}

async fn create_schedules_tx(
    app: &App,
    tenant: Uuid,
    class_id: Uuid,
    items: Vec<Item>,
) -> Result<Value, Failure> {
    let class = {
        let mut tx = app.writer.begin().await?;
        let class = writes::class_row(&mut tx, class_id, false).await;
        tx.rollback().await?;
        match class {
            Ok(Some(class)) => class,
            _ => return Err(Failure::Domain(404, "class not found")),
        }
    };
    if class.tenant != tenant {
        return Err(Failure::Domain(403, "class access forbidden"));
    }
    let mut tutors_to_check = Vec::new();
    for item in &items {
        if class.class_type == "private" && item.capacity != 1 {
            return Err(Failure::Domain(400, PRIVATE_CAPACITY));
        }
        if !(1..=7).contains(&item.day_of_week) || !(1..=2_147_483_647).contains(&item.capacity) {
            return Err(Failure::Domain(400, INVALID_CHANGE));
        }
        if let Some(tutor) = item.tutor {
            tutors_to_check.push(tutor);
        }
    }
    match check_members(app, tenant, &tutors_to_check).await {
        Ok(()) => {}
        Err(MemberErr::Unavailable) => return Err(Failure::Domain(503, TUTOR_UNAVAILABLE)),
        Err(MemberErr::NotEligible) => return Err(Failure::Domain(400, TUTOR_NOT_ELIGIBLE)),
    }
    let mut tx = app.writer.begin().await?;
    let now = now_day();
    let mut schedules = Vec::new();
    let mut sessions = Vec::new();
    for item in items {
        if clock_before(&item.start, &item.end) != Some(true) {
            internal(
                "create initial schedules",
                &"start_time must be before end_time",
            );
            return Err(Failure::Internal);
        }
        let valid_from = item.valid_from.map_or(now, midnight);
        if item
            .valid_until
            .is_some_and(|until| valid_from > midnight(until))
        {
            internal(
                "create initial schedules",
                &"valid_from must not be after valid_until",
            );
            return Err(Failure::Internal);
        }
        let mut enrollment = None;
        if class.class_type == "private" {
            let Some(id) = item.enrollment else {
                return Err(Failure::Domain(
                    400,
                    "enrollment_id is required for private classes",
                ));
            };
            let row = sqlx::query(
                "SELECT class_id, tenant_id FROM enrollments WHERE id = $1 \
                 AND enrollments.deleted_at IS NULL ORDER BY enrollments.id LIMIT 1",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await;
            let Ok(Some(row)) = row else {
                return Err(Failure::Domain(404, "enrollment not found"));
            };
            if row.get::<Uuid, _>(0) != class_id {
                return Err(Failure::Domain(
                    400,
                    "enrollment does not belong to the specified class",
                ));
            }
            if row.get::<Uuid, _>(1) != class.tenant {
                return Err(Failure::Domain(
                    400,
                    "enrollment does not belong to the specified tenant",
                ));
            }
            enrollment = Some(id);
        }
        let schedule = Schedule {
            id: Uuid::new_v4(),
            class_id,
            enrollment,
            tutor: item.tutor,
            capacity: item.capacity,
            location: item.location,
            day_of_week: item.day_of_week,
            start: item.start,
            end: item.end,
            valid_from: Some(valid_from),
            valid_until: item.valid_until.map(midnight),
            generated_until: Some(end_of_month(valid_from.date())),
            class: None,
            class_type: class.class_type.clone(),
        };
        insert_schedule(&mut tx, &schedule).await?;
        let created = generate(&schedule, valid_from);
        insert_sessions(&mut tx, &created).await?;
        schedules.push(schedule_json(&schedule));
        sessions.extend(created.iter().map(session_json));
    }
    tx.commit().await?;
    Ok(json!({
        "schedules": schedules,
        "sessions": if sessions.is_empty() { Value::Null } else { Value::Array(sessions) },
    }))
}

// ---------------------------------------------------------------- DELETE /schedules/:id

pub async fn delete_schedule(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "schedule:delete").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid schedule ID format");
    };
    let today = midnight(OffsetDateTime::now_utc().to_offset(wib()));
    let result: Result<(), Failure> = async {
        let mut tx = app.writer.begin().await?;
        let Some(schedule) = locked_schedule(&mut tx, tenant, id).await? else {
            return Err(Failure::Domain(404, SCHEDULE_NOT_FOUND));
        };
        if schedule.class.is_none() {
            return Err(Failure::Domain(403, "class schedule access forbidden"));
        }
        validate_change(&mut tx, tenant, id, today.date(), schedule.capacity, true).await?;
        sqlx::query(
            "UPDATE class_schedules SET deleted_at = now() WHERE id = $1 AND class_id IN \
             (SELECT id FROM classes WHERE tenant_id = $2) AND class_schedules.deleted_at IS NULL",
        )
        .bind(id)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        cancel_future(&mut tx, tenant, id, today).await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    match result {
        Ok(()) => success(200, "Schedule deleted successfully", Value::Null),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to delete schedule"),
    }
}

// ---------------------------------------------------------------- PUT /schedules[/:id]/permanent

struct PermanentReq {
    capacity: Option<i64>,
    location: Option<String>,
    tutor: Option<Uuid>,
    old: Uuid,
    day_of_week: i64,
    start: String,
    end: String,
    effective: Option<OffsetDateTime>,
}

fn bind_permanent(body: &[u8]) -> Result<PermanentReq, BindError> {
    const TY: &str = "PermanentScheduleChangeRequest";
    let obj = gojson::decode_body(body, TY, "domain.PermanentScheduleChangeRequest")?;
    let mut d = Decoder::new();
    let mut req = PermanentReq {
        capacity: None,
        location: None,
        tutor: None,
        old: Uuid::nil(),
        day_of_week: 0,
        start: String::new(),
        end: String::new(),
        effective: None,
    };
    if let Some(obj) = &obj {
        req.capacity = obj.int(&mut d, "new_capacity", "int", i64::MIN, i64::MAX);
        req.location = obj.string(&mut d, "new_location");
        req.tutor = obj.uuid(&mut d, "new_tutor_id");
        req.old = obj
            .uuid(&mut d, "old_schedule_id")
            .unwrap_or_else(Uuid::nil);
        req.day_of_week = obj
            .int(&mut d, "new_day_of_week", "int", i64::MIN, i64::MAX)
            .unwrap_or(0);
        req.start = obj.string(&mut d, "new_start_time").unwrap_or_default();
        req.end = obj.string(&mut d, "new_end_time").unwrap_or_default();
        req.effective = obj.time(&mut d, "effective_date");
    }
    d.finish()?;
    let mut v = Violations::default();
    if let Some(capacity) = req.capacity {
        if capacity < 1 {
            v.add(&format!("{TY}.NewCapacity"), "NewCapacity", "min");
        } else if capacity > 2_147_483_647 {
            v.add(&format!("{TY}.NewCapacity"), "NewCapacity", "max");
        }
    }
    if req.location.as_deref().is_some_and(|l| runes(l) > 255) {
        v.add(&format!("{TY}.NewLocation"), "NewLocation", "max");
    }
    if req.old.is_nil() {
        v.add(&format!("{TY}.OldScheduleID"), "OldScheduleID", "required");
    }
    if req.day_of_week == 0 {
        v.add(&format!("{TY}.NewDayOfWeek"), "NewDayOfWeek", "required");
    } else if req.day_of_week < 1 {
        v.add(&format!("{TY}.NewDayOfWeek"), "NewDayOfWeek", "min");
    } else if req.day_of_week > 7 {
        v.add(&format!("{TY}.NewDayOfWeek"), "NewDayOfWeek", "max");
    }
    if req.start.is_empty() {
        v.add(&format!("{TY}.NewStartTime"), "NewStartTime", "required");
    }
    if req.end.is_empty() {
        v.add(&format!("{TY}.NewEndTime"), "NewEndTime", "required");
    }
    if req.effective.is_none() {
        v.add(&format!("{TY}.EffectiveDate"), "EffectiveDate", "required");
    }
    v.finish()?;
    Ok(req)
}

async fn change_schedule(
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
    let mut req = match bind_permanent(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if req.old.is_nil()
        && let Some(id) = path_id.as_deref().and_then(go_uuid)
    {
        req.old = id;
    }
    match change_schedule_tx(&app, tenant, req).await {
        Ok(data) => success(200, "Permanent schedule change applied successfully", data),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to permanently change schedule"),
    }
}

/// Replaces `valid_until` with the day before the effective date (Go `Save`).
async fn close_schedule(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    until: Date,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE class_schedules SET valid_until = $1 WHERE id = $2 AND deleted_at IS NULL")
        .bind(until)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Go `validateReplacementDate` (instant comparison against UTC-midnight dates).
fn replacement_date_ok(s: &Schedule, effective: OffsetDateTime) -> Result<(), Failure> {
    if s.valid_from.is_some_and(|from| effective < from)
        || s.valid_until.is_some_and(|until| effective > until)
    {
        return Err(Failure::Domain(400, INVALID_EFFECTIVE));
    }
    Ok(())
}

async fn change_schedule_tx(app: &App, tenant: Uuid, req: PermanentReq) -> Result<Value, Failure> {
    let (Some(start), Some(end), Some(effective)) = (
        parse_clock(&req.start),
        parse_clock(&req.end),
        req.effective,
    ) else {
        return Err(Failure::Domain(400, INVALID_CHANGE));
    };
    if start >= end
        || !(1..=7).contains(&req.day_of_week)
        || req
            .capacity
            .is_some_and(|c| !(1..=2_147_483_647).contains(&c))
        || req.location.as_deref().is_some_and(|l| runes(l) > 255)
    {
        return Err(Failure::Domain(400, INVALID_CHANGE));
    }
    let effective = midnight(effective);
    let previous = effective - Duration::days(1);
    let mut tx = app.writer.begin().await?;
    let Some(mut old) = locked_schedule(&mut tx, tenant, req.old).await? else {
        return Err(Failure::Domain(404, SCHEDULE_NOT_FOUND));
    };
    replacement_date_ok(&old, effective)?;
    let capacity = req.capacity.unwrap_or(old.capacity);
    if old.class.is_some() && old.class_type == "private" && capacity != 1 {
        return Err(Failure::Domain(400, PRIVATE_CAPACITY));
    }
    validate_change(&mut tx, tenant, old.id, effective.date(), capacity, false).await?;
    let mut tutor = old.tutor;
    if let Some(new_tutor) = req.tutor {
        if new_tutor.is_nil() {
            tutor = None;
        } else {
            match member(app, tenant, new_tutor).await {
                Err(()) => return Err(Failure::Domain(503, TUTOR_UNAVAILABLE)),
                Ok(false) => return Err(Failure::Domain(400, TUTOR_NOT_ELIGIBLE)),
                Ok(true) => tutor = Some(new_tutor),
            }
        }
    }
    let location = req.location.or_else(|| old.location.clone());
    let original_until = old.valid_until;
    old.valid_until = Some(previous);
    close_schedule(&mut tx, old.id, previous.date()).await?;
    let new = Schedule {
        id: Uuid::new_v4(),
        class_id: old.class_id,
        enrollment: old.enrollment,
        tutor,
        capacity,
        location,
        day_of_week: req.day_of_week,
        start: clock_text(start),
        end: clock_text(end),
        valid_from: Some(effective),
        valid_until: original_until,
        generated_until: Some(end_of_month(effective.date())),
        class: None,
        class_type: old.class_type.clone(),
    };
    insert_schedule(&mut tx, &new).await?;
    transfer_enrollments(&mut tx, tenant, old.class_id, old.id, new.id).await?;
    cancel_future(&mut tx, tenant, old.id, effective).await?;
    let sessions = generate(&new, effective);
    insert_sessions(&mut tx, &sessions).await?;
    tx.commit().await?;
    Ok(json!({
        "old_schedule": schedule_json(&old),
        "new_schedule": schedule_json(&new),
        "new_sessions": if sessions.is_empty() {
            Value::Null
        } else {
            Value::Array(sessions.iter().map(session_json).collect())
        },
    }))
}

pub async fn change_schedule_body(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    change_schedule(app, request, headers, None, body).await
}

pub async fn change_schedule_path(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    change_schedule(app, request, headers, Some(id), body).await
}

// ---------------------------------------------------------------- tutor-permanent

struct TutorReq {
    schedule: Uuid,
    tutor: Uuid,
    effective: Option<OffsetDateTime>,
}

fn bind_tutor(body: &[u8]) -> Result<TutorReq, BindError> {
    const TY: &str = "PermanentTutorChangeRequest";
    let obj = gojson::decode_body(body, TY, "domain.PermanentTutorChangeRequest")?;
    let mut d = Decoder::new();
    let mut req = TutorReq {
        schedule: Uuid::nil(),
        tutor: Uuid::nil(),
        effective: None,
    };
    if let Some(obj) = &obj {
        req.schedule = obj.uuid(&mut d, "schedule_id").unwrap_or_else(Uuid::nil);
        req.tutor = obj.uuid(&mut d, "new_tutor_id").unwrap_or_else(Uuid::nil);
        req.effective = obj.time(&mut d, "effective_date");
    }
    d.finish()?;
    let mut v = Violations::default();
    if req.schedule.is_nil() {
        v.add(&format!("{TY}.ScheduleID"), "ScheduleID", "required");
    }
    if req.tutor.is_nil() {
        v.add(&format!("{TY}.NewTutorID"), "NewTutorID", "required");
    }
    if req.effective.is_none() {
        v.add(&format!("{TY}.EffectiveDate"), "EffectiveDate", "required");
    }
    v.finish()?;
    Ok(req)
}

async fn change_tutor(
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
    let mut req = match bind_tutor(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if req.schedule.is_nil()
        && let Some(id) = path_id.as_deref().and_then(go_uuid)
    {
        req.schedule = id;
    }
    match change_tutor_tx(&app, tenant, req).await {
        Ok(data) => success(200, "Permanent tutor change applied successfully", data),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to permanently change tutor"),
    }
}

async fn change_tutor_tx(app: &App, tenant: Uuid, req: TutorReq) -> Result<Value, Failure> {
    let exists: Option<Uuid> = sqlx::query_scalar(SCHEDULE_FOR_TENANT)
        .bind(req.schedule)
        .bind(tenant)
        .fetch_optional(&app.writer)
        .await?;
    if exists.is_none() {
        return Err(Failure::Domain(404, SCHEDULE_NOT_FOUND));
    }
    match member(app, tenant, req.tutor).await {
        Err(()) => {
            return Err(Failure::Domain(
                503,
                "Teacher membership could not be verified",
            ));
        }
        Ok(false) => {
            return Err(Failure::Domain(
                400,
                "Teacher must be an active member of this tenant",
            ));
        }
        Ok(true) => {}
    }
    let effective = midnight(req.effective.unwrap_or(OffsetDateTime::UNIX_EPOCH));
    let previous = effective - Duration::days(1);
    let mut tx = app.writer.begin().await?;
    let Some(mut old) = locked_schedule(&mut tx, tenant, req.schedule).await? else {
        return Err(Failure::Domain(404, SCHEDULE_NOT_FOUND));
    };
    replacement_date_ok(&old, effective)?;
    if old.enrollment.is_some() && old.tutor == Some(req.tutor) {
        tx.commit().await?;
        let same = schedule_json(&old);
        return Ok(json!({"old_schedule": same, "new_schedule": same}));
    }
    if old.enrollment.is_some() && old.tutor.is_none() {
        let mut updated = old.clone();
        updated.tutor = Some(req.tutor);
        sqlx::query(
            "UPDATE class_schedules SET tutor_id = $1 WHERE id = $2 AND deleted_at IS NULL",
        )
        .bind(req.tutor)
        .bind(old.id)
        .execute(&mut *tx)
        .await?;
        move_future_tutor(&mut tx, tenant, old.id, req.tutor, old.id, effective).await?;
        tx.commit().await?;
        return Ok(json!({
            "old_schedule": schedule_json(&old),
            "new_schedule": schedule_json(&updated),
        }));
    }
    let original_until = old.valid_until;
    old.valid_until = Some(previous);
    close_schedule(&mut tx, old.id, previous.date()).await?;
    let new = Schedule {
        id: Uuid::new_v4(),
        class_id: old.class_id,
        enrollment: old.enrollment,
        tutor: Some(req.tutor),
        capacity: old.capacity,
        location: old.location.clone(),
        day_of_week: old.day_of_week,
        start: old.start.clone(),
        end: old.end.clone(),
        valid_from: Some(effective),
        valid_until: original_until,
        generated_until: old.generated_until,
        class: None,
        class_type: old.class_type.clone(),
    };
    insert_schedule(&mut tx, &new).await?;
    transfer_enrollments(&mut tx, tenant, old.class_id, old.id, new.id).await?;
    move_future_tutor(&mut tx, tenant, old.id, req.tutor, new.id, effective).await?;
    tx.commit().await?;
    Ok(json!({"old_schedule": schedule_json(&old), "new_schedule": schedule_json(&new)}))
}

pub async fn change_tutor_body(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    change_tutor(app, request, headers, None, body).await
}

pub async fn change_tutor_path(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    change_tutor(app, request, headers, Some(id), body).await
}

// ---------------------------------------------------------------- wizard

struct CategoryInput {
    name: String,
    description: Option<String>,
}

struct Wizard {
    category_id: Uuid,
    category: Option<CategoryInput>,
    items: Option<Vec<Item>>,
    class: writes::ClassPayload,
    teachers: Option<Vec<Uuid>>,
}

fn bind_wizard(body: &[u8]) -> Result<Wizard, BindError> {
    const TY: &str = "CreateClassWithCategoryRequest";
    let obj = gojson::decode_body(body, TY, "domain.CreateClassWithCategoryRequest")?;
    let mut d = Decoder::new();
    let mut req = Wizard {
        category_id: Uuid::nil(),
        category: None,
        items: None,
        class: writes::class_payload(&mut d, None),
        teachers: None,
    };
    if let Some(obj) = &obj {
        req.category_id = obj.uuid(&mut d, "category_id").unwrap_or_else(Uuid::nil);
        if let Some(category) = obj.object(
            &mut d,
            "category",
            "CreateCategoryRequest",
            "domain.CreateCategoryRequest",
        ) {
            let fields = writes::category_fields(&mut d, &category);
            req.category = Some(CategoryInput {
                name: fields.name,
                description: fields.description,
            });
        }
        req.items = items(&mut d, obj, TY);
        let class = obj.object(
            &mut d,
            "class",
            "CreateClassPayload",
            "domain.CreateClassPayload",
        );
        req.class = writes::class_payload(&mut d, class.as_ref());
        if let Some(raw) = obj.array(&mut d, "teacher_ids", "[]uuid.UUID") {
            let mut ids = Vec::with_capacity(raw.len());
            for value in &raw {
                let id = gojson::uuid_value(&mut d, value, || {
                    format!(
                        "json: cannot unmarshal into Go struct field {TY}.teacher_ids of type \
                         uuid.UUID"
                    )
                });
                ids.push(id.unwrap_or_else(Uuid::nil));
            }
            req.teachers = Some(ids);
        }
    }
    d.finish()?;
    let mut v = Violations::default();
    if let Some(category) = &req.category {
        if category.name.is_empty() {
            v.add(&format!("{TY}.Category.Name"), "Name", "required");
        } else if runes(&category.name) > 255 {
            v.add(&format!("{TY}.Category.Name"), "Name", "max");
        }
    }
    if let Some(list) = &req.items {
        if list.len() > 366 {
            v.add(&format!("{TY}.Schedules"), "Schedules", "max");
        } else {
            validate_items(&mut v, TY, list);
        }
    }
    writes::validate_class_payload(&mut v, &format!("{TY}.Class"), &req.class, false);
    match &req.teachers {
        None => v.add(&format!("{TY}.TeacherIDs"), "TeacherIDs", "required"),
        Some(list) if list.is_empty() => v.add(&format!("{TY}.TeacherIDs"), "TeacherIDs", "min"),
        Some(_) => {}
    }
    v.finish()?;
    Ok(req)
}

fn push_raw(out: &mut String, key: &str, raw: Option<&str>) {
    if let Some(raw) = raw {
        out.push_str(&format!(",\"{key}\":{}", gojson::compact(raw)));
    }
}

/// Byte-exact Go `json.Marshal(CreateClassWithCategoryRequest)` (the idempotency hash input).
fn go_marshal(req: &Wizard) -> String {
    let mut out = format!("{{\"category_id\":\"{}\"", req.category_id);
    if let Some(category) = &req.category {
        out.push_str(&format!(
            ",\"category\":{{\"name\":{}",
            go_string(&category.name)
        ));
        push_raw(&mut out, "description", category.description.as_deref());
        out.push('}');
    }
    if let Some(list) = req.items.as_ref().filter(|l| !l.is_empty()) {
        out.push_str(",\"schedules\":[");
        for (i, item) in list.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut fields: Vec<String> = Vec::new();
            if let Some(id) = item.enrollment {
                fields.push(format!("\"enrollment_id\":\"{id}\""));
            }
            if let Some(id) = item.tutor {
                fields.push(format!("\"tutor_id\":\"{id}\""));
            }
            fields.push(format!("\"capacity\":{}", item.capacity));
            if let Some(location) = &item.location {
                fields.push(format!("\"location\":{}", go_string(location)));
            }
            fields.push(format!("\"day_of_week\":{}", item.day_of_week));
            fields.push(format!("\"start_time\":{}", go_string(&item.start)));
            fields.push(format!("\"end_time\":{}", go_string(&item.end)));
            if let Some(at) = item.valid_from {
                fields.push(format!("\"valid_from\":\"{}\"", go_time(at)));
            }
            if let Some(at) = item.valid_until {
                fields.push(format!("\"valid_until\":\"{}\"", go_time(at)));
            }
            out.push_str(&format!("{{{}}}", fields.join(",")));
        }
        out.push(']');
    }
    let class = &req.class;
    out.push_str(",\"class\":{\"private_slot_limit\":");
    out.push_str(
        &class
            .private_slot_limit
            .map_or("null".into(), |v| v.to_string()),
    );
    out.push_str(&format!(",\"name\":{}", go_string(&class.name)));
    push_raw(&mut out, "description", class.description.as_deref());
    out.push_str(&format!(
        ",\"type\":{},\"price\":{}",
        go_string(&class.class_type),
        class.price
    ));
    if class.is_published {
        out.push_str(",\"is_published\":true");
    }
    if !class.enrollment_status.is_empty() {
        out.push_str(&format!(
            ",\"enrollment_status\":{}",
            go_string(&class.enrollment_status)
        ));
    }
    out.push_str("},\"teacher_ids\":");
    match &req.teachers {
        None => out.push_str("null"),
        Some(ids) => {
            let ids: Vec<String> = ids.iter().map(|id| format!("\"{id}\"")).collect();
            out.push_str(&format!("[{}]", ids.join(",")));
        }
    }
    out.push('}');
    out
}

/// Go `validateClassCreation`; `Err` carries the full 400 message.
fn validate_wizard(req: &Wizard, key: &str) -> Result<(), String> {
    let invalid = |reason: &str| Err(format!("{INVALID_CREATION}: {reason}"));
    let class = &req.class;
    if !writes::slot_limit_ok(&class.class_type, class.private_slot_limit) {
        return invalid(writes::INVALID_SLOT_LIMIT);
    }
    if req.category_id.is_nil() == req.category.is_none() {
        return invalid("provide exactly one of category_id or category");
    }
    if req
        .category
        .as_ref()
        .is_some_and(|c| c.name.trim().is_empty() || runes(&c.name) > 255)
    {
        return invalid("category name required, maximum 255 characters");
    }
    if class.name.trim().is_empty()
        || runes(&class.name) > 255
        || !matches!(class.class_type.as_str(), "private" | "group")
        || class.price < 0
    {
        return invalid("invalid class");
    }
    if !matches!(
        class.enrollment_status.as_str(),
        "" | "open" | "closed" | "full" | "archived"
    ) {
        return invalid("invalid enrollment status");
    }
    let items = req.items.as_deref().unwrap_or_default();
    if req.teachers.as_ref().is_none_or(Vec::is_empty) || items.len() > 366 {
        return invalid("teachers required; maximum 366 slots");
    }
    if key.len() > 128 || key.trim() != key {
        return invalid("invalid idempotency key");
    }
    if (req.category.is_some() || !items.is_empty()) && key.is_empty() {
        return invalid("Idempotency-Key is required for aggregate creation");
    }
    if class.class_type == "private" && !items.is_empty() {
        return Err("private classes cannot include initial schedules".into());
    }
    for item in items {
        let times_ok = matches!(
            (parse_clock(&item.start), parse_clock(&item.end)),
            (Some(s), Some(e)) if s < e
        );
        if !times_ok
            || !(1..=7).contains(&item.day_of_week)
            || !(1..=2_147_483_647).contains(&item.capacity)
            || item.enrollment.is_some()
            || item.location.as_deref().is_some_and(|l| runes(l) > 255)
        {
            return invalid("invalid group schedule");
        }
        let from = item.valid_from.map_or_else(now_day, midnight);
        if item.valid_until.is_some_and(|until| from > midnight(until)) {
            return invalid("invalid schedule date range");
        }
    }
    Ok(())
}

enum WizardError {
    Status(u16, String),
    Internal,
}

impl From<sqlx::Error> for WizardError {
    fn from(error: sqlx::Error) -> Self {
        internal("create class with category", &error);
        WizardError::Internal
    }
}

fn category_entity(
    id: Uuid,
    tenant: Uuid,
    name: &str,
    description: Option<&str>,
    created: PrimitiveDateTime,
    updated: PrimitiveDateTime,
) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), json!(id));
    map.insert("tenant_id".into(), json!(tenant));
    map.insert("name".into(), json!(name));
    insert_description(&mut map, description);
    map.insert("created_at".into(), json!(go_stamp(created)));
    map.insert("updated_at".into(), json!(go_stamp(updated)));
    map.insert("deleted_at".into(), Value::Null);
    Value::Object(map)
}

pub async fn create_wizard(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (actor, tenant) = match tenant_guard(&app, &headers, &request, "class:create").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let req = match bind_wizard(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    let key = headers
        .get("idempotency-key")
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    if req.category.is_some()
        && let Some(response) = authorize(&app, &actor, &request, "category:create").await
    {
        return response;
    }
    if req.items.as_ref().is_some_and(|l| !l.is_empty())
        && let Some(response) = authorize(&app, &actor, &request, "schedule:create").await
    {
        return response;
    }
    if let Err(message) = validate_wizard(&req, &key) {
        return fail(400, &message);
    }
    if !tenant_active(&app, tenant).await {
        return fail(403, "Tenant is inactive or not found");
    }
    match wizard_tx(&app, tenant, &key, req).await {
        Ok(data) => success(201, "Class created successfully", data),
        Err(WizardError::Status(code, message)) => fail(code, &message),
        Err(WizardError::Internal) => fail(500, "Failed to create class"),
    }
}

async fn wizard_tx(app: &App, tenant: Uuid, key: &str, req: Wizard) -> Result<Value, WizardError> {
    let hash = if !key.is_empty() {
        let hash = hex(digest(&SHA256, go_marshal(&req).as_bytes()).as_ref());
        // Probe for an existing idempotent result before any gRPC call so
        // replays succeed even when Identity is unavailable.
        let existing = sqlx::query(
            "SELECT payload_hash, response::text AS response FROM class_creation_requests \
             WHERE tenant_id = $1 AND request_key = $2",
        )
        .bind(tenant)
        .bind(key)
        .fetch_optional(&app.writer)
        .await?;
        if let Some(row) = existing {
            if row.get::<String, _>(0) != hash {
                return Err(WizardError::Status(409, KEY_CONFLICT.into()));
            }
            if let Some(replay) = row
                .get::<Option<String>, _>(1)
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            {
                return Ok(replay);
            }
        }
        Some(hash)
    } else {
        None
    };

    let teachers = req.teachers.clone().unwrap_or_default();
    let mut seen = HashSet::new();
    for id in &teachers {
        if id.is_nil() || !seen.insert(*id) {
            return Err(WizardError::Status(400, INVALID_CREATION.into()));
        }
    }
    let items = req.items.unwrap_or_default();
    if items
        .iter()
        .any(|item| item.tutor.is_some_and(|t| !seen.contains(&t)))
    {
        return Err(WizardError::Status(400, INVALID_CREATION.into()));
    }
    // Validate teacher eligibility concurrently outside the write transaction.
    match check_members(app, tenant, &teachers).await {
        Ok(()) => {}
        Err(MemberErr::Unavailable) => {
            return Err(WizardError::Status(503, TUTOR_UNAVAILABLE.into()));
        }
        Err(MemberErr::NotEligible) => {
            return Err(WizardError::Status(400, TUTOR_NOT_ELIGIBLE.into()));
        }
    }

    let mut tx = app.writer.begin().await?;
    if let Some(hash) = &hash {
        let inserted = sqlx::query(
            "INSERT INTO class_creation_requests (tenant_id, request_key, payload_hash) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(tenant)
        .bind(key)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() != 1 {
            let row = sqlx::query(
                "SELECT payload_hash, response::text AS response FROM class_creation_requests \
                 WHERE tenant_id = $1 AND request_key = $2 FOR UPDATE",
            )
            .bind(tenant)
            .bind(key)
            .fetch_one(&mut *tx)
            .await?;
            if row.get::<String, _>(0) != *hash {
                return Err(WizardError::Status(409, KEY_CONFLICT.into()));
            }
            let stored: Option<String> = row.get(1);
            let replay = stored
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .ok_or(WizardError::Internal)?;
            tx.commit().await?;
            return Ok(replay);
        }
    }
    let (category_id, category) = match &req.category {
        Some(input) => {
            let id = Uuid::new_v4();
            let row = sqlx::query(
                "INSERT INTO categories (id, tenant_id, name, description, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4::jsonb, now(), now()) RETURNING created_at, updated_at",
            )
            .bind(id)
            .bind(tenant)
            .bind(&input.name)
            .bind(input.description.as_deref())
            .fetch_one(&mut *tx)
            .await?;
            let entity = category_entity(
                id,
                tenant,
                &input.name,
                input.description.as_deref(),
                row.get(0),
                row.get(1),
            );
            (id, entity)
        }
        None => {
            let row = sqlx::query(
                "SELECT id, tenant_id, name, description::text AS description, created_at, \
                 updated_at FROM categories WHERE id = $1 AND tenant_id = $2 AND \
                 categories.deleted_at IS NULL ORDER BY categories.id LIMIT 1 FOR SHARE",
            )
            .bind(req.category_id)
            .bind(tenant)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                return Err(WizardError::Status(400, "category not found".into()));
            };
            let description: Option<String> = row.get(3);
            let name: String = row.get(2);
            let entity = category_entity(
                row.get(0),
                row.get(1),
                &name,
                description.as_deref(),
                row.get(4),
                row.get(5),
            );
            (row.get(0), entity)
        }
    };
    let payload = req.class;
    let mut class = ClassRow {
        id: Uuid::new_v4(),
        tenant,
        category: category_id,
        name: payload.name,
        description: payload.description,
        private_slot_limit: writes::new_slot_limit(&payload.class_type, payload.private_slot_limit),
        class_type: payload.class_type,
        price: payload.price,
        is_published: payload.is_published,
        enrollment_status: if payload.enrollment_status.is_empty() {
            "open".into()
        } else {
            payload.enrollment_status
        },
        created: epoch(),
        updated: epoch(),
        teachers: Vec::new(),
    };
    (class.created, class.updated) = insert_class(&mut tx, &class).await?;
    for teacher in &teachers {
        sqlx::query("INSERT INTO class_teachers (class_id, teacher_id) VALUES ($1, $2)")
            .bind(class.id)
            .bind(teacher)
            .execute(&mut *tx)
            .await?;
    }
    let mut data = Map::new();
    data.insert("class".into(), class_entity(&class));
    data.insert("category".into(), category);
    let mut schedules = Vec::new();
    let mut sessions = Vec::new();
    for item in items {
        let from = item.valid_from.map_or_else(now_day, midnight);
        let (Some(start), Some(end)) = (parse_clock(&item.start), parse_clock(&item.end)) else {
            return Err(WizardError::Status(400, INVALID_CREATION.into()));
        };
        let schedule = Schedule {
            id: Uuid::new_v4(),
            class_id: class.id,
            enrollment: None,
            tutor: item.tutor,
            capacity: item.capacity,
            location: item.location,
            day_of_week: item.day_of_week,
            start: clock_text(start),
            end: clock_text(end),
            valid_from: Some(from),
            valid_until: item.valid_until,
            generated_until: Some(end_of_month(from.date())),
            class: None,
            class_type: class.class_type.clone(),
        };
        insert_schedule(&mut tx, &schedule).await?;
        let created = generate(&schedule, from);
        insert_sessions(&mut tx, &created).await?;
        schedules.push(schedule_json(&schedule));
        sessions.extend(created.iter().map(session_json));
    }
    if !schedules.is_empty() {
        data.insert("schedules".into(), Value::Array(schedules));
    }
    if !sessions.is_empty() {
        data.insert("sessions".into(), Value::Array(sessions));
    }
    let data = Value::Object(data);
    if !key.is_empty() {
        sqlx::query(
            "UPDATE class_creation_requests SET response = $1::jsonb WHERE tenant_id = $2 \
             AND request_key = $3",
        )
        .bind(data.to_string())
        .bind(tenant)
        .bind(key)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(data)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn router() -> axum::Router<App> {
    use axum::routing::{delete, patch, post, put};
    axum::Router::new()
        .route("/api/v1/classes/with-category", post(create_wizard))
        .route("/api/v1/schedules", post(create_schedules))
        .route("/api/v1/schedules/{id}", delete(delete_schedule))
        .route("/api/v1/schedules/permanent", put(change_schedule_body))
        .route(
            "/api/v1/schedules/{id}/permanent",
            put(change_schedule_path),
        )
        .route(
            "/api/v1/schedules/tutor-permanent",
            patch(change_tutor_body).put(change_tutor_body),
        )
        .route(
            "/api/v1/schedules/{id}/tutor-permanent",
            patch(change_tutor_path).put(change_tutor_path),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_parsing_follows_go_layouts() {
        assert_eq!(parse_clock("09:30:00"), Some((9, 30, 0)));
        assert_eq!(parse_clock("9:30"), Some((9, 30, 0)));
        assert_eq!(parse_clock("11:30"), Some((11, 30, 0)));
        assert_eq!(parse_clock("10:00:00.5"), Some((10, 0, 0)));
        assert_eq!(parse_clock("24:00"), None);
        assert_eq!(parse_clock("10:0"), None);
        assert_eq!(parse_clock("10:00x"), None);
    }

    #[test]
    fn sessions_follow_the_go_calendar() {
        let from = gojson::parse_rfc3339("2040-01-02T00:00:00+07:00").unwrap();
        let until = gojson::parse_rfc3339("2040-01-24T00:00:00+07:00").unwrap();
        let schedule = Schedule {
            id: Uuid::nil(),
            class_id: Uuid::nil(),
            enrollment: None,
            tutor: None,
            capacity: 3,
            location: None,
            day_of_week: 1,
            start: "09:30:00".into(),
            end: "10:45:00".into(),
            valid_from: Some(from),
            valid_until: Some(until),
            generated_until: None,
            class: None,
            class_type: "group".into(),
        };
        let days: Vec<String> = generate(&schedule, from)
            .iter()
            .map(|s| go_time(s.date))
            .collect();
        assert_eq!(
            days,
            [
                "2040-01-02T00:00:00+07:00",
                "2040-01-09T00:00:00+07:00",
                "2040-01-16T00:00:00+07:00",
                "2040-01-23T00:00:00+07:00"
            ]
        );
        assert_eq!(end_of_month(from.date()).to_string(), "2040-01-31");
    }

    #[test]
    fn wizard_hash_input_matches_go_marshal() {
        let body = br#"{"category":{"name":"Y4 new category","description":{"body":["Y4",null,7]}},"class":{"name":"Y4 wizard","price":0,"type":"group"},"teacher_ids":["00000000-0000-4000-8000-000000000223"]}"#;
        let req = bind_wizard(body).expect("binds");
        assert_eq!(
            go_marshal(&req),
            r#"{"category_id":"00000000-0000-0000-0000-000000000000","category":{"name":"Y4 new category","description":{"body":["Y4",null,7]}},"class":{"private_slot_limit":null,"name":"Y4 wizard","type":"group","price":0},"teacher_ids":["00000000-0000-4000-8000-000000000223"]}"#
        );
    }
}
