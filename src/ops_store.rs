//! Read-only SQL for the KEL-259 operational GETs. Every query mirrors the GORM
//! statement of the Go service at the parity commit, including where GORM applies
//! its soft-delete scope (models with `deleted_at`, on `Find`/`First` and on every
//! preload) and where it does not (raw `Table(...)` counts), and every JSON object
//! mirrors `encoding/json` output of the Go domain structs.

use serde_json::Value;
use sqlx::{PgPool, Postgres, QueryBuilder, types::Json};
use uuid::Uuid;

use crate::query::like;

const NIL: &str = "'00000000-0000-0000-0000-000000000000'";
const ZERO_TIME: &str = "'0001-01-01T00:00:00Z'";

/// `timestamp without time zone` scanned by pgx as UTC and encoded RFC 3339.
fn ts(x: &str) -> String {
    format!("((to_jsonb({x}) #>> '{{}}') || 'Z')")
}

/// `timestamptz` encoded like Go `time.Time` in UTC (RFC 3339, trailing zeros trimmed).
fn tstz(x: &str) -> String {
    format!("((to_jsonb({x} AT TIME ZONE 'UTC') #>> '{{}}') || 'Z')")
}

/// `date` scanned into `time.Time` (midnight UTC).
fn date(x: &str) -> String {
    format!("(to_char({x}, 'YYYY-MM-DD') || 'T00:00:00Z')")
}

/// Optional nested object: absent (Go `omitempty` nil pointer) when no row matches.
fn opt(key: &str, from: &str, json: &str) -> String {
    format!("COALESCE((SELECT jsonb_build_object('{key}', {json}) FROM {from}), '{{}}'::jsonb)")
}

fn trimmed(x: &str) -> String {
    format!("NULLIF(regexp_replace({x}, '^[[:space:]]+|[[:space:]]+$', '', 'g'), '')")
}

pub fn student(a: &str) -> String {
    format!(
        "(jsonb_build_object('id', {a}.id, 'parent_id', {a}.parent_id, 'first_name', {a}.first_name, \
         'last_name', {a}.last_name, 'nickname', {a}.nickname, 'gender', {a}.gender, \
         'created_at', {}, 'updated_at', {}, 'deleted_at', {}) \
         || CASE WHEN {a}.date_of_birth IS NULL THEN '{{}}'::jsonb \
            ELSE jsonb_build_object('date_of_birth', {}) END)",
        ts(&format!("{a}.created_at")),
        ts(&format!("{a}.updated_at")),
        ts(&format!("{a}.deleted_at")),
        date(&format!("{a}.date_of_birth")),
    )
}

/// `Select("id", "first_name", "last_name")` preload: every other field keeps its Go zero value.
fn partial_student(a: &str) -> String {
    format!(
        "jsonb_build_object('id', {a}.id, 'parent_id', {NIL}, 'first_name', {a}.first_name, \
         'last_name', {a}.last_name, 'nickname', NULL, 'gender', NULL, 'created_at', {ZERO_TIME}, \
         'updated_at', {ZERO_TIME}, 'deleted_at', NULL)"
    )
}

pub fn class(a: &str) -> String {
    format!(
        "(jsonb_build_object('id', {a}.id, 'tenant_id', {a}.tenant_id, 'category_id', {a}.category_id, \
         'name', {a}.name, 'type', {a}.type, 'price', {a}.price, 'private_slot_limit', {a}.private_slot_limit, \
         'is_published', {a}.is_published, 'enrollment_status', {a}.enrollment_status, \
         'created_at', {}, 'updated_at', {}, 'deleted_at', {}) \
         || CASE WHEN {a}.description IS NULL THEN '{{}}'::jsonb \
            ELSE jsonb_build_object('description', {a}.description) END)",
        ts(&format!("{a}.created_at")),
        ts(&format!("{a}.updated_at")),
        ts(&format!("{a}.deleted_at")),
    )
}

/// `Select("id", "name")` preload.
fn partial_class(a: &str) -> String {
    format!(
        "jsonb_build_object('id', {a}.id, 'tenant_id', {NIL}, 'category_id', {NIL}, 'name', {a}.name, \
         'type', '', 'price', 0, 'private_slot_limit', NULL, 'is_published', false, \
         'enrollment_status', '', 'created_at', {ZERO_TIME}, 'updated_at', {ZERO_TIME}, 'deleted_at', NULL)"
    )
}

/// `domain.Enrollment` without preloads (`schedule`/`private_schedules` are `json:"-"`).
pub fn enrollment(a: &str) -> String {
    format!(
        "(jsonb_build_object('id', {a}.id, 'tenant_id', {a}.tenant_id, 'student_id', {a}.student_id, \
         'class_id', {a}.class_id, 'status', {a}.status, 'billing_cycle', {a}.billing_cycle, \
         'joined_at', {}, 'updated_at', {}, 'deleted_at', {}) \
         || jsonb_strip_nulls(jsonb_build_object('schedule_id', {a}.schedule_id)))",
        ts(&format!("{a}.joined_at")),
        ts(&format!("{a}.updated_at")),
        ts(&format!("{a}.deleted_at")),
    )
}

fn schedule(a: &str) -> String {
    format!(
        "(jsonb_build_object('id', {a}.id, 'class_id', {a}.class_id, 'capacity', {a}.capacity, \
         'day_of_week', {a}.day_of_week, 'start_time', {a}.start_time::text, 'end_time', {a}.end_time::text, \
         'deleted_at', {}) \
         || jsonb_strip_nulls(jsonb_build_object('enrollment_id', {a}.enrollment_id, 'tutor_id', {a}.tutor_id, \
         'location', {a}.location, 'valid_from', {}, 'valid_until', {})))",
        ts(&format!("{a}.deleted_at")),
        date(&format!("{a}.valid_from")),
        date(&format!("{a}.valid_until")),
    )
}

fn session_base(a: &str) -> String {
    format!(
        "(jsonb_build_object('id', {a}.id, 'class_id', {a}.class_id, 'tutor_id', {a}.tutor_id, \
         'session_date', {}, 'start_time', {a}.start_time::text, 'end_time', {a}.end_time::text, \
         'status', {a}.status, 'deleted_at', {}) \
         || jsonb_strip_nulls(jsonb_build_object('schedule_id', {a}.schedule_id, \
         'enrollment_id', {a}.enrollment_id, 'rescheduled_from_session_id', {a}.rescheduled_from_session_id)))",
        date(&format!("{a}.session_date")),
        ts(&format!("{a}.deleted_at")),
    )
}

/// `Preload("Class").Preload("Schedule").Preload("Enrollment")`.
pub fn session(a: &str) -> String {
    format!(
        "({} || {} || {} || {})",
        session_base(a),
        opt(
            "class",
            &format!("classes pc WHERE pc.id = {a}.class_id AND pc.deleted_at IS NULL"),
            &class("pc")
        ),
        opt(
            "schedule",
            &format!("class_schedules ps WHERE ps.id = {a}.schedule_id AND ps.deleted_at IS NULL"),
            &schedule("ps")
        ),
        opt(
            "enrollment",
            &format!("enrollments pe WHERE pe.id = {a}.enrollment_id AND pe.deleted_at IS NULL"),
            &enrollment("pe")
        ),
    )
}

pub fn attendance(a: &str, with_session: bool) -> String {
    let base = format!(
        "jsonb_build_object('id', {a}.id, 'enrollment_id', {a}.enrollment_id, 'session_id', {a}.session_id, \
         'date', {}, 'status', {a}.status, 'created_at', {}, 'updated_at', {})",
        date(&format!("{a}.date")),
        ts(&format!("{a}.created_at")),
        ts(&format!("{a}.updated_at")),
    );
    if !with_session {
        return base;
    }
    format!(
        "({base} || {})",
        opt(
            "session",
            &format!("class_sessions ps WHERE ps.id = {a}.session_id AND ps.deleted_at IS NULL"),
            &session_base("ps")
        )
    )
}

/// `Preload("Enrollment.Student", Select(id, first_name, last_name)).Preload("Enrollment.Class", Select(id, name))`.
pub fn report(a: &str) -> String {
    let nested = format!(
        "({} || {} || {})",
        enrollment("pe"),
        opt(
            "student",
            "students pst WHERE pst.id = pe.student_id AND pst.deleted_at IS NULL",
            &partial_student("pst")
        ),
        opt(
            "class",
            "classes pcl WHERE pcl.id = pe.class_id AND pcl.deleted_at IS NULL",
            &partial_class("pcl")
        ),
    );
    format!(
        "(jsonb_build_object('id', {a}.id, 'tenant_id', {a}.tenant_id, 'enrollment_id', {a}.enrollment_id, \
         'reporter_id', {a}.reporter_id, 'title', {a}.title, 'created_at', {}, 'updated_at', {}, 'deleted_at', {}) \
         || jsonb_strip_nulls(jsonb_build_object('evaluation_notes', {a}.evaluation_notes, 'score', {a}.score::float8)) \
         || {})",
        ts(&format!("{a}.created_at")),
        ts(&format!("{a}.updated_at")),
        ts(&format!("{a}.deleted_at")),
        opt(
            "enrollment",
            &format!("enrollments pe WHERE pe.id = {a}.enrollment_id AND pe.deleted_at IS NULL"),
            &nested
        ),
    )
}

/// `domain.EnrollmentResponse` built from `Preload("Student").Preload("Class").Preload("Schedule")`
/// plus `loadPrivateSchedules`.
fn enrollment_response(a: &str) -> String {
    let location = trimmed("ps.location");
    let summary = format!(
        "COALESCE((SELECT jsonb_build_object('schedule', jsonb_build_object('day_of_week', ps.day_of_week, \
         'start_time', ps.start_time::text, 'end_time', ps.end_time::text) \
         || jsonb_strip_nulls(jsonb_build_object('location', {location}))) \
         FROM class_schedules ps WHERE ps.id = {a}.schedule_id AND ps.class_id = {a}.class_id \
         AND ps.deleted_at IS NULL), '{{}}'::jsonb)"
    );
    let slot_location = trimmed("sl.location");
    let slot = format!(
        "(jsonb_build_object('id', sl.id, 'day_of_week', sl.day_of_week, 'start_time', sl.start_time::text, \
         'end_time', sl.end_time::text) || jsonb_strip_nulls(jsonb_build_object('location', {slot_location}, \
         'valid_from', {}, 'valid_until', {})))",
        date("sl.valid_from"),
        date("sl.valid_until"),
    );
    let private = format!(
        "CASE WHEN EXISTS (SELECT 1 FROM classes pk WHERE pk.id = {a}.class_id AND pk.deleted_at IS NULL \
           AND pk.type = 'private' AND pk.tenant_id = {a}.tenant_id) \
         THEN jsonb_build_object('private_schedules', COALESCE((SELECT jsonb_agg({slot} \
           ORDER BY sl.day_of_week, sl.start_time, sl.valid_from NULLS FIRST, sl.id) \
           FROM class_schedules sl \
           JOIN enrollments e2 ON e2.id = sl.enrollment_id AND e2.class_id = sl.class_id \
           JOIN classes c2 ON c2.id = e2.class_id AND c2.tenant_id = e2.tenant_id \
           WHERE sl.enrollment_id = {a}.id AND e2.deleted_at IS NULL AND c2.deleted_at IS NULL \
           AND c2.type = 'private' AND sl.deleted_at IS NULL AND sl.class_id = {a}.class_id), '[]'::jsonb)) \
         ELSE '{{}}'::jsonb END"
    );
    format!(
        "(jsonb_build_object('id', {a}.id, 'tenant_id', {a}.tenant_id, 'student_id', {a}.student_id, \
         'class_id', {a}.class_id, 'status', {a}.status, 'joined_at', {}, 'updated_at', {}, \
         'billing_cycle', {a}.billing_cycle) \
         || jsonb_strip_nulls(jsonb_build_object('schedule_id', {a}.schedule_id)) || {} || {} || {summary} || {private})",
        ts(&format!("{a}.joined_at")),
        ts(&format!("{a}.updated_at")),
        opt(
            "class",
            &format!("classes pc WHERE pc.id = {a}.class_id AND pc.deleted_at IS NULL"),
            &class("pc")
        ),
        opt(
            "student",
            &format!("students pst WHERE pst.id = {a}.student_id AND pst.deleted_at IS NULL"),
            &student("pst")
        ),
    )
}

/// Data owner of a request: a tenant member or a parent (`authenticatedUserID`).
#[derive(Clone, Copy)]
pub enum Scope {
    Tenant(Uuid),
    Parent(Uuid),
}

#[derive(Default)]
pub struct Filter<'a> {
    pub page: i64,
    pub size: i64,
    pub search: &'a str,
    pub status: &'a str,
    pub enrollment: Option<Uuid>,
    pub student: Option<Uuid>,
    pub schedule: Option<Uuid>,
    pub reporter: Option<Uuid>,
    pub class: Option<Uuid>,
    pub tutor: Option<Uuid>,
    /// `YYYY-MM-DD`, compared as midnight UTC like the Go `time.Time` argument.
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
}

impl Filter<'_> {
    fn offset(&self) -> i64 {
        (self.page - 1) * self.size
    }
}

pub struct Rows {
    pub items: Vec<Value>,
    pub total: i64,
}

type SessionTuple = (Uuid, Option<Uuid>, Option<Uuid>, Option<Uuid>);
type EventTuple = (Json<Value>, String, Uuid, i64, Uuid, Uuid, Uuid, Uuid);
type Push<'q> = dyn Fn(&mut QueryBuilder<Postgres>) + Send + Sync + 'q;

/// Runs `SELECT count(*) <body>` and `SELECT <json> FROM (SELECT <cols> <body> [soft] ORDER ... LIMIT) x`,
/// the same two statements GORM issues for `Count` and `Find`.
async fn page(
    db: &PgPool,
    body: &Push<'_>,
    soft: &str,
    alias: &str,
    order: &str,
    json: &str,
    f: &Filter<'_>,
) -> Result<Rows, sqlx::Error> {
    let mut count = QueryBuilder::<Postgres>::new("SELECT count(*) ");
    body(&mut count);
    let total: i64 = count.build_query_scalar().fetch_one(db).await?;
    // The inner statement is the Go `Find`; row_number() carries its order (ties included) out.
    let mut items = QueryBuilder::<Postgres>::new(format!(
        "SELECT {json} FROM (SELECT {alias}.*, row_number() OVER () AS kel_ord FROM (SELECT {alias}.* "
    ));
    body(&mut items);
    items.push(soft);
    items.push(format!(" ORDER BY {order} LIMIT "));
    items.push_bind(f.size);
    items.push(" OFFSET ");
    items.push_bind(f.offset());
    items.push(format!(") {alias}) {alias} ORDER BY kel_ord"));
    let rows: Vec<Json<Value>> = items.build_query_scalar().fetch_all(db).await?;
    Ok(Rows {
        items: rows.into_iter().map(|row| row.0).collect(),
        total,
    })
}

async fn one(db: &PgPool, sql: &mut QueryBuilder<Postgres>) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<Json<Value>> = sql.build_query_scalar().fetch_optional(db).await?;
    Ok(row.map(|row| row.0))
}

/// The Go `time.Time` argument is midnight UTC; pgx encodes it as the column's own
/// type (`date` or `timestamp`), so the bound text is cast to that type.
fn bind_date(sql: &mut QueryBuilder<Postgres>, column: &str, op: &str, value: Option<&str>) {
    if let Some(value) = value {
        let cast = if column.ends_with("_at") {
            "timestamp"
        } else {
            "date"
        };
        sql.push(format!(" AND {column} {op} "));
        sql.push_bind(value.to_owned());
        sql.push(format!("::{cast}"));
    }
}

fn bind_eq(sql: &mut QueryBuilder<Postgres>, column: &str, value: Option<Uuid>) {
    if let Some(value) = value {
        sql.push(format!(" AND {column} = "));
        sql.push_bind(value);
    }
}

pub async fn students(db: &PgPool, scope: Scope, f: &Filter<'_>) -> Result<Rows, sqlx::Error> {
    let pattern = like(f.search);
    let body = move |sql: &mut QueryBuilder<Postgres>| {
        sql.push("FROM students WHERE true");
        match scope {
            Scope::Parent(parent) => {
                sql.push(" AND students.parent_id = ");
                sql.push_bind(parent);
            }
            Scope::Tenant(tenant) => {
                sql.push(" AND EXISTS (SELECT 1 FROM enrollments e WHERE e.student_id = students.id AND e.tenant_id = ");
                sql.push_bind(tenant);
                sql.push(" AND e.deleted_at IS NULL)");
            }
        }
        if !f.search.is_empty() {
            for (i, column) in ["first_name", "last_name", "nickname"].iter().enumerate() {
                sql.push(if i == 0 { " AND (" } else { " OR " });
                sql.push(format!("COALESCE(students.{column}, '') ILIKE "));
                sql.push_bind(pattern.clone());
                sql.push(" ESCAPE '\\'");
            }
            sql.push(")");
        }
        sql.push(" AND students.deleted_at IS NULL");
    };
    page(
        db,
        &body,
        "",
        "students",
        "students.created_at DESC",
        &student("students"),
        f,
    )
    .await
}

pub async fn student_by_id(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} FROM students WHERE students.id = ",
        student("students")
    ));
    sql.push_bind(id);
    match scope {
        Scope::Parent(parent) => {
            sql.push(" AND students.parent_id = ");
            sql.push_bind(parent);
        }
        Scope::Tenant(tenant) => {
            sql.push(" AND EXISTS (SELECT 1 FROM enrollments e WHERE e.student_id = students.id AND e.tenant_id = ");
            sql.push_bind(tenant);
            sql.push(" AND e.deleted_at IS NULL)");
        }
    }
    sql.push(" AND students.deleted_at IS NULL ORDER BY students.id LIMIT 1");
    one(db, &mut sql).await
}

pub async fn attendance_list(
    db: &PgPool,
    scope: Scope,
    f: &Filter<'_>,
) -> Result<Rows, sqlx::Error> {
    let body = move |sql: &mut QueryBuilder<Postgres>| {
        sql.push("FROM attendances a JOIN class_sessions cs ON cs.id = a.session_id");
        match scope {
            Scope::Tenant(tenant) => {
                sql.push(" JOIN classes c ON c.id = cs.class_id");
                if f.student.is_some() {
                    sql.push(" JOIN enrollments e ON e.id = a.enrollment_id");
                }
                if f.schedule.is_some() {
                    sql.push(" JOIN class_schedules sch ON sch.id = cs.schedule_id");
                }
                sql.push(" WHERE c.tenant_id = ");
                sql.push_bind(tenant);
                bind_eq(sql, "a.enrollment_id", f.enrollment);
                bind_eq(sql, "e.student_id", f.student);
            }
            Scope::Parent(parent) => {
                sql.push(" JOIN enrollments e_own ON e_own.id = a.enrollment_id JOIN students s_own ON s_own.id = e_own.student_id");
                if f.schedule.is_some() {
                    sql.push(" JOIN class_schedules sch ON sch.id = cs.schedule_id");
                }
                sql.push(" WHERE s_own.parent_id = ");
                sql.push_bind(parent);
                bind_eq(sql, "a.enrollment_id", f.enrollment);
                bind_eq(sql, "e_own.student_id", f.student);
            }
        }
        bind_eq(sql, "sch.id", f.schedule);
        if !f.status.is_empty() {
            sql.push(" AND a.status = ");
            sql.push_bind(f.status.to_owned());
        }
        bind_date(sql, "a.date", ">=", f.from);
        bind_date(sql, "a.date", "<=", f.to);
    };
    page(db, &body, "", "a", "a.date DESC", &attendance("a", true), f).await
}

pub async fn attendance_by_id(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} FROM attendances a ",
        attendance("a", true)
    ));
    match scope {
        Scope::Tenant(tenant) => {
            sql.push("JOIN class_sessions cs ON cs.id = a.session_id JOIN classes c ON c.id = cs.class_id WHERE a.id = ");
            sql.push_bind(id);
            sql.push(" AND c.tenant_id = ");
            sql.push_bind(tenant);
        }
        Scope::Parent(parent) => {
            sql.push("JOIN enrollments e ON e.id = a.enrollment_id JOIN students s ON s.id = e.student_id WHERE a.id = ");
            sql.push_bind(id);
            sql.push(" AND s.parent_id = ");
            sql.push_bind(parent);
        }
    }
    sql.push(" ORDER BY a.id LIMIT 1");
    one(db, &mut sql).await
}

/// Ownership predicate of `parentSessionOwnership(table)`.
fn parent_session(sql: &mut QueryBuilder<Postgres>, table: &str, parent: Uuid) {
    let live = " AND e.status IN ('pending','active') AND e.deleted_at IS NULL";
    let enrollments = |sql: &mut QueryBuilder<Postgres>| {
        sql.push("SELECT e.id FROM enrollments e JOIN students s ON s.id = e.student_id WHERE s.parent_id = ");
        sql.push_bind(parent);
        sql.push(live);
    };
    let schedules = |sql: &mut QueryBuilder<Postgres>| {
        sql.push("SELECT e.schedule_id FROM enrollments e JOIN students s ON s.id = e.student_id WHERE s.parent_id = ");
        sql.push_bind(parent);
        sql.push(live);
        sql.push(" AND e.schedule_id IS NOT NULL");
    };
    sql.push(format!(
        " AND (({table}.enrollment_id IS NOT NULL AND {table}.enrollment_id IN ("
    ));
    enrollments(sql);
    sql.push(format!(
        ")) OR ({table}.schedule_id IS NOT NULL AND {table}.schedule_id IN ("
    ));
    schedules(sql);
    sql.push(format!(
        ")) OR ({table}.schedule_id IS NULL AND {table}.rescheduled_from_session_id IS NOT NULL AND \
         {table}.rescheduled_from_session_id IN (SELECT o.id FROM class_sessions o WHERE \
         (o.enrollment_id IS NOT NULL AND o.enrollment_id IN ("
    ));
    enrollments(sql);
    sql.push(")) OR (o.schedule_id IS NOT NULL AND o.schedule_id IN (");
    schedules(sql);
    sql.push(")))))");
}

/// Session id visible to the scope (`FindSessionForAttendance` / `GetSessionForParent` / `GetByIDForTenant`).
pub async fn session_visible(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} FROM class_sessions JOIN classes c ON c.id = class_sessions.class_id WHERE class_sessions.id = ",
        session("class_sessions")
    ));
    sql.push_bind(id);
    match scope {
        Scope::Tenant(tenant) => {
            sql.push(" AND c.tenant_id = ");
            sql.push_bind(tenant);
        }
        Scope::Parent(parent) => parent_session(&mut sql, "class_sessions", parent),
    }
    sql.push(" AND class_sessions.deleted_at IS NULL ORDER BY class_sessions.id LIMIT 1");
    one(db, &mut sql).await
}

pub async fn attendance_by_session(
    db: &PgPool,
    session: Uuid,
    enrollment: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} FROM attendances a WHERE a.session_id = ",
        attendance("a", false)
    ));
    sql.push_bind(session);
    sql.push(" AND a.enrollment_id = ");
    sql.push_bind(enrollment);
    sql.push(" ORDER BY a.id LIMIT 1");
    one(db, &mut sql).await
}

pub async fn reports(db: &PgPool, scope: Scope, f: &Filter<'_>) -> Result<Rows, sqlx::Error> {
    let pattern = like(f.search);
    let body = move |sql: &mut QueryBuilder<Postgres>| {
        sql.push("FROM reports");
        match scope {
            Scope::Tenant(tenant) => {
                if f.student.is_some() {
                    sql.push(" JOIN enrollments e ON e.id = reports.enrollment_id");
                }
                sql.push(" WHERE reports.tenant_id = ");
                sql.push_bind(tenant);
                bind_eq(sql, "reports.enrollment_id", f.enrollment);
                bind_eq(sql, "reports.reporter_id", f.reporter);
                bind_eq(sql, "e.student_id", f.student);
            }
            Scope::Parent(parent) => {
                sql.push(" JOIN enrollments e_own ON e_own.id = reports.enrollment_id JOIN students s_own ON s_own.id = e_own.student_id WHERE s_own.parent_id = ");
                sql.push_bind(parent);
                bind_eq(sql, "reports.enrollment_id", f.enrollment);
                bind_eq(sql, "reports.reporter_id", f.reporter);
                bind_eq(sql, "e_own.student_id", f.student);
            }
        }
        bind_date(sql, "reports.created_at", ">=", f.from);
        bind_date(sql, "reports.created_at", "<=", f.to);
        if !f.search.is_empty() {
            sql.push(" AND (reports.title ILIKE ");
            sql.push_bind(pattern.clone());
            sql.push(" ESCAPE '\\' OR reports.evaluation_notes ILIKE ");
            sql.push_bind(pattern.clone());
            sql.push(" ESCAPE '\\')");
        }
        sql.push(" AND reports.deleted_at IS NULL");
    };
    page(
        db,
        &body,
        "",
        "reports",
        "reports.created_at DESC",
        &report("reports"),
        f,
    )
    .await
}

pub async fn report_by_id(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let mut sql =
        QueryBuilder::<Postgres>::new(format!("SELECT {} FROM reports ", report("reports")));
    match scope {
        Scope::Tenant(tenant) => {
            sql.push("WHERE reports.tenant_id = ");
            sql.push_bind(tenant);
            sql.push(" AND reports.id = ");
            sql.push_bind(id);
        }
        Scope::Parent(parent) => {
            sql.push("JOIN enrollments e ON e.id = reports.enrollment_id JOIN students s ON s.id = e.student_id WHERE reports.id = ");
            sql.push_bind(id);
            sql.push(" AND s.parent_id = ");
            sql.push_bind(parent);
        }
    }
    sql.push(" AND reports.deleted_at IS NULL ORDER BY reports.id LIMIT 1");
    one(db, &mut sql).await
}

/// `ListByTenant` / `ListSessionsForParent`: GORM counts the raw `Table("class_sessions cs")`
/// without the soft-delete scope, while `Find` into `ClassSession` applies it.
pub async fn sessions(db: &PgPool, scope: Scope, f: &Filter<'_>) -> Result<Rows, sqlx::Error> {
    let pattern = like(f.search);
    let body = move |sql: &mut QueryBuilder<Postgres>| {
        sql.push("FROM class_sessions cs JOIN classes c ON c.id = cs.class_id WHERE true");
        match scope {
            Scope::Tenant(tenant) => {
                sql.push(" AND c.tenant_id = ");
                sql.push_bind(tenant);
            }
            Scope::Parent(parent) => parent_session(sql, "cs", parent),
        }
        bind_eq(sql, "cs.class_id", f.class);
        bind_eq(sql, "cs.schedule_id", f.schedule);
        bind_eq(sql, "cs.enrollment_id", f.enrollment);
        bind_eq(sql, "cs.tutor_id", f.tutor);
        if !f.status.is_empty() {
            sql.push(" AND cs.status = ");
            sql.push_bind(f.status.to_owned());
        }
        bind_date(sql, "cs.session_date", ">=", f.from);
        bind_date(sql, "cs.session_date", "<=", f.to);
        if !f.search.is_empty() {
            sql.push(" AND c.name ILIKE ");
            sql.push_bind(pattern.clone());
            sql.push(" ESCAPE '\\'");
        }
    };
    page(
        db,
        &body,
        " AND cs.deleted_at IS NULL",
        "cs",
        "cs.session_date DESC, cs.start_time ASC",
        &session("cs"),
        f,
    )
    .await
}

/// Raw session columns used by the attendee usecase.
pub struct SessionRow {
    pub class_id: Uuid,
    pub schedule_id: Option<Uuid>,
    pub enrollment_id: Option<Uuid>,
    pub rescheduled_from: Option<Uuid>,
}

pub async fn session_row(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<SessionRow>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(
        "SELECT class_sessions.class_id, class_sessions.schedule_id, class_sessions.enrollment_id, \
         class_sessions.rescheduled_from_session_id FROM class_sessions JOIN classes c ON c.id = class_sessions.class_id \
         WHERE class_sessions.id = ",
    );
    sql.push_bind(id);
    match scope {
        Scope::Tenant(tenant) => {
            sql.push(" AND c.tenant_id = ");
            sql.push_bind(tenant);
        }
        Scope::Parent(parent) => parent_session(&mut sql, "class_sessions", parent),
    }
    sql.push(" AND class_sessions.deleted_at IS NULL ORDER BY class_sessions.id LIMIT 1");
    let row: Option<SessionTuple> = sql.build_query_as().fetch_optional(db).await?;
    Ok(row.map(
        |(class_id, schedule_id, enrollment_id, rescheduled_from)| SessionRow {
            class_id,
            schedule_id,
            enrollment_id,
            rescheduled_from,
        },
    ))
}

/// `ListSessionsForAttendanceCohort(tenant, class, "rescheduled")` schedule ids.
pub async fn rescheduled_origins(
    db: &PgPool,
    tenant: Uuid,
    class: Uuid,
) -> Result<Vec<Option<Uuid>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT class_sessions.schedule_id FROM class_sessions JOIN classes c ON c.id = class_sessions.class_id \
         WHERE c.tenant_id = $1 AND class_sessions.class_id = $2 AND class_sessions.status = 'rescheduled' \
         AND class_sessions.deleted_at IS NULL",
    )
    .bind(tenant)
    .bind(class)
    .fetch_all(db)
    .await
}

fn enrollment_access(sql: &mut QueryBuilder<Postgres>, scope: Option<Scope>) {
    match scope {
        Some(Scope::Tenant(tenant)) => {
            sql.push(" AND enrollments.tenant_id = ");
            sql.push_bind(tenant);
        }
        Some(Scope::Parent(parent)) => {
            sql.push(" AND s.parent_id = ");
            sql.push_bind(parent);
        }
        None => {}
    }
}

fn enrollment_from(scope: Option<Scope>) -> &'static str {
    match scope {
        Some(Scope::Parent(_)) => {
            "FROM enrollments JOIN students s ON s.id = enrollments.student_id"
        }
        _ => "FROM enrollments",
    }
}

/// `GetByIDForAccess` returned as a `domain.Enrollment` (attendee shape, with student and class).
pub async fn attendee_by_id(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let json = format!(
        "({} || {} || {})",
        enrollment("enrollments"),
        opt(
            "student",
            "students pst WHERE pst.id = enrollments.student_id AND pst.deleted_at IS NULL",
            &student("pst")
        ),
        opt(
            "class",
            "classes pc WHERE pc.id = enrollments.class_id AND pc.deleted_at IS NULL",
            &class("pc")
        ),
    );
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {json} {} WHERE enrollments.id = ",
        enrollment_from(Some(scope))
    ));
    sql.push_bind(id);
    enrollment_access(&mut sql, Some(scope));
    sql.push(" AND enrollments.deleted_at IS NULL ORDER BY enrollments.id LIMIT 1");
    one(db, &mut sql).await
}

/// `GetActiveByScheduleID` / `GetActiveByScheduleIDForParent` with `Preload("Student")`.
pub async fn attendees(
    db: &PgPool,
    scope: Scope,
    schedule: Uuid,
) -> Result<Vec<Value>, sqlx::Error> {
    let json = format!(
        "({} || {})",
        enrollment("enrollments"),
        opt(
            "student",
            "students pst WHERE pst.id = enrollments.student_id AND pst.deleted_at IS NULL",
            &student("pst")
        ),
    );
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {json} {} WHERE enrollments.schedule_id = ",
        enrollment_from(Some(scope))
    ));
    sql.push_bind(schedule);
    match scope {
        Scope::Tenant(tenant) => {
            sql.push(" AND enrollments.tenant_id = ");
            sql.push_bind(tenant);
        }
        Scope::Parent(parent) => {
            sql.push(" AND s.parent_id = ");
            sql.push_bind(parent);
        }
    }
    sql.push(" AND enrollments.status IN ('pending','active') AND enrollments.deleted_at IS NULL");
    let rows: Vec<Json<Value>> = sql.build_query_scalar().fetch_all(db).await?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

pub async fn enrollments(db: &PgPool, scope: Scope, f: &Filter<'_>) -> Result<Rows, sqlx::Error> {
    let pattern = like(f.search);
    let body = move |sql: &mut QueryBuilder<Postgres>| {
        sql.push(enrollment_from(Some(scope)));
        if !f.search.is_empty() {
            sql.push(" JOIN students ss ON ss.id = enrollments.student_id JOIN classes cc ON cc.id = enrollments.class_id");
        }
        sql.push(" WHERE true");
        enrollment_access(sql, Some(scope));
        if !f.status.is_empty() {
            sql.push(" AND enrollments.status = ");
            sql.push_bind(f.status.to_owned());
        }
        bind_eq(sql, "enrollments.class_id", f.class);
        bind_eq(sql, "enrollments.student_id", f.student);
        bind_date(sql, "enrollments.joined_at", ">=", f.from);
        bind_date(sql, "enrollments.joined_at", "<=", f.to);
        if !f.search.is_empty() {
            for (i, column) in [
                "COALESCE(ss.first_name, '')",
                "COALESCE(ss.last_name, '')",
                "COALESCE(ss.nickname, '')",
                "cc.name",
            ]
            .iter()
            .enumerate()
            {
                sql.push(if i == 0 { " AND (" } else { " OR " });
                sql.push(format!("{column} ILIKE "));
                sql.push_bind(pattern.clone());
                sql.push(" ESCAPE '\\'");
            }
            sql.push(")");
        }
        sql.push(" AND enrollments.deleted_at IS NULL");
    };
    page(
        db,
        &body,
        "",
        "enrollments",
        "enrollments.joined_at DESC",
        &enrollment_response("enrollments"),
        f,
    )
    .await
}

pub async fn enrollment_by_id(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} {} WHERE enrollments.id = ",
        enrollment_response("enrollments"),
        enrollment_from(Some(scope))
    ));
    sql.push_bind(id);
    enrollment_access(&mut sql, Some(scope));
    sql.push(" AND enrollments.deleted_at IS NULL ORDER BY enrollments.id LIMIT 1");
    one(db, &mut sql).await
}

/// Ownership check used by parent `GET /attendance/by-session`.
pub async fn enrollment_exists(db: &PgPool, scope: Scope, id: Uuid) -> Result<bool, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT 1 {} WHERE enrollments.id = ",
        enrollment_from(Some(scope))
    ));
    sql.push_bind(id);
    enrollment_access(&mut sql, Some(scope));
    sql.push(" AND enrollments.deleted_at IS NULL LIMIT 1");
    let row: Option<i32> = sql.build_query_scalar().fetch_optional(db).await?;
    Ok(row.is_some())
}

/// `domain.PrivateScheduleRequest`; slot arrays are stored as JSON and re-encoded
/// through `[]PrivateScheduleSlot` (unknown keys dropped, missing keys zero-valued).
fn slots(x: &str) -> String {
    format!(
        "(SELECT COALESCE(jsonb_agg(jsonb_build_object('day_of_week', COALESCE((s->>'day_of_week')::int, 0), \
         'start_time', COALESCE(s->>'start_time', ''), 'end_time', COALESCE(s->>'end_time', '')) ORDER BY o), '[]'::jsonb) \
         FROM jsonb_array_elements(CASE WHEN jsonb_typeof({x}) = 'array' THEN {x} ELSE '[]'::jsonb END) WITH ORDINALITY AS t(s, o))"
    )
}

/// `omitempty` slice: absent when NULL or empty.
fn opt_slots(key: &str, x: &str) -> String {
    format!(
        "CASE WHEN {x} IS NULL OR jsonb_typeof({x}) <> 'array' OR jsonb_array_length({x}) = 0 THEN '{{}}'::jsonb \
         ELSE jsonb_build_object('{key}', {}) END",
        slots(x)
    )
}

fn schedule_request(a: &str) -> String {
    format!(
        "(jsonb_build_object('id', {a}.id, 'tenant_id', {a}.tenant_id, 'class_id', {a}.class_id, \
         'student_id', {a}.student_id, 'parent_id', {a}.parent_id, 'parent_email', {a}.parent_email, \
         'billing_cycle', {a}.billing_cycle, 'payment_method', {a}.payment_method, 'slots', \
         CASE WHEN {a}.slots IS NULL OR jsonb_typeof({a}.slots) = 'null' THEN 'null'::jsonb ELSE {} END, \
         'status', {a}.status, 'created_at', {}) \
         || {} || {} \
         || jsonb_strip_nulls(jsonb_build_object('note', {a}.note, 'rejection_reason', {a}.rejection_reason, \
         'decided_at', {})))",
        slots(&format!("{a}.slots")),
        ts(&format!("{a}.created_at")),
        opt_slots("approved_slots", &format!("{a}.approved_slots")),
        opt_slots("recommended_slots", &format!("{a}.recommended_slots")),
        ts(&format!("{a}.decided_at")),
    )
}

pub async fn schedule_requests(
    db: &PgPool,
    scope: Scope,
    status: &str,
) -> Result<Vec<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} FROM (SELECT r.*, row_number() OVER () AS kel_ord FROM (SELECT * FROM private_schedule_requests WHERE ",
        schedule_request("r")
    ));
    match scope {
        Scope::Tenant(tenant) => sql.push("tenant_id = ").push_bind(tenant),
        Scope::Parent(parent) => sql.push("parent_id = ").push_bind(parent),
    };
    if !status.is_empty() {
        sql.push(" AND status = ").push_bind(status.to_owned());
    }
    sql.push(" ORDER BY created_at DESC, id DESC LIMIT 100) r) r ORDER BY kel_ord");
    let rows: Vec<Json<Value>> = sql.build_query_scalar().fetch_all(db).await?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

pub async fn schedule_request_by_id(
    db: &PgPool,
    scope: Scope,
    id: Uuid,
) -> Result<Option<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT {} FROM private_schedule_requests r WHERE r.id = ",
        schedule_request("r")
    ));
    sql.push_bind(id);
    match scope {
        Scope::Tenant(tenant) => sql.push(" AND r.tenant_id = ").push_bind(tenant),
        Scope::Parent(parent) => sql.push(" AND r.parent_id = ").push_bind(parent),
    };
    sql.push(" ORDER BY r.id LIMIT 1");
    one(db, &mut sql).await
}

pub async fn request_context(db: &PgPool, id: Uuid) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<Json<Value>> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id', req.id, 'tenant_id', req.tenant_id, 'parent_id', req.parent_id, \
         'class_id', req.class_id, 'class_name', classes.name, 'student_id', req.student_id, \
         'student_first_name', students.first_name, 'status', req.status) \
         FROM private_schedule_requests AS req \
         JOIN classes ON classes.id = req.class_id AND classes.tenant_id = req.tenant_id AND classes.deleted_at IS NULL \
         JOIN students ON students.id = req.student_id AND students.parent_id = req.parent_id AND students.deleted_at IS NULL \
         WHERE req.id = $1 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|row| row.0))
}

pub async fn report_context(db: &PgPool, id: Uuid) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<Json<Value>> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id', reports.id, 'tenant_id', reports.tenant_id, 'enrollment_id', reports.enrollment_id, \
         'student_id', enrollments.student_id, 'student_first_name', students.first_name, 'parent_id', students.parent_id, \
         'class_name', classes.name, 'title', reports.title, 'reporter_id', reports.reporter_id) \
         FROM reports AS reports \
         JOIN enrollments ON enrollments.id = reports.enrollment_id AND enrollments.tenant_id = reports.tenant_id AND enrollments.deleted_at IS NULL \
         JOIN students ON students.id = enrollments.student_id AND students.deleted_at IS NULL \
         JOIN classes ON classes.id = enrollments.class_id AND classes.tenant_id = reports.tenant_id AND classes.deleted_at IS NULL \
         WHERE reports.id = $1 AND reports.deleted_at IS NULL LIMIT 1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|row| row.0))
}

/// `PrivateChatDiagnostic` page (100 rows) in outbox creation order.
pub async fn deliveries(db: &PgPool, status: &str, page: i64) -> Result<Vec<Value>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT jsonb_build_object('event_id', o.event_id, 'request_id', e.request_id, 'kind', e.kind, \
         'status', o.status, 'attempts', o.attempts, 'last_error', o.last_error, \
         'available_at', {}) \
         FROM private_request_chat_outbox o JOIN private_request_chat_events e ON e.id = o.event_id WHERE ",
        tstz("o.available_at")
    ));
    if status.is_empty() {
        sql.push("o.status IN ('pending','sending','failed')");
    } else {
        sql.push("o.status = ").push_bind(status.to_owned());
    }
    sql.push(" ORDER BY o.created_at, o.event_id LIMIT 100 OFFSET ")
        .push_bind((page - 1) * 100);
    let rows: Vec<Json<Value>> = sql.build_query_scalar().fetch_all(db).await?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

/// Event row as `domain.PrivateChatEvent` JSON plus the fields the projection needs.
pub struct ChatEvent {
    pub json: Value,
    pub kind: String,
    pub request: Uuid,
    pub version: i64,
    pub tenant: Uuid,
    pub parent: Uuid,
    pub student: Uuid,
    pub class: Uuid,
}

pub async fn chat_event(db: &PgPool, id: Uuid) -> Result<Option<ChatEvent>, sqlx::Error> {
    let mut sql = QueryBuilder::<Postgres>::new(format!(
        "SELECT jsonb_build_object('id', e.id, 'request_id', e.request_id, 'version', e.version, 'kind', e.kind, \
         'tenant_id', e.tenant_id, 'parent_id', e.parent_id, 'student_id', e.student_id, 'class_id', e.class_id, \
         'actor_user_id', e.actor_user_id, 'actor_kind', e.actor_kind, 'class_name', e.class_name, \
         'student_first_name', e.student_first_name, 'slots', CASE WHEN jsonb_typeof(e.slots) = 'null' THEN 'null'::jsonb ELSE {} END, \
         'created_at', {}) \
         || {} || jsonb_strip_nulls(jsonb_build_object('reason', e.reason)), \
         e.kind, e.request_id, e.version, e.tenant_id, e.parent_id, e.student_id, e.class_id \
         FROM private_request_chat_events e WHERE e.id = ",
        slots("e.slots"),
        tstz("e.created_at"),
        opt_slots("recommended_slots", "e.recommended_slots"),
    ));
    sql.push_bind(id).push(" ORDER BY e.id LIMIT 1");
    let row: Option<EventTuple> = sql.build_query_as().fetch_optional(db).await?;
    Ok(row.map(
        |(json, kind, request, version, tenant, parent, student, class)| ChatEvent {
            json: json.0,
            kind,
            request,
            version,
            tenant,
            parent,
            student,
            class,
        },
    ))
}

/// `PrivateChatStore.Event` subject check: exactly one live request/class/student match.
pub async fn chat_subject_count(db: &PgPool, e: &ChatEvent) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM private_schedule_requests r \
         JOIN classes c ON c.id = r.class_id AND c.tenant_id = r.tenant_id AND c.deleted_at IS NULL \
         JOIN students st ON st.id = r.student_id AND st.parent_id = r.parent_id AND st.deleted_at IS NULL \
         WHERE r.id = $1 AND r.tenant_id = $2 AND r.parent_id = $3 AND r.class_id = $4 AND r.student_id = $5",
    )
    .bind(e.request)
    .bind(e.tenant)
    .bind(e.parent)
    .bind(e.class)
    .bind(e.student)
    .fetch_one(db)
    .await
}

/// `(status, chat_version)` of the event's request, if present.
pub async fn request_decision(db: &PgPool, id: Uuid) -> Result<Option<(String, i64)>, sqlx::Error> {
    sqlx::query_as("SELECT status, chat_version FROM private_schedule_requests WHERE id = $1 ORDER BY id LIMIT 1")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Enrollment created by an approved private request: `(id, status, payment_transaction_id)`.
pub async fn request_enrollment(
    db: &PgPool,
    e: &ChatEvent,
) -> Result<Option<(Uuid, String, Option<Uuid>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, status, payment_transaction_id FROM enrollments WHERE idempotency_key = $1 AND tenant_id = $2 \
         AND student_id = $3 AND class_id = $4 AND deleted_at IS NULL ORDER BY id LIMIT 1",
    )
    .bind(format!("private-request:{}", e.request))
    .bind(e.tenant)
    .bind(e.student)
    .bind(e.class)
    .fetch_optional(db)
    .await
}
