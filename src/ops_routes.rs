//! KEL-259 operational read surface: the 13 public GETs and 4 internal GETs ported
//! from the Go service (students, attendance, reports, enrollments, sessions,
//! session attendees, private schedule requests, private-request chat and chat
//! context). Every handler keeps the Go guard order: authentication, the route's
//! permission middleware, then the handler's own scope/parse/error mapping.

use axum::{
    Extension, Router,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::Response,
    routing::{MethodFilter, on},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    http::{self, Actor, RequestId, error_response, json_response, log_error, log_warn},
    ops_billing,
    ops_store::{self, Filter, Scope},
    query::Params,
    routes::App,
};

const MAX_PAGE: i64 = 1000;
const MAX_PAGE_SIZE: i64 = 100;
const MAX_SEARCH: usize = 255;

fn ok(message: &str, data: Value) -> Response {
    json_response(
        StatusCode::OK,
        json!({"status": "success", "message": message, "data": data}),
    )
}

fn err(code: u16, message: &str) -> Response {
    error_response(
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        message,
    )
}

pub(crate) fn internal(operation: &str, error: &dyn std::fmt::Display) {
    log_error(
        &json!({"msg": "internal handler error", "operation": operation, "error": error.to_string()}),
    );
}

/// Go `uuid.Parse`: canonical, `urn:uuid:` prefixed, braced and 32-hex forms.
pub fn go_uuid(value: &str) -> Option<Uuid> {
    let body = match value.len() {
        36 => value,
        45 if value[..9].eq_ignore_ascii_case("urn:uuid:") => &value[9..],
        38 if value.starts_with('{') && value.ends_with('}') => &value[1..37],
        32 => {
            return Uuid::try_parse(value)
                .ok()
                .filter(|_| value.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        _ => return None,
    };
    let bytes = body.as_bytes();
    if [8, 13, 18, 23].iter().any(|&i| bytes[i] != b'-') {
        return None;
    }
    Uuid::try_parse(body).ok()
}

pub(crate) fn non_nil(value: &str) -> Option<Uuid> {
    go_uuid(value).filter(|id| !id.is_nil())
}

/// Go `time.Parse("2006-01-02", v)`.
pub(crate) fn go_date(value: &str) -> Option<(i32, u32, u32)> {
    let b = value.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        b[r].iter().try_fold(0u32, |n, c| {
            c.is_ascii_digit().then(|| n * 10 + u32::from(c - b'0'))
        })
    };
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (1..=days).contains(&d).then_some((y as i32, m, d))
}

/// Go `strconv.Atoi` (optional sign, decimal digits, fits in int64).
fn go_atoi(value: &str) -> Option<i64> {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// The route's permission middleware; `None` means the middleware passed.
#[derive(Clone, Copy)]
pub(crate) enum Guard {
    UnlessParent(&'static str),
    TenantResource(&'static str),
    /// Go `RequirePermission`: a parent token is denied before the RPC.
    Require(&'static str),
    /// Go `RequirePermissionForTenantResourceDenyParent`: an unparseable tenant
    /// passes (the handler answers 401), a parent token is denied before the RPC.
    TenantResourceDenyParent(&'static str),
}

pub(crate) async fn permission(
    app: &App,
    actor: &Actor,
    request: &RequestId,
    guard: Guard,
) -> Option<Response> {
    let name = match guard {
        Guard::Require(name) => {
            if actor.is_parent {
                log_warn(
                    &json!({"msg": "permission check failed", "request_id": request.0, "status": 403}),
                );
                return Some(error_response(StatusCode::FORBIDDEN, "Permission denied"));
            }
            name
        }
        Guard::UnlessParent(name) => {
            if actor.is_parent {
                return None;
            }
            name
        }
        Guard::TenantResource(name) => {
            if go_uuid(&actor.tenant_id).is_none() || actor.is_parent {
                return None;
            }
            name
        }
        Guard::TenantResourceDenyParent(name) => {
            go_uuid(&actor.tenant_id)?;
            if actor.is_parent {
                log_warn(
                    &json!({"msg": "permission check failed", "request_id": request.0, "status": 403}),
                );
                return Some(error_response(StatusCode::FORBIDDEN, "Permission denied"));
            }
            name
        }
    };
    let denied = |code: StatusCode| {
        let message = if code == StatusCode::FORBIDDEN {
            "Permission denied"
        } else {
            log_warn(
                &json!({"msg": "permission check failed", "request_id": request.0, "status": code.as_u16()}),
            );
            "Authorization service unavailable"
        };
        Some(error_response(code, message))
    };
    let (Some(role), Some(tenant), Some(member)) = (
        non_nil(&actor.role_id),
        non_nil(&actor.tenant_id),
        non_nil(&actor.member_id),
    ) else {
        return denied(StatusCode::FORBIDDEN);
    };
    match app
        .permissions
        .check_permission(
            &tenant.to_string(),
            &role.to_string(),
            &member.to_string(),
            name,
            Some(&request.0),
        )
        .await
    {
        Ok(true) => None,
        Ok(false) => denied(StatusCode::FORBIDDEN),
        Err(_) => denied(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// Authentication followed by the route's permission middleware.
pub(crate) async fn guard(
    app: &App,
    headers: &HeaderMap,
    request: &RequestId,
    guard: Guard,
) -> Result<Actor, Response> {
    let actor = http::authenticate_any(headers, &app.jwt, app.jwt_previous.as_deref())?;
    match permission(app, &actor, request, guard).await {
        Some(response) => Err(response),
        None => Ok(actor),
    }
}

/// `authenticatedUserID`.
pub(crate) fn user(actor: &Actor) -> Option<Uuid> {
    non_nil(&actor.user_id)
}

/// `studentScope` / `enrollmentScope`: parent → user, member → non-nil tenant.
fn user_scope(actor: &Actor) -> Option<Scope> {
    let user = user(actor)?;
    if actor.is_parent {
        return Some(Scope::Parent(user));
    }
    non_nil(&actor.tenant_id).map(Scope::Tenant)
}

/// `tenantIDFromContext` + `writeTenantError`.
pub(crate) fn tenant_context(actor: &Actor) -> Result<Uuid, Response> {
    if actor.tenant_id.is_empty() {
        return Err(err(403, "Tenant context is required for this operation"));
    }
    non_nil(&actor.tenant_id).ok_or_else(|| err(401, "Invalid tenant context"))
}

/// Handlers that branch on `is_parent` then fall back to `uuid.Parse(tenant_id)` (nil allowed).
fn parent_or_tenant(actor: &Actor) -> Result<Scope, Response> {
    if actor.is_parent {
        return user(actor)
            .map(Scope::Parent)
            .ok_or_else(|| err(401, "Invalid user context"));
    }
    go_uuid(&actor.tenant_id)
        .map(Scope::Tenant)
        .ok_or_else(|| err(401, "Invalid tenant context"))
}

fn result(page: i64, size: i64, rows: ops_store::Rows) -> Value {
    json!({"items": rows.items, "pagination": {"page": page, "page_size": size,
        "total_items": rows.total, "total_pages": (rows.total + size - 1) / size}})
}

/// Page parameters in the handlers' map-iteration form (`page`/`page_size` with bounds).
fn paging(params: &Params) -> Result<(i64, i64), ()> {
    let mut out = (1, 20);
    for (key, max) in [("page", MAX_PAGE), ("page_size", MAX_PAGE_SIZE)] {
        let value = params.get(key);
        if value.is_empty() {
            continue;
        }
        let n = go_atoi(value).filter(|n| (1..=max).contains(n)).ok_or(())?;
        if key == "page" { out.0 = n } else { out.1 = n }
    }
    Ok(out)
}

fn search_ok(params: &Params) -> bool {
    params.get("search").chars().count() <= MAX_SEARCH
}

fn optional_uuid(params: &Params, key: &str) -> Result<Option<Uuid>, String> {
    match params.get(key) {
        "" => Ok(None),
        value => go_uuid(value)
            .map(Some)
            .ok_or_else(|| format!("invalid {key}")),
    }
}

fn dates(params: &Params, check_order: bool) -> Result<(Option<&str>, Option<&str>), String> {
    let mut out = (None, None);
    let mut parsed = (None, None);
    for key in ["date_from", "date_to"] {
        let value = params.get(key);
        if value.is_empty() {
            continue;
        }
        let date = go_date(value).ok_or_else(|| format!("invalid {key}"))?;
        if key == "date_from" {
            out.0 = Some(value);
            parsed.0 = Some(date);
        } else {
            out.1 = Some(value);
            parsed.1 = Some(date);
        }
    }
    if check_order
        && let (Some(from), Some(to)) = parsed
        && from > to
    {
        return Err("date_from must not be after date_to".into());
    }
    Ok(out)
}

fn bad(message: &str) -> Response {
    err(400, message)
}

pub async fn students(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::UnlessParent("student:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let Some(scope) = user_scope(&actor) else {
        return err(401, "Invalid user context");
    };
    let params = Params::parse(raw);
    // StudentHandler.List parses `page`, and `page_size` only when `page` parsed.
    let mut page = (1i64, 20i64);
    let mut valid = true;
    if !params.get("page").is_empty() {
        match go_atoi(params.get("page")) {
            Some(n) => page.0 = n,
            None => valid = false,
        }
    }
    if valid && !params.get("page_size").is_empty() {
        match go_atoi(params.get("page_size")) {
            Some(n) => page.1 = n,
            None => valid = false,
        }
    }
    if !valid
        || !(1..=MAX_PAGE).contains(&page.0)
        || !(1..=MAX_PAGE_SIZE).contains(&page.1)
        || !search_ok(&params)
    {
        return bad("Invalid pagination");
    }
    let filter = Filter {
        page: page.0,
        size: page.1,
        search: params.get("search"),
        ..Filter::default()
    };
    match ops_store::students(&app.db, scope, &filter).await {
        Ok(rows) => ok(
            "Students fetched successfully",
            result(page.0, page.1, rows),
        ),
        Err(error) => {
            internal("list students", &error);
            err(500, "Failed to fetch students")
        }
    }
}

pub async fn student(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::UnlessParent("student:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let Some(scope) = user_scope(&actor) else {
        return err(401, "Invalid user context");
    };
    let Some(id) = go_uuid(&id) else {
        return bad("Invalid student ID");
    };
    match ops_store::student_by_id(&app.db, scope, id).await {
        Ok(Some(data)) => ok("Student fetched successfully", data),
        Ok(None) => err(404, "Student not found"),
        Err(error) => {
            internal("get student", &error);
            err(500, "Failed to fetch student")
        }
    }
}

fn attendance_filter(params: &Params) -> Result<Filter<'_>, String> {
    let (page, size) = paging(params).map_err(|()| "invalid pagination".to_owned())?;
    let mut filter = Filter {
        page,
        size,
        ..Filter::default()
    };
    filter.enrollment = optional_uuid(params, "enrollment_id")?;
    filter.student = optional_uuid(params, "student_id")?;
    filter.schedule = optional_uuid(params, "schedule_id")?;
    match params.get("status") {
        "" => {}
        status @ ("present" | "absent" | "late" | "excused") => filter.status = status,
        _ => return Err("invalid attendance status".into()),
    }
    (filter.from, filter.to) = dates(params, true)?;
    Ok(filter)
}

pub async fn attendance_list(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("attendance:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let scope = match parent_or_tenant(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let params = Params::parse(raw);
    let filter = match attendance_filter(&params) {
        Ok(filter) => filter,
        Err(message) => return bad(&message),
    };
    match ops_store::attendance_list(&app.db, scope, &filter).await {
        Ok(rows) => ok(
            "Attendance fetched successfully",
            result(filter.page, filter.size, rows),
        ),
        Err(error) => {
            internal("list attendance", &error);
            err(500, "Failed to fetch attendance")
        }
    }
}

pub async fn attendance_item(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("attendance:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let scope = match parent_or_tenant(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&id) else {
        return bad("Invalid attendance ID");
    };
    match ops_store::attendance_by_id(&app.db, scope, id).await {
        Ok(Some(data)) => ok("Attendance fetched successfully", data),
        Ok(None) => err(404, "Attendance not found"),
        Err(error) => {
            internal("get attendance", &error);
            err(500, "Failed to fetch attendance")
        }
    }
}

pub async fn attendance_by_session(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("attendance:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let params = Params::parse(raw);
    let Some(session) = go_uuid(params.get("session_id")) else {
        return bad("Invalid session ID");
    };
    let Some(enrollment) = go_uuid(params.get("enrollment_id")) else {
        return bad("Invalid enrollment ID");
    };
    let scope = match parent_or_tenant(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let found = async {
        if ops_store::session_visible(&app.db, scope, session)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        if matches!(scope, Scope::Parent(_))
            && !ops_store::enrollment_exists(&app.db, scope, enrollment).await?
        {
            return Ok(None);
        }
        ops_store::attendance_by_session(&app.db, session, enrollment).await
    };
    match found.await {
        Ok(Some(data)) => ok("Attendance fetched successfully", data),
        Ok(None) => err(404, "Attendance not found"),
        Err(error) => {
            internal("get attendance by session", &error);
            err(500, "Failed to fetch attendance")
        }
    }
}

fn report_filter(params: &Params) -> Result<Filter<'_>, String> {
    let (page, size) = paging(params).map_err(|()| "invalid pagination".to_owned())?;
    if !search_ok(params) {
        return Err("invalid search".into());
    }
    let mut filter = Filter {
        page,
        size,
        search: params.get("search"),
        ..Filter::default()
    };
    filter.enrollment = optional_uuid(params, "enrollment_id")?;
    filter.student = optional_uuid(params, "student_id")?;
    filter.reporter = optional_uuid(params, "reporter_id")?;
    (filter.from, filter.to) = dates(params, false)?;
    Ok(filter)
}

pub async fn reports(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("report:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let scope = match parent_or_tenant(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let params = Params::parse(raw);
    let filter = match report_filter(&params) {
        Ok(filter) => filter,
        Err(message) => return bad(&message),
    };
    match ops_store::reports(&app.db, scope, &filter).await {
        Ok(rows) => ok(
            "Reports fetched successfully",
            result(filter.page, filter.size, rows),
        ),
        Err(error) => {
            internal("list reports", &error);
            err(500, "Failed to fetch reports")
        }
    }
}

pub async fn report(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("report:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let scope = match parent_or_tenant(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&id) else {
        return bad("Invalid report ID");
    };
    match ops_store::report_by_id(&app.db, scope, id).await {
        Ok(Some(data)) => ok("Report fetched successfully", data),
        Ok(None) => err(404, "Report not found"),
        Err(error) => {
            internal("get report", &error);
            err(500, "Failed to fetch report")
        }
    }
}

fn enrollment_filter(params: &Params) -> Result<Filter<'_>, String> {
    let (page, size) = paging(params).map_err(|()| "invalid pagination".to_owned())?;
    if !search_ok(params) {
        return Err("invalid search".into());
    }
    let mut filter = Filter {
        page,
        size,
        search: params.get("search"),
        ..Filter::default()
    };
    match params.get("status") {
        "" => {}
        status @ ("pending" | "active" | "suspended" | "completed" | "dropped") => {
            filter.status = status
        }
        _ => return Err("invalid enrollment status".into()),
    }
    filter.class = optional_uuid(params, "class_id")?;
    filter.student = optional_uuid(params, "student_id")?;
    (filter.from, filter.to) = dates(params, true)?;
    Ok(filter)
}

pub async fn enrollments(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::UnlessParent("enrollment:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let Some(scope) = user_scope(&actor) else {
        return err(401, "Invalid user context");
    };
    let params = Params::parse(raw);
    let filter = match enrollment_filter(&params) {
        Ok(filter) => filter,
        Err(message) => return bad(&message),
    };
    match ops_store::enrollments(&app.db, scope, &filter).await {
        Ok(rows) => ok(
            "Enrollments fetched successfully",
            result(filter.page, filter.size, rows),
        ),
        Err(error) => {
            internal("list enrollments", &error);
            err(500, "Failed to fetch enrollments")
        }
    }
}

pub async fn enrollment(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::UnlessParent("enrollment:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let Some(scope) = user_scope(&actor) else {
        return err(401, "Invalid user context");
    };
    let Some(id) = go_uuid(&id) else {
        return bad("Invalid enrollment ID");
    };
    match ops_store::enrollment_by_id(&app.db, scope, id).await {
        Ok(Some(data)) => ok("Enrollment fetched successfully", data),
        Ok(None) => err(404, "Enrollment not found"),
        Err(error) => {
            internal("get enrollment", &error);
            err(500, "Failed to fetch enrollment")
        }
    }
}

fn session_filter<'a>(params: &'a Params, mine: bool) -> Result<Filter<'a>, String> {
    let (page, size) = paging(params).map_err(|()| "invalid pagination".to_owned())?;
    if !search_ok(params) {
        return Err("invalid search".into());
    }
    let mut filter = Filter {
        page,
        size,
        search: params.get("search"),
        ..Filter::default()
    };
    filter.class = optional_uuid(params, "class_id")?;
    filter.schedule = optional_uuid(params, "schedule_id")?;
    filter.enrollment = optional_uuid(params, "enrollment_id")?;
    // `mine=true` strips `tutor_id` from the query before parsing.
    if !mine {
        filter.tutor = optional_uuid(params, "tutor_id")?;
    }
    match params.get("status") {
        "" => {}
        status @ ("scheduled" | "rescheduled" | "cancelled" | "completed") => {
            filter.status = status
        }
        _ => return Err("invalid status".into()),
    }
    (filter.from, filter.to) = dates(params, true)?;
    Ok(filter)
}

pub async fn sessions(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("schedule:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let params = Params::parse(raw);
    let mine = params.get("mine") == "true";
    let mut filter = match session_filter(&params, mine) {
        Ok(filter) => filter,
        Err(message) => return bad(&message),
    };
    let scope = match parent_or_tenant(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    if mine && matches!(scope, Scope::Tenant(_)) {
        let Some(member) = non_nil(&actor.member_id) else {
            return err(401, "Invalid user context");
        };
        filter.tutor = Some(member);
    }
    match ops_store::sessions(&app.db, scope, &filter).await {
        Ok(rows) => ok(
            "Sessions fetched successfully",
            result(filter.page, filter.size, rows),
        ),
        Err(error) => {
            internal("list sessions", &error);
            err(500, "Failed to fetch sessions")
        }
    }
}

pub async fn session(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("schedule:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&id) else {
        return bad("Invalid session ID");
    };
    let scope = match parent_or_tenant(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    match ops_store::session_visible(&app.db, scope, id).await {
        Ok(Some(data)) => ok("Session fetched successfully", data),
        Ok(None) => err(404, "Session not found"),
        Err(error) => {
            internal("get session", &error);
            err(500, "Failed to fetch session")
        }
    }
}

enum Attendees {
    Found(Vec<Value>),
    Missing(&'static str),
}

const SESSION_NOT_FOUND: &str = "class session not found";
const ENROLLMENT_NOT_FOUND: &str = "enrollment not found";
const SCHEDULE_NOT_FOUND: &str = "class schedule not found";

async fn attendee_rows(app: &App, scope: Scope, id: Uuid) -> Result<Attendees, sqlx::Error> {
    let Some(session) = ops_store::session_row(&app.db, scope, id).await? else {
        return Ok(Attendees::Missing(SESSION_NOT_FOUND));
    };
    if let Some(enrollment) = session.enrollment_id {
        // Go maps any lookup error here to ErrEnrollmentNotFound.
        return Ok(
            match ops_store::attendee_by_id(&app.db, scope, enrollment).await {
                Ok(Some(row)) => Attendees::Found(vec![row]),
                _ => Attendees::Missing(ENROLLMENT_NOT_FOUND),
            },
        );
    }
    let schedule = match (session.schedule_id, scope) {
        (Some(schedule), _) => schedule,
        (None, Scope::Tenant(tenant)) => {
            let origin = match session.rescheduled_from {
                Some(origin) => match ops_store::session_row(&app.db, scope, origin).await {
                    Ok(Some(origin)) => origin.schedule_id,
                    _ => return Ok(Attendees::Missing(SESSION_NOT_FOUND)),
                },
                None => {
                    let origins =
                        ops_store::rescheduled_origins(&app.db, tenant, session.class_id).await?;
                    if origins.len() != 1 {
                        return Ok(Attendees::Missing(SCHEDULE_NOT_FOUND));
                    }
                    origins[0]
                }
            };
            match origin {
                Some(schedule) => schedule,
                None => return Ok(Attendees::Missing(SCHEDULE_NOT_FOUND)),
            }
        }
        (None, Scope::Parent(_)) => {
            let Some(origin) = session.rescheduled_from else {
                return Ok(Attendees::Missing(SCHEDULE_NOT_FOUND));
            };
            match ops_store::session_row(&app.db, scope, origin).await {
                Ok(Some(origin)) => match origin.schedule_id {
                    Some(schedule) => schedule,
                    None => return Ok(Attendees::Missing(SCHEDULE_NOT_FOUND)),
                },
                _ => return Ok(Attendees::Missing(SESSION_NOT_FOUND)),
            }
        }
    };
    Ok(Attendees::Found(
        ops_store::attendees(&app.db, scope, schedule).await?,
    ))
}

pub async fn session_attendees(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::TenantResource("schedule:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&id) else {
        return bad("Invalid session ID format");
    };
    let scope = if actor.is_parent {
        match user(&actor) {
            Some(parent) => Scope::Parent(parent),
            None => return err(401, "Invalid user context"),
        }
    } else {
        match tenant_context(&actor) {
            Ok(tenant) => Scope::Tenant(tenant),
            Err(response) => return response,
        }
    };
    match attendee_rows(&app, scope, id).await {
        Ok(Attendees::Found(rows)) => ok(
            "Session attendees retrieved successfully",
            Value::Array(rows),
        ),
        // `ErrScheduleNotFound` is not mapped to 404 by the Go handler.
        Ok(Attendees::Missing(message)) if message != SCHEDULE_NOT_FOUND => err(404, message),
        Ok(Attendees::Missing(message)) => {
            internal("get session attendees", &message);
            err(500, "Failed to get session attendees")
        }
        Err(error) => {
            internal("get session attendees", &error);
            err(500, "Failed to get session attendees")
        }
    }
}

/// `privateRequestScope`; error bodies carry no `data` key.
fn request_scope(actor: &Actor) -> Result<Scope, Response> {
    if actor.is_parent {
        return user(actor).map(Scope::Parent).ok_or_else(|| {
            json_response(
                StatusCode::FORBIDDEN,
                json!({"status": "error", "message": "Parent authentication is required"}),
            )
        });
    }
    tenant_context(actor).map(Scope::Tenant)
}

fn request_failure(code: u16, message: &str) -> Response {
    json_response(
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        json!({"status": "error", "message": message, "code": "", "data": null}),
    )
}

pub async fn schedule_requests(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::UnlessParent("enrollment:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let scope = match request_scope(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let params = Params::parse(raw);
    let status = params.get("status");
    if !matches!(
        status,
        "" | "pending" | "approved" | "rejected" | "cancelled" | "declined"
    ) {
        return request_failure(400, "invalid request status");
    }
    match ops_store::schedule_requests(&app.db, scope, status).await {
        Ok(rows) => json_response(StatusCode::OK, json!({"status": "success", "data": rows})),
        Err(error) => {
            internal("private schedule request", &error);
            request_failure(500, "Failed to process schedule request")
        }
    }
}

pub async fn schedule_request(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = match guard(
        &app,
        &headers,
        &request,
        Guard::UnlessParent("enrollment:read"),
    )
    .await
    {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let scope = match request_scope(&actor) {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let Some(id) = non_nil(&id) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"status": "error", "message": "Invalid schedule request ID"}),
        );
    };
    match ops_store::schedule_request_by_id(&app.db, scope, id).await {
        Ok(Some(data)) => json_response(StatusCode::OK, json!({"status": "success", "data": data})),
        Ok(None) => request_failure(404, "Schedule request or class not found"),
        Err(error) => {
            internal("private schedule request", &error);
            request_failure(500, "Failed to process schedule request")
        }
    }
}

fn digest_eq(expected: &str, provided: &[u8]) -> bool {
    if expected.is_empty() {
        return false;
    }
    let expected = ring::digest::digest(&ring::digest::SHA256, expected.as_bytes());
    let provided = ring::digest::digest(&ring::digest::SHA256, provided);
    expected
        .as_ref()
        .iter()
        .zip(provided.as_ref())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// `InternalServiceAuth`: constant-time comparison of SHA-256 digests.
pub(crate) fn internal_auth(app: &App, headers: &HeaderMap) -> Option<Response> {
    let provided = headers
        .get("x-internal-service-credential")
        .map(|value| value.as_bytes())
        .unwrap_or_default();
    let ok = digest_eq(&app.internal_credential, provided)
        || app
            .internal_credential_previous
            .as_deref()
            .is_some_and(|prev| digest_eq(prev, provided));
    if !ok {
        return Some(err(401, "Invalid internal service credential"));
    }
    None
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn plain_error(code: u16, body: Value) -> Response {
    json_response(
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        body,
    )
}

pub async fn chat_deliveries(
    State(app): State<App>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    if let Some(response) = internal_auth(&app, &headers) {
        return response;
    }
    let params = Params::parse(raw);
    let status = params.get("status");
    if !matches!(
        status,
        "" | "pending" | "sending" | "failed" | "sent" | "superseded"
    ) {
        return no_store(plain_error(
            400,
            json!({"status": "error", "message": "Invalid delivery status"}),
        ));
    }
    // `c.DefaultQuery("page", "1")`: an empty present value is still parsed.
    let page = match raw_has(&params, "page") {
        true => go_atoi(params.get("page")),
        false => Some(1),
    };
    let Some(page) = page.filter(|page| (1..=100_000).contains(page)) else {
        return no_store(plain_error(
            400,
            json!({"status": "error", "message": "Invalid page"}),
        ));
    };
    match ops_store::deliveries(&app.db, status, page).await {
        Ok(rows) => no_store(json_response(
            StatusCode::OK,
            json!({"status": "success", "data": rows}),
        )),
        Err(error) => {
            internal("private chat diagnostics", &error);
            no_store(plain_error(
                503,
                json!({"status": "error", "message": "Deliveries unavailable"}),
            ))
        }
    }
}

pub async fn chat_requeue(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = internal_auth(&app, &headers) {
        return response;
    }
    let Some(id) = non_nil(&id) else {
        return plain_error(400, json!({"status":"error","message":"Invalid event ID"}));
    };
    match crate::outbox_workers::requeue(&app.writer, id).await {
        Ok(true) => json_response(
            StatusCode::OK,
            json!({"status":"success","data":{"event_id":id}}),
        ),
        _ => plain_error(
            404,
            json!({"status":"error","message":"Failed event not found"}),
        ),
    }
}

fn raw_has(params: &Params, key: &str) -> bool {
    params.contains(key)
}

const DAYS: [&str; 8] = [
    "", "Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu", "Minggu",
];

fn slots_text(slots: &Value) -> String {
    let mut lines = Vec::new();
    for slot in slots.as_array().into_iter().flatten() {
        let day = slot["day_of_week"].as_i64().unwrap_or(0);
        let start = slot["start_time"].as_str().unwrap_or_default();
        let end = slot["end_time"].as_str().unwrap_or_default();
        if !(1..=7).contains(&day) || start.len() < 5 || end.len() < 5 {
            continue;
        }
        lines.push(format!("{} {start}–{end}", DAYS[day as usize]));
    }
    lines.join("\n")
}

enum ChatError {
    Missing,
    NotReady,
    InvoiceMissing,
    Unavailable,
}

impl From<sqlx::Error> for ChatError {
    fn from(error: sqlx::Error) -> Self {
        internal("private chat projection", &error);
        ChatError::Unavailable
    }
}

/// Go `time.Time.Format("02 Jan 2006 15:04:05 WIB (UTC+07:00)")` in UTC+7.
fn wib(at: time::OffsetDateTime) -> String {
    let at = at.to_offset(time::macros::offset!(+7));
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{:02} {} {:04} {:02}:{:02}:{:02} WIB (UTC+07:00)",
        at.day(),
        MONTHS[at.month() as usize - 1],
        at.year(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// Go `url.Parse` checks applied to the invoice checkout URL.
fn checkout_ok(raw: &str) -> bool {
    if raw.len() > 1800 || raw.trim() != raw {
        return false;
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some_and(|host| !host.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && raw[url.scheme().len()..].starts_with("://")
}

async fn projection(app: &App, id: Uuid) -> Result<Value, ChatError> {
    let event = ops_store::chat_event(&app.db, id)
        .await?
        .ok_or(ChatError::Missing)?;
    if ops_store::chat_subject_count(&app.db, &event).await? != 1 {
        return Err(ChatError::Missing);
    }
    let approved = matches!(event.kind.as_str(), "approved" | "recommendation_accepted");
    if approved {
        let (status, version) = ops_store::request_decision(&app.db, event.request)
            .await?
            .ok_or(ChatError::Missing)?;
        if status != "approved" || version != event.version {
            return Err(ChatError::NotReady);
        }
    }
    let mut out = event.json.clone();
    let title = format!(
        "{} — {}",
        out["class_name"].as_str().unwrap_or_default(),
        out["student_first_name"].as_str().unwrap_or_default()
    );
    let body = match event.kind.as_str() {
        "created" => format!(
            "Mengajukan jadwal kelas privat: {title}\n{}",
            slots_text(&out["slots"])
        ),
        "rejected" => {
            let mut body = format!("Permintaan jadwal ditolak: {title}");
            if let Some(reason) = out["reason"]
                .as_str()
                .filter(|reason| !reason.trim().is_empty())
            {
                body.push_str("\nAlasan: ");
                body.push_str(reason);
            }
            if out["recommended_slots"]
                .as_array()
                .is_some_and(|slots| !slots.is_empty())
            {
                body.push_str("\nRekomendasi jadwal:\n");
                body.push_str(&slots_text(&out["recommended_slots"]));
            }
            body
        }
        _ if approved => {
            let (enrollment, status, transaction) = ops_store::request_enrollment(&app.db, &event)
                .await?
                .ok_or(ChatError::Missing)?;
            let transaction = transaction.filter(|id| !id.is_nil());
            let Some(transaction) =
                transaction.filter(|_| status == "pending" || status == "active")
            else {
                return Err(ChatError::NotReady);
            };
            let scope = ops_billing::InvoiceScope {
                transaction_id: transaction,
                enrollment_id: enrollment,
                tenant_id: event.tenant,
                parent_id: event.parent,
                student_id: event.student,
            };
            let invoice = match app.billing.invoice(&scope).await {
                Ok(invoice) => invoice,
                Err(ops_billing::Error::Missing) => return Err(ChatError::InvoiceMissing),
                Err(ops_billing::Error::Unavailable) => return Err(ChatError::Unavailable),
            };
            out["transaction_id"] = json!(invoice.id);
            let lead = if event.kind == "recommendation_accepted" {
                "Parent menerima rekomendasi jadwal: "
            } else {
                "Jadwal kelas privat disetujui: "
            };
            let mut body = format!("{lead}{title}\n{}", slots_text(&out["slots"]));
            match invoice.status.as_str() {
                "pending" => {
                    let Some((expires, encoded)) = invoice.expires_at else {
                        return Err(ChatError::NotReady);
                    };
                    body.push_str("\nBatas pembayaran: ");
                    body.push_str(&wib(expires));
                    if expires <= time::OffsetDateTime::now_utc() {
                        body.push_str("\nBatas pembayaran telah lewat. Hubungi admin untuk langkah berikutnya.");
                    } else {
                        if !checkout_ok(&invoice.checkout_session_url) {
                            return Err(ChatError::NotReady);
                        }
                        body.push_str("\nLink pembayaran: ");
                        body.push_str(&invoice.checkout_session_url);
                        out["invoice_expires_at"] = json!(encoded);
                    }
                }
                "paid" => body.push_str(
                    "\nPembayaran telah diterima. Tidak perlu melakukan pembayaran lagi.",
                ),
                "expired" | "failed" | "cancelled" | "refunded" => {
                    body.push_str(
                        "\nInvoice tidak dapat dibayar. Hubungi admin untuk langkah berikutnya.",
                    );
                }
                _ => return Err(ChatError::NotReady),
            }
            body
        }
        _ => return Err(ChatError::NotReady),
    };
    if body.chars().count() > 8192 {
        return Err(ChatError::NotReady);
    }
    out["body"] = json!(body);
    Ok(out)
}

pub async fn chat_event(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = internal_auth(&app, &headers) {
        return response;
    }
    let Some(id) = non_nil(&id) else {
        return no_store(plain_error(
            400,
            json!({"status": "error", "message": "Invalid event ID"}),
        ));
    };
    let response = match projection(&app, id).await {
        Ok(data) => json_response(StatusCode::OK, json!({"status": "success", "data": data})),
        Err(ChatError::Missing) => plain_error(
            404,
            json!({"status": "error", "message": "Event subject not found"}),
        ),
        Err(error) => {
            let code = match error {
                ChatError::InvoiceMissing => "invoice_missing",
                ChatError::NotReady => "invoice_or_decision_not_ready",
                _ => "event_dependency_unavailable",
            };
            plain_error(
                503,
                json!({"status": "error", "message": "Event or invoice not ready", "code": code}),
            )
        }
    };
    no_store(response)
}

#[derive(Clone, Copy)]
pub enum ContextKind {
    ScheduleRequest,
    Report,
}

/// The KEL-259 read routes, in the Go registration order. Static segments win over
/// `{id}` in axum, matching Gin's `/attendance/by-session` before `/attendance/:id`.
pub fn router() -> Router<App> {
    Router::new()
        .route("/api/v1/students", on(MethodFilter::GET, students))
        .route("/api/v1/students/{id}", on(MethodFilter::GET, student))
        .route("/api/v1/enrollments", on(MethodFilter::GET, enrollments))
        .route(
            "/api/v1/enrollments/{id}",
            on(MethodFilter::GET, enrollment),
        )
        .route(
            "/api/v1/schedule-requests",
            on(MethodFilter::GET, schedule_requests),
        )
        .route(
            "/api/v1/schedule-requests/{id}",
            on(MethodFilter::GET, schedule_request),
        )
        .route("/api/v1/sessions", on(MethodFilter::GET, sessions))
        .route("/api/v1/sessions/{id}", on(MethodFilter::GET, session))
        .route(
            "/api/v1/sessions/{id}/attendees",
            on(MethodFilter::GET, session_attendees),
        )
        .route("/api/v1/attendance", on(MethodFilter::GET, attendance_list))
        .route(
            "/api/v1/attendance/by-session",
            on(MethodFilter::GET, attendance_by_session),
        )
        .route(
            "/api/v1/attendance/{id}",
            on(MethodFilter::GET, attendance_item),
        )
        .route("/api/v1/reports", on(MethodFilter::GET, reports))
        .route("/api/v1/reports/{id}", on(MethodFilter::GET, report))
        .route(
            "/internal/private-request-chat/events/{id}",
            on(MethodFilter::GET, chat_event),
        )
        .route(
            "/internal/private-request-chat/deliveries",
            on(MethodFilter::GET, chat_deliveries),
        )
        .route(
            "/internal/private-request-chat/deliveries/{id}/requeue",
            on(MethodFilter::POST, chat_requeue),
        )
        .route(
            "/internal/chat-context/schedule-requests/{id}",
            on(MethodFilter::GET, chat_context).layer(Extension(ContextKind::ScheduleRequest)),
        )
        .route(
            "/internal/chat-context/reports/{id}",
            on(MethodFilter::GET, chat_context).layer(Extension(ContextKind::Report)),
        )
}

pub async fn chat_context(
    State(app): State<App>,
    Extension(kind): Extension<ContextKind>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = internal_auth(&app, &headers) {
        return response;
    }
    let Some(id) = non_nil(&id) else {
        return err(400, "Invalid context ID format");
    };
    let (found, message) = match kind {
        ContextKind::ScheduleRequest => (
            ops_store::request_context(&app.db, id).await,
            "Schedule request context retrieved successfully",
        ),
        ContextKind::Report => (
            ops_store::report_context(&app.db, id).await,
            "Report context retrieved successfully",
        ),
    };
    // Chat-context reads carry no Cache-Control in the Go service.
    match found {
        Ok(Some(data)) => ok(message, data),
        Ok(None) => err(404, "Chat context not found"),
        Err(error) => {
            internal("Failed to retrieve chat context", &error);
            err(500, "Failed to retrieve chat context")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_uuid_accepts_go_forms_only() {
        let id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        assert!(go_uuid(id).is_some());
        assert!(go_uuid(&format!("urn:uuid:{id}")).is_some());
        assert!(go_uuid(&format!("{{{id}}}")).is_some());
        assert!(go_uuid(&id.replace('-', "")).is_some());
        assert!(go_uuid("not-a-uuid").is_none());
        assert!(go_uuid("").is_none());
        assert!(go_uuid(&format!("{id}x")).is_none());
    }

    #[test]
    fn go_date_validates_calendar() {
        assert_eq!(go_date("2024-02-29"), Some((2024, 2, 29)));
        assert!(go_date("2023-02-29").is_none());
        assert!(go_date("2024-13-01").is_none());
        assert!(go_date("2024-1-01").is_none());
    }

    #[test]
    fn go_atoi_matches_strconv() {
        assert_eq!(go_atoi("+5"), Some(5));
        assert_eq!(go_atoi("-1"), Some(-1));
        assert_eq!(go_atoi(" 1"), None);
        assert_eq!(go_atoi("1.0"), None);
        assert_eq!(go_atoi(""), None);
    }

    #[test]
    fn slot_text_skips_invalid_slots() {
        let slots = json!([{"day_of_week": 1, "start_time": "16:00", "end_time": "17:30"},
            {"day_of_week": 9, "start_time": "16:00", "end_time": "17:30"},
            {"day_of_week": 5, "start_time": "07:00", "end_time": "08:00"}]);
        assert_eq!(slots_text(&slots), "Senin 16:00–17:30\nJumat 07:00–08:00");
    }

    #[test]
    fn wib_formats_like_go() {
        let at = time::macros::datetime!(2099-01-01 16:59:59 UTC);
        assert_eq!(wib(at), "01 Jan 2099 23:59:59 WIB (UTC+07:00)");
    }

    #[test]
    fn checkout_requires_http_host_without_userinfo() {
        assert!(checkout_ok("https://pay.example.test/1108?ref=y2"));
        assert!(!checkout_ok("https://user@pay.example.test/x"));
        assert!(!checkout_ok("ftp://pay.example.test/x"));
        assert!(!checkout_ok(" https://pay.example.test/x"));
    }

    const CREDENTIAL: &str = "test-internal-credential";

    /// An app whose database and Identity are never reachable: every case below must be
    /// decided before either dependency is touched (Go middleware order).
    fn app() -> App {
        let db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://fixture:x@127.0.0.1:1/none")
            .unwrap();
        let channel = crate::rpc::lazy_channel("127.0.0.1:1").unwrap();
        let rpc =
            || crate::rpc::TenantRpc::new(channel.clone(), std::time::Duration::from_millis(200));
        App {
            writer: db.clone(),
            db,
            tenant_status: rpc(),
            identity: channel.clone(),
            permissions: rpc(),
            policy: rpc(),
            tenants: rpc(),
            jwt: std::sync::Arc::from("s"),
            jwt_previous: None,
            snapshot_ttl: std::time::Duration::from_secs(1),
            policy_ttl: std::time::Duration::from_secs(1),
            ready_timeout: std::time::Duration::from_secs(1),
            gate: Default::default(),
            internal_credential: std::sync::Arc::from(CREDENTIAL),
            internal_credential_previous: None,
            billing: ops_billing::Billing::new("http://127.0.0.1:1", CREDENTIAL),
        }
    }

    async fn get(path: &str, credential: Option<&str>) -> (StatusCode, Option<String>, Value) {
        request(axum::http::Method::GET, path, credential).await
    }

    async fn request(
        method: axum::http::Method,
        path: &str,
        credential: Option<&str>,
    ) -> (StatusCode, Option<String>, Value) {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let mut request = axum::http::Request::builder().method(method).uri(path);
        if let Some(credential) = credential {
            request = request.header("X-Internal-Service-Credential", credential);
        }
        let response = crate::routes::router(app())
            .oneshot(request.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let cache = response
            .headers()
            .get(CACHE_CONTROL)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = response.into_body().collect().await.unwrap().to_bytes();
        // Unmatched routes answer Gin's plain-text 404, kept as a JSON string here.
        let body = serde_json::from_slice(&body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()));
        (status, cache, body)
    }

    const INTERNAL: [&str; 4] = [
        "/internal/private-request-chat/events/6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        "/internal/private-request-chat/deliveries",
        "/internal/chat-context/schedule-requests/6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        "/internal/chat-context/reports/6ba7b810-9dad-11d1-80b4-00c04fd430c8",
    ];

    #[tokio::test]
    async fn read_listener_is_live_but_exposes_no_out_of_scope_writes() {
        let (status, _, body) = get("/health", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "healthy");

        // Enrollment and internal outbox writes are mounted; unrelated routes remain absent.
        use axum::http::Method;
        let (status, _, _) = request(
            Method::POST,
            "/api/v1/schedule-requests/6ba7b810-9dad-11d1-80b4-00c04fd430c8/approve",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        for (method, path) in [
            (Method::POST, "/api/v1/enrollments"),
            (Method::POST, INTERNAL[1]),
        ] {
            let (status, _, body) = request(method, path, Some(CREDENTIAL)).await;
            assert_eq!(
                (status, body),
                (StatusCode::NOT_FOUND, json!("404 page not found")),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn internal_auth_accepts_previous_credential_during_rotation() {
        let mut fixture = app();
        fixture.internal_credential_previous = Some(std::sync::Arc::from("old-internal-cred"));
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-internal-service-credential",
            HeaderValue::from_static("old-internal-cred"),
        );
        assert!(internal_auth(&fixture, &headers).is_none());
        headers.insert(
            "x-internal-service-credential",
            HeaderValue::from_static("bad-internal-cred"),
        );
        assert!(internal_auth(&fixture, &headers).is_some());
    }

    #[tokio::test]
    async fn requeue_requires_internal_credential_and_valid_non_nil_id() {
        use axum::http::Method;
        for id in ["invalid", "00000000-0000-0000-0000-000000000000"] {
            let path = format!("/internal/private-request-chat/deliveries/{id}/requeue");
            for credential in [None, Some("wrong")] {
                assert_eq!(
                    request(Method::POST, &path, credential).await.0,
                    StatusCode::UNAUTHORIZED
                );
            }
            let (status, _, body) = request(Method::POST, &path, Some(CREDENTIAL)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body, json!({"status":"error","message":"Invalid event ID"}));
        }
        let path = "/internal/private-request-chat/deliveries/6ba7b810-9dad-11d1-80b4-00c04fd430c8/requeue";
        let (status, _, body) = request(Method::POST, path, Some(CREDENTIAL)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            body,
            json!({"status":"error","message":"Failed event not found"})
        );
    }

    #[tokio::test]
    async fn catalog_reads_hide_data_when_policy_is_unavailable() {
        for (path, message) in [
            (
                "/api/v1/catalog/classes",
                "Public catalog policy unavailable",
            ),
            (
                "/api/v1/catalog/classes/6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                "Public catalog policy unavailable",
            ),
            (
                "/api/v1/catalog/classes/6ba7b810-9dad-11d1-80b4-00c04fd430c8/reviews",
                "Class not available",
            ),
        ] {
            let (status, _, body) = get(path, None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(
                body,
                json!({"status": "error", "message": message, "data": null})
            );
        }
    }

    #[tokio::test]
    async fn internal_routes_reject_missing_and_wrong_credentials() {
        for path in INTERNAL {
            for credential in [None, Some("wrong"), Some("")] {
                let (status, cache, body) = get(path, credential).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} {credential:?}");
                assert_eq!(
                    cache, None,
                    "{path}: the credential guard runs before the handler header"
                );
                assert_eq!(
                    body,
                    json!({"status": "error", "message": "Invalid internal service credential", "data": null})
                );
            }
        }
    }

    #[tokio::test]
    async fn internal_id_and_query_validation_precede_the_database() {
        let (status, cache, body) = get(
            "/internal/private-request-chat/events/00000000-0000-0000-0000-000000000000",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!(
            (status, cache.as_deref()),
            (StatusCode::BAD_REQUEST, Some("no-store"))
        );
        assert_eq!(
            body,
            json!({"status": "error", "message": "Invalid event ID"})
        );
        let (status, cache, body) = get(
            "/internal/private-request-chat/deliveries?page=0",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!(
            (status, cache.as_deref()),
            (StatusCode::BAD_REQUEST, Some("no-store"))
        );
        assert_eq!(body, json!({"status": "error", "message": "Invalid page"}));
        let (status, _, body) = get(
            "/internal/private-request-chat/deliveries?page=",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!(
            (status, body["message"].as_str()),
            (StatusCode::BAD_REQUEST, Some("Invalid page"))
        );
        let (status, _, body) = get(
            "/internal/private-request-chat/deliveries?status=done",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!(
            (status, body["message"].as_str()),
            (StatusCode::BAD_REQUEST, Some("Invalid delivery status"))
        );
        let (status, cache, body) = get(
            "/internal/chat-context/reports/not-a-uuid",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!((status, cache), (StatusCode::BAD_REQUEST, None));
        assert_eq!(
            body,
            json!({"status": "error", "message": "Invalid context ID format", "data": null})
        );
    }

    #[tokio::test]
    async fn database_outage_maps_to_go_error_envelopes() {
        let (status, cache, body) = get(
            "/internal/private-request-chat/deliveries",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!(
            (status, cache.as_deref()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("no-store"))
        );
        assert_eq!(
            body,
            json!({"status": "error", "message": "Deliveries unavailable"})
        );
        let (status, cache, body) = get(INTERNAL[3], Some(CREDENTIAL)).await;
        assert_eq!((status, cache), (StatusCode::INTERNAL_SERVER_ERROR, None));
        assert_eq!(
            body,
            json!({"status": "error", "message": "Failed to retrieve chat context", "data": null})
        );
    }

    #[tokio::test]
    async fn public_reads_require_a_bearer_token_and_have_no_internal_alias() {
        for path in [
            "/api/v1/students",
            "/api/v1/enrollments/x",
            "/api/v1/schedule-requests",
            "/api/v1/sessions/x/attendees",
            "/api/v1/attendance/by-session",
            "/api/v1/reports",
        ] {
            let (status, _, body) = get(path, Some(CREDENTIAL)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(body["message"], "Invalid Authorization header");
        }
        let (status, _, body) = get(
            "/api/v1/internal/private-request-chat/deliveries",
            Some(CREDENTIAL),
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::NOT_FOUND, json!("404 page not found"))
        );
    }
}
