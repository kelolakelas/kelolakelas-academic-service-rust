//! KEL-262 write surface, part 1: category, class (create/update/publication/delete) and
//! student mutations ported from Go b5b197a. Every handler keeps the Go order:
//! authentication, route permission middleware, tenant/user context, path id, JSON bind
//! and validation, then the use case. SQL never contains literals: every value is bound
//! (the Y4 statement classifier rejects quoted text).

use axum::{
    Extension,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Row, Transaction, postgres::PgRow};
use time::{Date, OffsetDateTime, PrimitiveDateTime, UtcOffset, macros::format_description};
use uuid::Uuid;

use crate::{
    gojson::{self, BindError, Decoder, Obj, Violations, go_date, go_stamp, runes},
    http::{Actor, RequestId, error_response, json_response},
    ops_routes::{Guard, go_uuid, guard, internal, non_nil, permission, tenant_context, user},
    routes::App,
};

pub const ACTIVE: &str = "active";

pub fn fail(code: u16, message: &str) -> Response {
    error_response(
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        message,
    )
}

pub fn success(code: u16, message: &str, data: Value) -> Response {
    json_response(
        StatusCode::from_u16(code).unwrap_or(StatusCode::OK),
        json!({"status": "success", "message": message, "data": data}),
    )
}

pub fn bad_bind(error: BindError) -> Response {
    fail(400, &error.0)
}

/// Authentication + route permission middleware + `tenantIDFromContext`.
pub async fn tenant_guard(
    app: &App,
    headers: &HeaderMap,
    request: &RequestId,
    name: &'static str,
) -> Result<(Actor, Uuid), Response> {
    let actor = guard(app, headers, request, Guard::Require(name)).await?;
    let tenant = tenant_context(&actor)?;
    Ok((actor, tenant))
}

/// `middleware.AuthorizePermission` for an extra permission inside a bound aggregate.
pub async fn authorize(
    app: &App,
    actor: &Actor,
    request: &RequestId,
    name: &'static str,
) -> Option<Response> {
    permission(app, actor, request, Guard::Require(name)).await
}

pub fn opt_text(value: Option<&str>) -> Value {
    value.map_or(Value::Null, |v| Value::String(v.to_string()))
}

/// A `*json.RawMessage` already compacted; parsed back so it nests in the envelope.
pub fn raw_json(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or(Value::Null)
}

pub fn insert_description(map: &mut Map<String, Value>, description: Option<&str>) {
    if let Some(raw) = description {
        map.insert("description".into(), raw_json(&gojson::compact(raw)));
    }
}

fn tx_error(operation: &str, error: sqlx::Error) -> Failure {
    internal(operation, &error);
    Failure::Internal
}

/// A use-case error: either a mapped domain error or an internal failure.
pub enum Failure {
    Domain(u16, &'static str),
    Internal,
}

impl From<sqlx::Error> for Failure {
    fn from(error: sqlx::Error) -> Self {
        internal("academic write", &error);
        Failure::Internal
    }
}

// ---------------------------------------------------------------- categories

pub fn category_dto(
    id: Uuid,
    tenant: Uuid,
    name: &str,
    description: Option<&str>,
    created: PrimitiveDateTime,
) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), json!(id));
    map.insert("tenant_id".into(), json!(tenant));
    map.insert("name".into(), json!(name));
    insert_description(&mut map, description);
    map.insert("created_at".into(), json!(go_stamp(created)));
    Value::Object(map)
}

pub struct CategoryReq {
    pub name: String,
    pub description: Option<String>,
}

/// Fields of a `CreateCategoryRequest` object (decode phase only).
pub fn category_fields(d: &mut Decoder, obj: &Obj) -> CategoryReq {
    CategoryReq {
        name: obj.string(d, "name").unwrap_or_default(),
        description: obj.raw("description"),
    }
}

/// `binding:"required,max=255"` on `CreateCategoryRequest.Name`.
pub fn validate_category(v: &mut Violations, key: &str, req: &CategoryReq) {
    if req.name.is_empty() {
        v.add(&format!("{key}.Name"), "Name", "required");
    } else if runes(&req.name) > 255 {
        v.add(&format!("{key}.Name"), "Name", "max");
    }
}

pub async fn tenant_active(app: &App, tenant: Uuid) -> bool {
    matches!(
        app.tenant_status
            .validate_tenant_status(&tenant.to_string(), None)
            .await,
        Ok(true)
    )
}

pub async fn create_category(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "category:create").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let req = match bind_category(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if !tenant_active(&app, tenant).await {
        return fail(403, "Tenant is inactive or not found");
    }
    let id = Uuid::new_v4();
    let row = sqlx::query(
        "INSERT INTO categories (id, tenant_id, name, description, created_at, updated_at) \
         VALUES ($1, $2, $3, $4::jsonb, now(), now()) RETURNING created_at",
    )
    .bind(id)
    .bind(tenant)
    .bind(&req.name)
    .bind(req.description.as_deref())
    .fetch_one(&app.writer)
    .await;
    match row {
        Ok(row) => success(
            201,
            "Category created successfully",
            category_dto(
                id,
                tenant,
                &req.name,
                req.description.as_deref(),
                row.get(0),
            ),
        ),
        Err(error) => {
            internal("create category", &error);
            fail(500, "Failed to create category")
        }
    }
}

fn bind_category(body: &[u8]) -> Result<CategoryReq, BindError> {
    let obj = gojson::decode_body(
        body,
        "CreateCategoryRequest",
        "domain.CreateCategoryRequest",
    )?;
    let mut d = Decoder::new();
    let req = match &obj {
        Some(obj) => category_fields(&mut d, obj),
        None => CategoryReq {
            name: String::new(),
            description: None,
        },
    };
    d.finish()?;
    let mut v = Violations::default();
    validate_category(&mut v, "CreateCategoryRequest", &req);
    v.finish()?;
    Ok(req)
}

struct CategoryRow {
    tenant: Uuid,
    name: String,
    description: Option<String>,
    created: PrimitiveDateTime,
}

async fn category_row(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<Option<CategoryRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT tenant_id, name, description::text AS description, created_at FROM categories \
         WHERE id = $1 AND deleted_at IS NULL ORDER BY id LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| CategoryRow {
        tenant: row.get(0),
        name: row.get(1),
        description: row.get(2),
        created: row.get(3),
    }))
}

pub async fn update_category(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "category:update").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid category ID format");
    };
    let (name, description) = match bind_category_update(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    let result: Result<Value, Failure> = async {
        let mut tx = app.writer.begin().await?;
        let Some(mut row) = category_row(&mut tx, id).await? else {
            return Err(Failure::Domain(404, "category not found"));
        };
        if row.tenant != tenant {
            return Err(Failure::Domain(403, "category access forbidden"));
        }
        if let Some(name) = name {
            if name.trim().is_empty() {
                return Err(Failure::Domain(422, "category name is required"));
            }
            row.name = name;
        }
        if description.is_some() {
            row.description = description;
        }
        let updated = sqlx::query(
            "UPDATE categories SET name = $1, description = $2::jsonb, updated_at = now() \
             WHERE id = $3 AND tenant_id = $4 AND deleted_at IS NULL",
        )
        .bind(&row.name)
        .bind(row.description.as_deref())
        .bind(id)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(Failure::Domain(404, "category not found"));
        }
        tx.commit().await?;
        Ok(category_dto(
            id,
            tenant,
            &row.name,
            row.description.as_deref(),
            row.created,
        ))
    }
    .await;
    match result {
        Ok(data) => success(200, "Category updated successfully", data),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to update category"),
    }
}

fn bind_category_update(body: &[u8]) -> Result<(Option<String>, Option<String>), BindError> {
    let obj = gojson::decode_body(
        body,
        "UpdateCategoryRequest",
        "domain.UpdateCategoryRequest",
    )?;
    let mut d = Decoder::new();
    let (name, description) = match &obj {
        Some(obj) => (obj.string(&mut d, "name"), obj.raw("description")),
        None => (None, None),
    };
    d.finish()?;
    let mut v = Violations::default();
    if let Some(name) = &name
        && !name.is_empty()
        && runes(name) > 255
    {
        v.add("UpdateCategoryRequest.Name", "Name", "max");
    }
    v.finish()?;
    Ok((name, description))
}

pub async fn delete_category(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "category:delete").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid category ID format");
    };
    let result: Result<(), Failure> = async {
        let mut tx = app.writer.begin().await?;
        let Some(row) = category_row(&mut tx, id).await? else {
            return Err(Failure::Domain(404, "category not found"));
        };
        if row.tenant != tenant {
            return Err(Failure::Domain(403, "category access forbidden"));
        }
        let classes: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM classes WHERE category_id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if classes > 0 {
            return Err(Failure::Domain(409, "category has active classes"));
        }
        sqlx::query(
            "UPDATE categories SET deleted_at = now() WHERE id = $1 AND tenant_id = $2 \
             AND deleted_at IS NULL",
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
        Ok(()) => success(200, "Category deleted successfully", Value::Null),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to delete category"),
    }
}

// ---------------------------------------------------------------- classes

pub const INVALID_SLOT_LIMIT: &str = "private_slot_limit must be a positive PostgreSQL integer and is only allowed for private classes";

/// `domain.ValidatePrivateSlotLimit`.
pub fn slot_limit_ok(class_type: &str, limit: Option<i64>) -> bool {
    match limit {
        Some(limit) => class_type == "private" && (1..=2_147_483_647).contains(&limit),
        None => true,
    }
}

/// `domain.NewPrivateSlotLimit`.
pub fn new_slot_limit(class_type: &str, limit: Option<i64>) -> Option<i64> {
    if class_type == "private" && limit.is_none() {
        Some(1)
    } else {
        limit
    }
}

/// A persisted class as the Go handlers read it (with its teacher assignments).
#[derive(Clone)]
pub struct ClassRow {
    pub id: Uuid,
    pub tenant: Uuid,
    pub category: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub class_type: String,
    pub price: i64,
    pub private_slot_limit: Option<i64>,
    pub is_published: bool,
    pub enrollment_status: String,
    pub created: PrimitiveDateTime,
    pub updated: PrimitiveDateTime,
    pub teachers: Vec<Uuid>,
}

pub fn class_from_row(row: &PgRow) -> ClassRow {
    ClassRow {
        id: row.get("id"),
        tenant: row.get("tenant_id"),
        category: row.get("category_id"),
        name: row.get("name"),
        description: row.get("description"),
        class_type: row.get("type"),
        price: row.get("price"),
        private_slot_limit: row
            .get::<Option<i32>, _>("private_slot_limit")
            .map(i64::from),
        is_published: row.get("is_published"),
        enrollment_status: row.get("enrollment_status"),
        created: row.get("created_at"),
        updated: row.get("updated_at"),
        teachers: Vec::new(),
    }
}

pub async fn class_teachers(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT teacher_id FROM class_teachers WHERE class_id = $1")
        .bind(id)
        .fetch_all(&mut **tx)
        .await
}

/// `classRepository.GetByID[ForUpdate]` (soft-delete scoped, teachers preloaded).
pub async fn class_row(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    lock: bool,
) -> Result<Option<ClassRow>, sqlx::Error> {
    const PLAIN: &str = "SELECT id, tenant_id, category_id, name, description::text AS description, \
         type, price, private_slot_limit, is_published, enrollment_status, created_at, updated_at \
         FROM classes WHERE id = $1 AND deleted_at IS NULL ORDER BY id LIMIT 1";
    const LOCKED: &str = "SELECT id, tenant_id, category_id, name, description::text AS description, \
         type, price, private_slot_limit, is_published, enrollment_status, created_at, updated_at \
         FROM classes WHERE id = $1 AND deleted_at IS NULL ORDER BY id LIMIT 1 FOR UPDATE";
    let sql = if lock { LOCKED } else { PLAIN };
    let Some(row) = sqlx::query(sql).bind(id).fetch_optional(&mut **tx).await? else {
        return Ok(None);
    };
    let mut class = class_from_row(&row);
    class.teachers = class_teachers(tx, id).await?;
    Ok(Some(class))
}

/// `classResponseFrom` (`teacher_ids` omitted when empty).
pub fn class_response(class: &ClassRow, teachers: bool) -> Value {
    let mut map = Map::new();
    map.insert("private_slot_limit".into(), json!(class.private_slot_limit));
    if teachers && !class.teachers.is_empty() {
        map.insert("teacher_ids".into(), json!(class.teachers));
    }
    map.insert("id".into(), json!(class.id));
    map.insert("tenant_id".into(), json!(class.tenant));
    map.insert("category_id".into(), json!(class.category));
    map.insert("name".into(), json!(class.name));
    insert_description(&mut map, class.description.as_deref());
    map.insert("type".into(), json!(class.class_type));
    map.insert("price".into(), json!(class.price));
    map.insert("created_at".into(), json!(go_stamp(class.created)));
    map.insert("is_published".into(), json!(class.is_published));
    map.insert("enrollment_status".into(), json!(class.enrollment_status));
    Value::Object(map)
}

/// The persisted `domain.Class` JSON (wizard/schedule responses).
pub fn class_entity(class: &ClassRow) -> Value {
    let mut map = Map::new();
    map.insert("private_slot_limit".into(), json!(class.private_slot_limit));
    map.insert("id".into(), json!(class.id));
    map.insert("tenant_id".into(), json!(class.tenant));
    map.insert("category_id".into(), json!(class.category));
    map.insert("name".into(), json!(class.name));
    insert_description(&mut map, class.description.as_deref());
    map.insert("type".into(), json!(class.class_type));
    map.insert("price".into(), json!(class.price));
    map.insert("is_published".into(), json!(class.is_published));
    map.insert("enrollment_status".into(), json!(class.enrollment_status));
    map.insert("created_at".into(), json!(go_stamp(class.created)));
    map.insert("updated_at".into(), json!(go_stamp(class.updated)));
    map.insert("deleted_at".into(), Value::Null);
    Value::Object(map)
}

fn enrollment_status_ok(value: &str) -> bool {
    matches!(value, "open" | "closed" | "full" | "archived")
}

pub struct ClassPayload {
    pub private_slot_limit: Option<i64>,
    pub name: String,
    pub description: Option<String>,
    pub class_type: String,
    pub price: i64,
    pub is_published: bool,
    pub enrollment_status: String,
}

/// Shared fields of `CreateClassRequest` / `CreateClassPayload`.
pub fn class_payload(d: &mut Decoder, obj: Option<&Obj>) -> ClassPayload {
    let Some(obj) = obj else {
        return ClassPayload {
            private_slot_limit: None,
            name: String::new(),
            description: None,
            class_type: String::new(),
            price: 0,
            is_published: false,
            enrollment_status: String::new(),
        };
    };
    ClassPayload {
        private_slot_limit: obj.int(d, "private_slot_limit", "int", i64::MIN, i64::MAX),
        name: obj.string(d, "name").unwrap_or_default(),
        description: obj.raw("description"),
        class_type: obj.string(d, "type").unwrap_or_default(),
        price: obj
            .int(d, "price", "int64", i64::MIN, i64::MAX)
            .unwrap_or(0),
        is_published: obj.boolean(d, "is_published").unwrap_or(false),
        enrollment_status: obj.string(d, "enrollment_status").unwrap_or_default(),
    }
}

/// Validator tags shared by the class payloads; `price_required` differs between them.
pub fn validate_class_payload(
    v: &mut Violations,
    key: &str,
    p: &ClassPayload,
    price_required: bool,
) {
    if p.name.is_empty() {
        v.add(&format!("{key}.Name"), "Name", "required");
    } else if runes(&p.name) > 255 {
        v.add(&format!("{key}.Name"), "Name", "max");
    }
    if p.class_type.is_empty() {
        v.add(&format!("{key}.Type"), "Type", "required");
    } else if !matches!(p.class_type.as_str(), "private" | "group") {
        v.add(&format!("{key}.Type"), "Type", "oneof");
    }
    if price_required && p.price == 0 {
        v.add(&format!("{key}.Price"), "Price", "required");
    } else if p.price < 0 {
        v.add(&format!("{key}.Price"), "Price", "min");
    }
    if !p.enrollment_status.is_empty() && !enrollment_status_ok(&p.enrollment_status) {
        v.add(
            &format!("{key}.EnrollmentStatus"),
            "EnrollmentStatus",
            "oneof",
        );
    }
}

pub async fn insert_class(
    tx: &mut Transaction<'_, Postgres>,
    class: &ClassRow,
) -> Result<(PrimitiveDateTime, PrimitiveDateTime), sqlx::Error> {
    let row = sqlx::query(
        "INSERT INTO classes (id, tenant_id, category_id, name, description, type, price, \
         capacity, is_published, enrollment_status, private_slot_limit, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, NULL, $8, $9, $10, now(), now()) \
         RETURNING created_at, updated_at",
    )
    .bind(class.id)
    .bind(class.tenant)
    .bind(class.category)
    .bind(&class.name)
    .bind(class.description.as_deref())
    .bind(&class.class_type)
    .bind(class.price)
    .bind(class.is_published)
    .bind(&class.enrollment_status)
    .bind(class.private_slot_limit.map(|v| v as i32))
    .fetch_one(&mut **tx)
    .await?;
    Ok((row.get(0), row.get(1)))
}

pub fn epoch() -> PrimitiveDateTime {
    PrimitiveDateTime::new(Date::MIN, time::Time::MIDNIGHT)
}

pub async fn create_class(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "class:create").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let (category, payload) = match bind_create_class(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if !slot_limit_ok(&payload.class_type, payload.private_slot_limit) {
        return fail(400, INVALID_SLOT_LIMIT);
    }
    if !tenant_active(&app, tenant).await {
        return fail(403, "Tenant is inactive or not found");
    }
    let result: Result<ClassRow, sqlx::Error> = async {
        let mut tx = app.writer.begin().await?;
        let owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT tenant_id FROM categories WHERE id = $1 AND deleted_at IS NULL \
             ORDER BY id LIMIT 1",
        )
        .bind(category)
        .fetch_optional(&mut *tx)
        .await?;
        if owner != Some(tenant) {
            return Err(sqlx::Error::RowNotFound);
        }
        let mut class = ClassRow {
            id: Uuid::new_v4(),
            tenant,
            category,
            name: payload.name,
            description: payload.description,
            private_slot_limit: new_slot_limit(&payload.class_type, payload.private_slot_limit),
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
        tx.commit().await?;
        Ok(class)
    }
    .await;
    match result {
        Ok(class) => success(
            201,
            "Class created successfully",
            class_response(&class, false),
        ),
        Err(error) => {
            internal("create class", &error);
            fail(500, "Failed to create class")
        }
    }
}

fn bind_create_class(body: &[u8]) -> Result<(Uuid, ClassPayload), BindError> {
    let obj = gojson::decode_body(body, "CreateClassRequest", "domain.CreateClassRequest")?;
    let mut d = Decoder::new();
    let category = obj
        .as_ref()
        .and_then(|obj| obj.uuid(&mut d, "category_id"))
        .unwrap_or_else(Uuid::nil);
    let payload = class_payload(&mut d, obj.as_ref());
    d.finish()?;
    let mut v = Violations::default();
    if category.is_nil() {
        v.add("CreateClassRequest.CategoryID", "CategoryID", "required");
    }
    validate_class_payload(&mut v, "CreateClassRequest", &payload, true);
    v.finish()?;
    Ok((category, payload))
}

#[derive(Default)]
struct ClassUpdate {
    private_slot_limit: Option<i64>,
    teacher_ids: Option<Vec<Uuid>>,
    category: Option<CategoryReq>,
    is_published: Option<bool>,
    enrollment_status: Option<String>,
    category_id: Option<Uuid>,
    name: Option<String>,
    description: Option<String>,
    class_type: Option<String>,
    price: Option<i64>,
}

fn bind_update_class(body: &[u8]) -> Result<ClassUpdate, BindError> {
    let obj = gojson::decode_body(body, "UpdateClassRequest", "domain.UpdateClassRequest")?;
    let mut d = Decoder::new();
    let mut req = ClassUpdate::default();
    if let Some(obj) = &obj {
        req.private_slot_limit = obj.int(&mut d, "private_slot_limit", "int", i64::MIN, i64::MAX);
        if let Some(items) = obj.array(&mut d, "teacher_ids", "[]uuid.UUID") {
            let mut ids = Vec::with_capacity(items.len());
            for item in &items {
                let id = gojson::uuid_value(&mut d, item, || {
                    "json: cannot unmarshal into Go struct field UpdateClassRequest.teacher_ids of type uuid.UUID".into()
                });
                ids.push(id.unwrap_or_else(Uuid::nil));
            }
            req.teacher_ids = Some(ids);
        }
        if let Some(category) = obj.object(
            &mut d,
            "category",
            "UpdateClassRequest.category",
            "domain.CreateCategoryRequest",
        ) {
            req.category = Some(category_fields(&mut d, &category));
        }
        req.is_published = obj.boolean(&mut d, "is_published");
        req.enrollment_status = obj.string(&mut d, "enrollment_status");
        req.category_id = obj.uuid(&mut d, "category_id");
        req.name = obj.string(&mut d, "name");
        req.description = obj.raw("description");
        req.class_type = obj.string(&mut d, "type");
        req.price = obj.int(&mut d, "price", "int64", i64::MIN, i64::MAX);
    }
    d.finish()?;
    let mut v = Violations::default();
    if let Some(category) = &req.category {
        validate_category(&mut v, "UpdateClassRequest.Category", category);
    }
    if let Some(status) = req.enrollment_status.as_deref().filter(|s| !s.is_empty())
        && !enrollment_status_ok(status)
    {
        v.add(
            "UpdateClassRequest.EnrollmentStatus",
            "EnrollmentStatus",
            "oneof",
        );
    }
    if let Some(name) = req.name.as_deref().filter(|s| !s.is_empty())
        && runes(name) > 255
    {
        v.add("UpdateClassRequest.Name", "Name", "max");
    }
    if let Some(kind) = req.class_type.as_deref().filter(|s| !s.is_empty())
        && !matches!(kind, "private" | "group")
    {
        v.add("UpdateClassRequest.Type", "Type", "oneof");
    }
    if req.price.is_some_and(|p| p < 0) {
        v.add("UpdateClassRequest.Price", "Price", "min");
    }
    v.finish()?;
    Ok(req)
}

pub const TUTOR_NOT_ELIGIBLE: &str = "substitute tutor must be an active member of this tenant";
pub const TUTOR_UNAVAILABLE: &str = "substitute tutor membership could not be verified";

pub async fn update_class(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> Response {
    let (actor, tenant) = match tenant_guard(&app, &headers, &request, "class:update").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid class ID format");
    };
    let req = match bind_update_class(&body) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if req.category.is_some()
        && let Some(response) = authorize(&app, &actor, &request, "category:create").await
    {
        return response;
    }
    match apply_class_update(&app, tenant, id, req).await {
        Ok(class) => success(
            200,
            "Class updated successfully",
            class_response(&class, true),
        ),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to update class"),
    }
}

async fn apply_class_update(
    app: &App,
    tenant: Uuid,
    id: Uuid,
    req: ClassUpdate,
) -> Result<ClassRow, Failure> {
    // Validate teacher eligibility concurrently outside the write transaction
    // so the class FOR UPDATE lock is never held across Identity gRPC calls.
    if let Some(teachers) = &req.teacher_ids {
        let mut probe = app.writer.begin().await?;
        let exists = class_row(&mut probe, id, false).await?;
        probe.rollback().await?;
        let Some(class) = exists else {
            return Err(Failure::Domain(404, "class not found"));
        };
        if class.tenant != tenant {
            return Err(Failure::Domain(404, "class not found"));
        }
        if req
            .class_type
            .as_ref()
            .is_some_and(|t| *t != class.class_type)
        {
            return Err(Failure::Domain(422, "class type cannot be changed"));
        }
        if !slot_limit_ok(&class.class_type, req.private_slot_limit) {
            return Err(Failure::Domain(422, INVALID_SLOT_LIMIT));
        }
        if teachers.is_empty() {
            return Err(Failure::Domain(400, TUTOR_NOT_ELIGIBLE));
        }
        let mut seen = std::collections::HashSet::new();
        for teacher in teachers {
            if teacher.is_nil() || !seen.insert(*teacher) {
                return Err(Failure::Domain(400, TUTOR_NOT_ELIGIBLE));
            }
        }
        match crate::schedule_writes::check_members(app, tenant, teachers).await {
            Ok(()) => {}
            Err(crate::schedule_writes::MemberErr::Unavailable) => {
                return Err(Failure::Domain(503, TUTOR_UNAVAILABLE));
            }
            Err(crate::schedule_writes::MemberErr::NotEligible) => {
                return Err(Failure::Domain(400, TUTOR_NOT_ELIGIBLE));
            }
        }
    }
    let mut tx = app.writer.begin().await?;
    let Some(mut class) = class_row(&mut tx, id, true).await? else {
        return Err(Failure::Domain(404, "class not found"));
    };
    if class.tenant != tenant {
        return Err(Failure::Domain(404, "class not found"));
    }
    if req
        .class_type
        .as_ref()
        .is_some_and(|t| *t != class.class_type)
    {
        return Err(Failure::Domain(422, "class type cannot be changed"));
    }
    if !slot_limit_ok(&class.class_type, req.private_slot_limit) {
        return Err(Failure::Domain(422, INVALID_SLOT_LIMIT));
    }
    if req.private_slot_limit.is_some() {
        class.private_slot_limit = req.private_slot_limit;
    }
    if req.category.is_some() && req.category_id.is_some() {
        return Err(Failure::Domain(422, "category name is required"));
    }
    if let Some(category) = &req.category {
        if category.name.trim().is_empty() || runes(&category.name) > 255 {
            return Err(Failure::Domain(422, "category name is required"));
        }
        let category_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO categories (id, tenant_id, name, description, created_at, updated_at) \
             VALUES ($1, $2, $3, $4::jsonb, now(), now())",
        )
        .bind(category_id)
        .bind(tenant)
        .bind(&category.name)
        .bind(category.description.as_deref())
        .execute(&mut *tx)
        .await?;
        class.category = category_id;
    }
    if let Some(published) = req.is_published {
        class.is_published = published;
    }
    if let Some(status) = req.enrollment_status {
        if !enrollment_status_ok(&status) {
            return Err(Failure::Domain(422, "class is not enrollable"));
        }
        class.enrollment_status = status;
    }
    if let Some(category_id) = req.category_id.filter(|c| *c != class.category) {
        let owner: Option<Uuid> = sqlx::query_scalar(
            "SELECT tenant_id FROM categories WHERE id = $1 AND deleted_at IS NULL \
             ORDER BY id LIMIT 1",
        )
        .bind(category_id)
        .fetch_optional(&mut *tx)
        .await?;
        match owner {
            None => return Err(Failure::Domain(422, "category not found")),
            Some(owner) if owner != tenant => {
                return Err(Failure::Domain(422, "category access forbidden"));
            }
            Some(_) => class.category = category_id,
        }
    }
    if let Some(name) = req.name {
        if name.trim().is_empty() {
            return Err(Failure::Domain(422, "class name is required"));
        }
        class.name = name;
    }
    if req.description.is_some() {
        class.description = req.description;
    }
    if let Some(price) = req.price {
        if price < 0 {
            return Err(Failure::Domain(422, "class price must not be negative"));
        }
        class.price = price;
    }
    if let Some(teachers) = req.teacher_ids {
        sqlx::query(
            "DELETE FROM class_teachers WHERE class_id = $1 AND EXISTS (SELECT 1 FROM classes \
             WHERE id = $2 AND tenant_id = $3 AND deleted_at IS NULL)",
        )
        .bind(id)
        .bind(id)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        for teacher in &teachers {
            sqlx::query("INSERT INTO class_teachers (class_id, teacher_id) VALUES ($1, $2)")
                .bind(id)
                .bind(teacher)
                .execute(&mut *tx)
                .await?;
        }
        class.teachers = teachers;
    }
    let updated = sqlx::query(
        "UPDATE classes SET category_id = $1, name = $2, description = $3::jsonb, type = $4, \
         price = $5, private_slot_limit = $6, is_published = $7, enrollment_status = $8, \
         updated_at = now() WHERE id = $9 AND tenant_id = $10 AND deleted_at IS NULL",
    )
    .bind(class.category)
    .bind(&class.name)
    .bind(class.description.as_deref())
    .bind(&class.class_type)
    .bind(class.price)
    .bind(class.private_slot_limit.map(|v| v as i32))
    .bind(class.is_published)
    .bind(&class.enrollment_status)
    .bind(id)
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(Failure::Domain(404, "class not found"));
    }
    tx.commit().await?;
    Ok(class)
}

pub async fn update_publication(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "class:update").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid class ID format");
    };
    let published = match bind_publication(&body) {
        Ok(value) => value,
        Err(error) => return bad_bind(error),
    };
    let result: Result<Option<ClassRow>, sqlx::Error> = async {
        let mut tx = app.writer.begin().await?;
        let updated = sqlx::query(
            "UPDATE classes SET is_published = $1, updated_at = now() WHERE id = $2 \
             AND tenant_id = $3 AND deleted_at IS NULL",
        )
        .bind(published)
        .bind(id)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(None);
        }
        let class = class_row(&mut tx, id, false).await?;
        tx.commit().await?;
        Ok(class)
    }
    .await;
    match result {
        Ok(Some(class)) => success(
            200,
            "Class publication status updated successfully",
            class_response(&class, true),
        ),
        Ok(None) => fail(404, "class not found"),
        Err(error) => {
            internal("update class publication status", &error);
            fail(500, "Failed to update class publication status")
        }
    }
}

fn bind_publication(body: &[u8]) -> Result<bool, BindError> {
    let obj = gojson::decode_body(
        body,
        "UpdateClassPublicationRequest",
        "domain.UpdateClassPublicationRequest",
    )?;
    let mut d = Decoder::new();
    let published = obj
        .as_ref()
        .and_then(|obj| obj.boolean(&mut d, "is_published"));
    d.finish()?;
    published.ok_or_else(|| {
        BindError(
            "Key: 'UpdateClassPublicationRequest.IsPublished' Error:Field validation for \
             'IsPublished' failed on the 'required' tag"
                .into(),
        )
    })
}

pub async fn delete_class(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let (_, tenant) = match tenant_guard(&app, &headers, &request, "class:delete").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(id) = go_uuid(&raw_id) else {
        return fail(400, "Invalid class ID format");
    };
    let result: Result<(), Failure> = async {
        let mut tx = app.writer.begin().await?;
        let Some(class) = class_row(&mut tx, id, false).await? else {
            return Err(Failure::Domain(404, "class not found"));
        };
        if class.tenant != tenant {
            return Err(Failure::Domain(403, "class access forbidden"));
        }
        let active: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM enrollments WHERE class_id = $1 AND status = $2 \
             AND deleted_at IS NULL LIMIT 1",
        )
        .bind(id)
        .bind(ACTIVE)
        .fetch_optional(&mut *tx)
        .await?;
        if active.is_some() {
            return Err(Failure::Domain(409, "class has active enrollments"));
        }
        sqlx::query(
            "UPDATE class_schedules SET deleted_at = now() WHERE class_id = $1 AND class_id IN \
             (SELECT id FROM classes WHERE tenant_id = $2) AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE class_sessions SET status = $1 WHERE class_id = $2 AND session_date >= $3 \
             AND status = $4 AND class_id IN (SELECT id FROM classes WHERE tenant_id = $5) \
             AND deleted_at IS NULL",
        )
        .bind(CANCELLED)
        .bind(id)
        .bind(today_utc())
        .bind(SCHEDULED)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE classes SET deleted_at = now() WHERE id = $1 AND tenant_id = $2 \
             AND deleted_at IS NULL",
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
        Ok(()) => success(200, "Class deleted successfully", Value::Null),
        Err(Failure::Domain(code, message)) => fail(code, message),
        Err(Failure::Internal) => fail(500, "Failed to delete class"),
    }
}

pub const SCHEDULED: &str = "scheduled";
pub const CANCELLED: &str = "cancelled";

/// Go `normalizeDate(time.Now())` with the service in UTC.
pub fn today_utc() -> Date {
    OffsetDateTime::now_utc().date()
}

// ---------------------------------------------------------------- students

struct NoteReq {
    note_type: String,
    content: String,
}

struct StudentReq {
    parent_id: Uuid,
    first_name: String,
    last_name: Option<String>,
    nickname: Option<String>,
    gender: Option<String>,
    date_of_birth: String,
    notes: Vec<NoteReq>,
}

fn bind_student(body: &[u8], create: bool) -> Result<StudentReq, BindError> {
    let ty = if create {
        "CreateStudentRequest"
    } else {
        "UpdateStudentRequest"
    };
    let go = if create {
        "domain.CreateStudentRequest"
    } else {
        "domain.UpdateStudentRequest"
    };
    let obj = gojson::decode_body(body, ty, go)?;
    let mut d = Decoder::new();
    let mut req = StudentReq {
        parent_id: Uuid::nil(),
        first_name: String::new(),
        last_name: None,
        nickname: None,
        gender: None,
        date_of_birth: String::new(),
        notes: Vec::new(),
    };
    if let Some(obj) = &obj {
        if create {
            req.parent_id = obj.uuid(&mut d, "parent_id").unwrap_or_else(Uuid::nil);
        }
        req.first_name = obj.string(&mut d, "first_name").unwrap_or_default();
        req.last_name = obj.string(&mut d, "last_name");
        req.nickname = obj.string(&mut d, "nickname");
        req.gender = obj.string(&mut d, "gender");
        req.date_of_birth = obj.string(&mut d, "date_of_birth").unwrap_or_default();
        if let Some(items) = obj.array(&mut d, "student_notes", "[]domain.StudentNoteRequest") {
            for item in &items {
                let note = gojson::object(item, "StudentNoteRequest");
                req.notes.push(match note {
                    Some(note) => NoteReq {
                        note_type: note.string(&mut d, "note_type").unwrap_or_default(),
                        content: note.string(&mut d, "content").unwrap_or_default(),
                    },
                    None => NoteReq {
                        note_type: String::new(),
                        content: String::new(),
                    },
                });
            }
        }
    }
    d.finish()?;
    let mut v = Violations::default();
    if create && req.parent_id.is_nil() {
        v.add(&format!("{ty}.ParentID"), "ParentID", "required");
    }
    if req.first_name.is_empty() {
        v.add(&format!("{ty}.FirstName"), "FirstName", "required");
    } else if runes(&req.first_name) > 255 {
        v.add(&format!("{ty}.FirstName"), "FirstName", "max");
    }
    if req.last_name.as_deref().is_some_and(|s| runes(s) > 255) {
        v.add(&format!("{ty}.LastName"), "LastName", "max");
    }
    if req.nickname.as_deref().is_some_and(|s| runes(s) > 100) {
        v.add(&format!("{ty}.Nickname"), "Nickname", "max");
    }
    if req
        .gender
        .as_deref()
        .is_some_and(|s| !s.is_empty() && !matches!(s, "male" | "female"))
    {
        v.add(&format!("{ty}.Gender"), "Gender", "oneof");
    }
    if req.date_of_birth.is_empty() {
        v.add(&format!("{ty}.DateOfBirth"), "DateOfBirth", "required");
    } else if parse_day(&req.date_of_birth).is_none() {
        v.add(&format!("{ty}.DateOfBirth"), "DateOfBirth", "datetime");
    }
    for (i, note) in req.notes.iter().enumerate() {
        let key = format!("{ty}.StudentNotes[{i}]");
        if note.note_type.is_empty() {
            v.add(&format!("{key}.NoteType"), "NoteType", "required");
        } else if !matches!(
            note.note_type.as_str(),
            "medical" | "academic" | "behavioral"
        ) {
            v.add(&format!("{key}.NoteType"), "NoteType", "oneof");
        }
        if note.content.is_empty() {
            v.add(&format!("{key}.Content"), "Content", "required");
        } else if runes(&note.content) > 5000 {
            v.add(&format!("{key}.Content"), "Content", "max");
        }
    }
    v.finish()?;
    Ok(req)
}

/// Go `time.Parse("2006-01-02", value)`.
pub fn parse_day(value: &str) -> Option<Date> {
    if value.len() != 10 {
        return None;
    }
    Date::parse(value, format_description!("[year]-[month]-[day]")).ok()
}

/// `cleanOptional`.
fn clean(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

enum StudentFailure {
    Forbidden,
    Input,
    Internal,
}

/// Parsed date of birth, trimmed first name and `(author_id, content)` note rows.
type StudentInput = (Date, String, Vec<(String, String)>);

/// `parseStudentDateOfBirth` + first-name trim + `buildStudentNotes`.
fn student_input(
    req: &StudentReq,
    tenant: Option<Uuid>,
    author: Option<Uuid>,
    parent: Uuid,
) -> Result<StudentInput, StudentFailure> {
    let dob = parse_day(&req.date_of_birth).ok_or(StudentFailure::Input)?;
    let today = OffsetDateTime::now_utc()
        .to_offset(UtcOffset::from_hms(7, 0, 0).unwrap_or(UtcOffset::UTC))
        .date();
    if dob > today {
        return Err(StudentFailure::Input);
    }
    let first = req.first_name.trim().to_string();
    if first.is_empty() {
        return Err(StudentFailure::Input);
    }
    let mut notes = Vec::with_capacity(req.notes.len());
    for note in &req.notes {
        let Some(author) = author.filter(|a| !a.is_nil()) else {
            return Err(StudentFailure::Input);
        };
        if tenant.is_none_or(|t| t.is_nil()) && author != parent {
            return Err(StudentFailure::Forbidden);
        }
        let content = note.content.trim().to_string();
        if content.is_empty() {
            return Err(StudentFailure::Input);
        }
        if !matches!(
            note.note_type.as_str(),
            "medical" | "academic" | "behavioral"
        ) {
            return Err(StudentFailure::Input);
        }
        notes.push((note.note_type.clone(), content));
    }
    Ok((dob, first, notes))
}

/// `studentScope`: parent → parent filter, member → non-nil tenant.
fn student_scope(actor: &Actor) -> Option<(Option<Uuid>, Option<Uuid>)> {
    let user = user(actor)?;
    if actor.is_parent {
        return Some((None, Some(user)));
    }
    non_nil(&actor.tenant_id).map(|tenant| (Some(tenant), None))
}

async fn student_guard(
    app: &App,
    headers: &HeaderMap,
    request: &RequestId,
    name: &'static str,
) -> Result<(Actor, Option<Uuid>, Option<Uuid>), Response> {
    let actor = guard(app, headers, request, Guard::UnlessParent(name)).await?;
    let Some((tenant, parent)) = student_scope(&actor) else {
        return Err(fail(401, "Invalid user context"));
    };
    Ok((actor, tenant, parent))
}

struct StudentRow {
    id: Uuid,
    parent: Uuid,
    first_name: String,
    last_name: Option<String>,
    nickname: Option<String>,
    gender: Option<String>,
    dob: Option<Date>,
    created: PrimitiveDateTime,
    updated: PrimitiveDateTime,
}

fn student_dto(s: &StudentRow) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), json!(s.id));
    map.insert("parent_id".into(), json!(s.parent));
    map.insert("first_name".into(), json!(s.first_name));
    map.insert("last_name".into(), opt_text(s.last_name.as_deref()));
    map.insert("nickname".into(), opt_text(s.nickname.as_deref()));
    map.insert("gender".into(), opt_text(s.gender.as_deref()));
    if let Some(dob) = s.dob {
        map.insert("date_of_birth".into(), json!(go_date(dob)));
    }
    map.insert("created_at".into(), json!(go_stamp(s.created)));
    map.insert("updated_at".into(), json!(go_stamp(s.updated)));
    map.insert("deleted_at".into(), Value::Null);
    Value::Object(map)
}

/// `studentRepository.GetByIDForAccess`.
async fn student_row(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    tenant: Option<Uuid>,
    parent: Option<Uuid>,
) -> Result<Option<StudentRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, parent_id, first_name, last_name, nickname, gender, date_of_birth, \
         created_at, updated_at FROM students WHERE students.id = $1 \
         AND ($2::uuid IS NULL OR students.parent_id = $2) \
         AND ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM enrollments e WHERE \
         e.student_id = students.id AND e.tenant_id = $3 AND e.deleted_at IS NULL)) \
         AND students.deleted_at IS NULL ORDER BY students.id LIMIT 1",
    )
    .bind(id)
    .bind(parent)
    .bind(tenant)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| StudentRow {
        id: row.get(0),
        parent: row.get(1),
        first_name: row.get(2),
        last_name: row.get(3),
        nickname: row.get(4),
        gender: row.get(5),
        dob: row.get(6),
        created: row.get(7),
        updated: row.get(8),
    }))
}

async fn insert_notes(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Option<Uuid>,
    student: Uuid,
    author: Uuid,
    notes: &[(String, String)],
) -> Result<(), sqlx::Error> {
    for (kind, content) in notes {
        sqlx::query(
            "INSERT INTO student_notes (id, tenant_id, student_id, author_id, note_type, content, \
             created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, now(), now())",
        )
        .bind(Uuid::new_v4())
        .bind(tenant.filter(|t| !t.is_nil()))
        .bind(student)
        .bind(author)
        .bind(kind)
        .bind(content)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub async fn create_student(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (actor, tenant, _) = match student_guard(&app, &headers, &request, "student:create").await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Some(author) = user(&actor) else {
        return fail(401, "Invalid user context");
    };
    let req = match bind_student(&body, true) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    if tenant.is_none() && author != req.parent_id {
        return fail(403, "Parent ownership required");
    }
    let (dob, first, notes) = match student_input(&req, tenant, Some(author), req.parent_id) {
        Ok(input) => input,
        Err(StudentFailure::Forbidden) => return fail(403, "Parent ownership required"),
        Err(StudentFailure::Input) => return fail(400, "Invalid student payload"),
        Err(StudentFailure::Internal) => return fail(500, "Invalid student payload"),
    };
    let mut student = StudentRow {
        id: Uuid::new_v4(),
        parent: req.parent_id,
        first_name: first,
        last_name: clean(req.last_name),
        nickname: clean(req.nickname),
        gender: clean(req.gender),
        dob: Some(dob),
        created: epoch(),
        updated: epoch(),
    };
    let result: Result<(), sqlx::Error> = async {
        let mut tx = app.writer.begin().await?;
        let row = sqlx::query(
            "INSERT INTO students (id, parent_id, first_name, last_name, nickname, gender, \
             date_of_birth, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, now(), \
             now()) RETURNING created_at, updated_at",
        )
        .bind(student.id)
        .bind(student.parent)
        .bind(&student.first_name)
        .bind(student.last_name.as_deref())
        .bind(student.nickname.as_deref())
        .bind(student.gender.as_deref())
        .bind(dob)
        .fetch_one(&mut *tx)
        .await?;
        student.created = row.get(0);
        student.updated = row.get(1);
        insert_notes(&mut tx, tenant, student.id, author, &notes).await?;
        tx.commit().await
    }
    .await;
    match result {
        Ok(()) => success(201, "Student created successfully", student_dto(&student)),
        Err(error) => {
            internal("create student", &error);
            fail(500, "Invalid student payload")
        }
    }
}

fn student_id(raw: &str) -> Result<Uuid, Response> {
    go_uuid(raw).ok_or_else(|| fail(400, "Invalid student ID"))
}

pub async fn update_student(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> Response {
    let (actor, tenant, parent) =
        match student_guard(&app, &headers, &request, "student:update").await {
            Ok(ok) => ok,
            Err(response) => return response,
        };
    let id = match student_id(&raw_id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let req = match bind_student(&body, false) {
        Ok(req) => req,
        Err(error) => return bad_bind(error),
    };
    let Some(author) = user(&actor) else {
        return fail(401, "Invalid user context");
    };
    let result: Result<Option<StudentRow>, StudentFailure> = async {
        let mut tx = app.writer.begin().await.map_err(student_db)?;
        let Some(mut student) = student_row(&mut tx, id, tenant, parent)
            .await
            .map_err(student_db)?
        else {
            return Ok(None);
        };
        let (dob, first, notes) = student_input(&req, tenant, Some(author), student.parent)?;
        student.first_name = first;
        student.last_name = clean(req.last_name.clone());
        student.nickname = clean(req.nickname.clone());
        student.gender = clean(req.gender.clone());
        student.dob = Some(dob);
        let updated: PrimitiveDateTime = sqlx::query_scalar(
            "UPDATE students SET first_name = $1, last_name = $2, nickname = $3, gender = $4, \
             date_of_birth = $5, updated_at = now() WHERE id = $6 AND deleted_at IS NULL \
             RETURNING updated_at",
        )
        .bind(&student.first_name)
        .bind(student.last_name.as_deref())
        .bind(student.nickname.as_deref())
        .bind(student.gender.as_deref())
        .bind(dob)
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(student_db)?;
        student.updated = updated;
        insert_notes(&mut tx, tenant, id, author, &notes)
            .await
            .map_err(student_db)?;
        tx.commit().await.map_err(student_db)?;
        Ok(Some(student))
    }
    .await;
    match result {
        Ok(Some(student)) => success(200, "Student updated successfully", student_dto(&student)),
        Ok(None) => fail(404, "Student not found"),
        Err(StudentFailure::Forbidden) => fail(403, "Invalid student payload"),
        Err(StudentFailure::Input) => fail(400, "Invalid student payload"),
        Err(StudentFailure::Internal) => fail(500, "Invalid student payload"),
    }
}

fn student_db(error: sqlx::Error) -> StudentFailure {
    internal("student write", &error);
    StudentFailure::Internal
}

pub async fn delete_student(
    State(app): State<App>,
    Extension(request): Extension<RequestId>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let (_, tenant, parent) = match student_guard(&app, &headers, &request, "student:delete").await
    {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let id = match student_id(&raw_id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let result: Result<Option<&'static str>, sqlx::Error> = async {
        let mut tx = app.writer.begin().await?;
        if student_row(&mut tx, id, tenant, parent).await?.is_none() {
            return Ok(Some("missing"));
        }
        let active: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM enrollments WHERE student_id = $1 AND status = $2",
        )
        .bind(id)
        .bind(ACTIVE)
        .fetch_one(&mut *tx)
        .await?;
        if active > 0 {
            return Ok(Some("active"));
        }
        sqlx::query("UPDATE students SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(None)
    }
    .await;
    match result {
        Ok(None) => success(200, "Student deleted successfully", Value::Null),
        Ok(Some("active")) => fail(409, "Student has active enrollments"),
        Ok(Some(_)) => fail(404, "Student not found"),
        Err(error) => {
            internal("delete student", &error);
            fail(500, "Failed to delete student")
        }
    }
}

#[allow(dead_code)]
fn unused(_: Failure) -> Failure {
    tx_error("unused", sqlx::Error::RowNotFound)
}

/// KEL-262 write routes (merged into the read router; methods do not overlap).
pub fn router() -> axum::Router<App> {
    use axum::routing::{patch, post};
    axum::Router::new()
        .route("/api/v1/categories", post(create_category))
        .route(
            "/api/v1/categories/{id}",
            patch(update_category).delete(delete_category),
        )
        .route("/api/v1/classes", post(create_class))
        .route(
            "/api/v1/classes/{id}",
            patch(update_class).delete(delete_class),
        )
        .route("/api/v1/classes/{id}/published", patch(update_publication))
        .route("/api/v1/students", post(create_student))
        .route(
            "/api/v1/students/{id}",
            patch(update_student).delete(delete_student),
        )
        .merge(crate::schedule_writes::router())
        .merge(crate::session_writes::router())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_conversions_handle_nulls_and_descriptions() {
        assert_eq!(opt_text(None), Value::Null);
        assert_eq!(opt_text(Some("abc")), Value::String("abc".into()));
        assert_eq!(raw_json(r#"{"a":1}"#), json!({"a": 1}));
        assert_eq!(raw_json("invalid"), Value::Null);

        let mut map = Map::new();
        insert_description(&mut map, None);
        assert!(map.is_empty());
        insert_description(&mut map, Some(r#" "hello" "#));
        assert_eq!(map.get("description"), Some(&json!("hello")));
    }
}
