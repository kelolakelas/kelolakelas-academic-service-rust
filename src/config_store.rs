use serde_json::Value;
use sqlx::{PgPool, Postgres, QueryBuilder, types::Json};
use uuid::Uuid;

use crate::query::{Page, like};

const CATEGORY: &str = r#"jsonb_build_object('id', c.id, 'tenant_id', c.tenant_id, 'name', c.name,
    'created_at', (to_jsonb(c.created_at) #>> '{}') || 'Z')
    || CASE WHEN c.description IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('description', c.description) END"#;

const CLASS_BASE: &str = r#"jsonb_build_object('id', c.id, 'tenant_id', c.tenant_id, 'category_id', c.category_id,
    'name', c.name, 'type', c.type, 'price', c.price, 'private_slot_limit', c.private_slot_limit,
    'is_published', c.is_published, 'enrollment_status', c.enrollment_status,
    'created_at', (to_jsonb(c.created_at) #>> '{}') || 'Z')
    || CASE WHEN c.description IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('description', c.description) END"#;

const CLASS_CONFIG: &str = r#"
    || COALESCE((SELECT jsonb_build_object('category', jsonb_build_object('id', cat.id, 'name', cat.name))
        FROM categories cat WHERE cat.id = c.category_id AND cat.tenant_id = c.tenant_id AND cat.deleted_at IS NULL), '{}'::jsonb)
    || COALESCE((SELECT jsonb_build_object('teacher_ids', jsonb_agg(ct.teacher_id ORDER BY ct.teacher_id))
        FROM class_teachers ct WHERE ct.class_id = c.id HAVING COUNT(*) > 0), '{}'::jsonb)"#;

const SCHEDULE: &str = r#"jsonb_build_object('id', cs.id, 'class_id', cs.class_id, 'capacity', cs.capacity,
    'day_of_week', cs.day_of_week, 'start_time', cs.start_time, 'end_time', cs.end_time, 'deleted_at', NULL::text)
    || jsonb_strip_nulls(jsonb_build_object('enrollment_id', cs.enrollment_id, 'tutor_id', cs.tutor_id,
        'location', cs.location, 'valid_from', cs.valid_from::text || 'T00:00:00Z',
        'valid_until', cs.valid_until::text || 'T00:00:00Z'))"#;

const ENROLLMENT: &str = r#"COALESCE((SELECT jsonb_build_object('enrollment',
    jsonb_build_object('id', e.id, 'tenant_id', e.tenant_id, 'student_id', e.student_id, 'class_id', e.class_id,
        'status', e.status, 'billing_cycle', e.billing_cycle,
        'joined_at', (to_jsonb(e.joined_at) #>> '{}') || 'Z',
        'updated_at', (to_jsonb(e.updated_at) #>> '{}') || 'Z', 'deleted_at', NULL::text)
    || jsonb_strip_nulls(jsonb_build_object('schedule_id', e.schedule_id)))
    FROM enrollments e WHERE e.id = cs.enrollment_id AND e.tenant_id = c.tenant_id AND e.deleted_at IS NULL), '{}'::jsonb)"#;

#[derive(Clone, Copy)]
pub enum List {
    Categories,
    Classes,
    Schedules(Option<Uuid>),
}

fn scoped_query(select: &str, kind: List, tenant: Uuid, search: &str) -> QueryBuilder<Postgres> {
    let mut sql = QueryBuilder::new("SELECT ");
    sql.push(select).push(match kind {
        List::Categories => " FROM categories c WHERE c.deleted_at IS NULL",
        List::Classes => " FROM classes c WHERE c.deleted_at IS NULL",
        List::Schedules(_) => " FROM class_schedules cs JOIN classes c ON c.id = cs.class_id WHERE cs.deleted_at IS NULL AND c.deleted_at IS NULL",
    });
    sql.push(" AND c.tenant_id = ").push_bind(tenant);
    if let List::Schedules(Some(id)) = kind {
        sql.push(" AND c.id = ").push_bind(id);
    }
    if !matches!(kind, List::Schedules(_)) && !search.is_empty() {
        sql.push(" AND c.name ILIKE ")
            .push_bind(like(search))
            .push(r" ESCAPE '\'");
    }
    sql
}

pub async fn list(db: &PgPool, kind: List, tenant: Uuid, page: &Page<'_>) -> sqlx::Result<Value> {
    let total: i64 = scoped_query("COUNT(*)", kind, tenant, page.search)
        .build_query_scalar()
        .fetch_one(db)
        .await?;
    let (select, order) = match kind {
        List::Categories => (CATEGORY.into(), "c.created_at DESC, c.id ASC"),
        List::Classes => (
            format!("{CLASS_BASE} {CLASS_CONFIG}"),
            "c.created_at DESC, c.id ASC",
        ),
        List::Schedules(id) => {
            let select = match id {
                Some(_) => SCHEDULE.into(),
                None => format!(
                    "{SCHEDULE} || jsonb_build_object('class', ({CLASS_BASE}) || jsonb_build_object('updated_at', (to_jsonb(c.updated_at) #>> '{{}}') || 'Z', 'deleted_at', NULL::text)) || {ENROLLMENT}"
                ),
            };
            (
                select,
                "cs.valid_from DESC NULLS LAST, cs.day_of_week ASC, cs.start_time ASC, cs.id ASC",
            )
        }
    };
    let items: Vec<Json<Value>> = scoped_query(&select, kind, tenant, page.search)
        .push(" ORDER BY ")
        .push(order)
        .push(" LIMIT ")
        .push_bind(page.size)
        .push(" OFFSET ")
        .push_bind(page.offset())
        .build_query_scalar()
        .fetch_all(db)
        .await?;
    Ok(page.result(items.into_iter().map(|item| item.0).collect(), total))
}

pub async fn class_exists(db: &PgPool, tenant: Uuid, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM classes WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL)")
        .bind(tenant).bind(id).fetch_one(db).await
}

pub async fn class(db: &PgPool, tenant: Uuid, id: Uuid) -> sqlx::Result<Option<Value>> {
    scoped_query(
        &format!("{CLASS_BASE} {CLASS_CONFIG}"),
        List::Classes,
        tenant,
        "",
    )
    .push(" AND c.id = ")
    .push_bind(id)
    .build_query_scalar::<Json<Value>>()
    .fetch_optional(db)
    .await
    .map(|item| item.map(|item| item.0))
}
