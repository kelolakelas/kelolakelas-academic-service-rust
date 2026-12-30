use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder, types::Json};
use uuid::Uuid;

use crate::{
    query::{CatalogQuery, Page, like},
    rpc::TenantPublicInfo,
};

// A refresh is request-local: this service never writes to the Go-owned schema.
// The identity response replaces a stale snapshot, including an inactive tenant.
const FROM: &str = r#"
 FROM classes c CROSS JOIN inputs i
 JOIN categories cat ON cat.id = c.category_id AND cat.tenant_id = c.tenant_id AND cat.deleted_at IS NULL
 LEFT JOIN tenant_location_snapshots s ON s.tenant_id = c.tenant_id
 LEFT JOIN jsonb_to_recordset(i.locations) AS r(tenant_id uuid, name text, address text,
     latitude double precision, longitude double precision, is_active boolean) ON r.tenant_id = c.tenant_id
 JOIN LATERAL (SELECT COALESCE(r.name, s.name) AS name,
     CASE WHEN r.tenant_id IS NULL THEN s.address_formatted ELSE r.address END AS address,
     CASE WHEN r.tenant_id IS NULL THEN s.latitude::float8 ELSE r.latitude END AS latitude,
     CASE WHEN r.tenant_id IS NULL THEN s.longitude::float8 ELSE r.longitude END AS longitude,
     COALESCE(r.is_active, s.is_active) AS is_active) t ON t.is_active
 WHERE c.deleted_at IS NULL AND c.is_published AND c.enrollment_status = 'open'"#;

const ITEM: &str = r#"jsonb_build_object(
 'id', c.id, 'tenant_id', c.tenant_id, 'tenant_name', t.name, 'category_id', c.category_id,
 'category_name', cat.name, 'name', c.name, 'type', c.type, 'price', c.price,
 'private_slot_limit', c.private_slot_limit, 'is_enrollable', true,
 'created_at', (to_jsonb(c.created_at) #>> '{}') || 'Z',
 'schedules', COALESCE((SELECT jsonb_agg(jsonb_build_object(
    'id', cs.id, 'day_of_week', cs.day_of_week, 'start_time', cs.start_time,
    'end_time', cs.end_time, 'location', cs.location, 'capacity', cs.capacity,
    'available_slots', slots.available, 'is_available', slots.available > 0))
   FROM class_schedules cs
   JOIN LATERAL (SELECT GREATEST(cs.capacity - COUNT(*), 0) AS available FROM enrollments e
      WHERE e.schedule_id = cs.id AND e.status IN ('pending', 'active') AND e.deleted_at IS NULL) slots ON true
   WHERE cs.class_id = c.id AND cs.deleted_at IS NULL
     AND (cs.valid_until IS NULL OR cs.valid_until >= (now() AT TIME ZONE 'UTC')::date)), '[]'::jsonb))
 || jsonb_strip_nulls(jsonb_build_object('tenant_address', t.address))
 || (CASE WHEN c.description IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('description', c.description) END)"#;

const DISTANCE: &str = "6371 * acos(least(1, greatest(-1, sin(radians($2::float8)) * sin(radians(t.latitude)) + cos(radians($2::float8)) * cos(radians(t.latitude)) * cos(radians(t.longitude) - radians($3::float8)))))";

pub async fn stale_tenants(db: &PgPool, ttl: f64) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar("SELECT DISTINCT c.tenant_id FROM classes c LEFT JOIN tenant_location_snapshots s ON s.tenant_id = c.tenant_id WHERE c.deleted_at IS NULL AND (s.updated_at IS NULL OR s.updated_at < (now() AT TIME ZONE 'UTC') - ($1::float8 * interval '1 second'))")
        .bind(ttl).fetch_all(db).await
}

pub fn overlay(info: impl Iterator<Item = TenantPublicInfo>) -> Value {
    Value::Array(info.map(|t| json!({
        "tenant_id": t.tenant_id, "name": t.name, "is_active": t.is_active,
        "address": (!t.address_formatted.is_empty()).then_some(t.address_formatted),
        "latitude": t.has_location.then_some(t.latitude), "longitude": t.has_location.then_some(t.longitude),
    })).collect())
}

fn list_query(select: &str, overlay: &Value, q: &CatalogQuery<'_>) -> QueryBuilder<Postgres> {
    // Bind overlay and coordinates first (used more than once in SQL).
    let mut sql = QueryBuilder::new("WITH inputs AS (SELECT ");
    sql.push_bind(Json(overlay)).push("::jsonb AS locations");
    if let Some((lat, lon)) = q.location {
        sql.push(", ")
            .push_bind(lat)
            .push("::float8 AS lat, ")
            .push_bind(lon)
            .push("::float8 AS lon");
    }
    sql.push(") SELECT ").push(select).push(FROM);
    if !q.page.search.is_empty() {
        sql.push(" AND c.name ILIKE ")
            .push_bind(like(q.page.search))
            .push(r" ESCAPE '\'");
    }
    if let Some(category) = q.category {
        sql.push(" AND c.category_id = ").push_bind(category);
    }
    if let Some(tenant) = q.tenant {
        sql.push(" AND c.tenant_id = ").push_bind(tenant);
    }
    if !q.kind.is_empty() {
        sql.push(" AND c.type = ").push_bind(q.kind);
    }
    if let Some(price) = q.min {
        sql.push(" AND c.price >= ").push_bind(price);
    }
    if let Some(price) = q.max {
        sql.push(" AND c.price <= ").push_bind(price);
    }
    if q.location.is_some() {
        sql.push(" AND t.latitude IS NOT NULL AND t.longitude IS NOT NULL AND ")
            .push(DISTANCE)
            .push(" <= ")
            .push_bind(q.radius);
    }
    sql
}

pub async fn list(db: &PgPool, q: &CatalogQuery<'_>, overlay: &Value) -> sqlx::Result<Value> {
    let total: i64 = list_query("COUNT(*)", overlay, q)
        .build_query_scalar()
        .fetch_one(db)
        .await?;
    let distance = if q.location.is_some() {
        DISTANCE
    } else {
        "NULL::float8"
    };
    let select = format!(
        "{ITEM} || jsonb_build_object('rating_average', NULL::float8, 'rating_count', 0) || jsonb_strip_nulls(jsonb_build_object('distance_km', {distance})), {distance} AS distance_km"
    );
    let items: Vec<Json<Value>> = list_query(&select, overlay, q)
        .push(" ORDER BY ")
        .push(q.order)
        .push(", c.id ASC")
        .push(" LIMIT ")
        .push_bind(q.page.size)
        .push(" OFFSET ")
        .push_bind(q.page.offset())
        .build_query_scalar()
        .fetch_all(db)
        .await?;
    let mut result = q
        .page
        .result(items.into_iter().map(|item| item.0).collect(), total);
    result["catalog_open"] = json!(true);
    Ok(result)
}

pub async fn detail(db: &PgPool, id: Uuid, overlay: &Value) -> sqlx::Result<Option<Value>> {
    let mut sql = QueryBuilder::<Postgres>::new("WITH inputs AS (SELECT ");
    sql.push_bind(Json(overlay)).push("::jsonb AS locations) SELECT ").push(ITEM)
        .push(" || jsonb_build_object('rating_average', (SELECT AVG(rating)::float8 FROM class_reviews WHERE class_id = c.id), 'rating_count', (SELECT COUNT(*) FROM class_reviews WHERE class_id = c.id))")
        .push(FROM).push(" AND c.id = ").push_bind(id)
        .build_query_scalar::<Json<Value>>()
        .fetch_optional(db)
        .await
        .map(|item| item.map(|item| item.0))
}

pub async fn reviews(db: &PgPool, id: Uuid, page: &Page<'_>) -> sqlx::Result<Value> {
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM class_reviews WHERE class_id = $1")
        .bind(id)
        .fetch_one(db)
        .await?;
    let items: Vec<Json<Value>> = sqlx::query_scalar(r#"
        SELECT jsonb_build_object('rating', rating, 'comment', COALESCE(comment, ''),
           'created_at', (to_jsonb(created_at AT TIME ZONE 'UTC') #>> '{}') || 'Z',
           'updated_at', (to_jsonb(updated_at AT TIME ZONE 'UTC') #>> '{}') || 'Z')
        FROM class_reviews WHERE class_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3"#)
        .bind(id).bind(page.size).bind(page.offset()).fetch_all(db).await?;
    Ok(page.result(items.into_iter().map(|item| item.0).collect(), total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_preserves_optional_location_and_address_fields() {
        let out = overlay(
            [
                TenantPublicInfo {
                    tenant_id: "t1".into(),
                    name: "Bimbel A".into(),
                    address_formatted: "Jl. Merdeka".into(),
                    latitude: -6.2,
                    longitude: 106.8,
                    has_location: true,
                    is_active: true,
                },
                TenantPublicInfo {
                    tenant_id: "t2".into(),
                    name: "Bimbel B".into(),
                    address_formatted: String::new(),
                    latitude: 0.0,
                    longitude: 0.0,
                    has_location: false,
                    is_active: false,
                },
            ]
            .into_iter(),
        );
        let arr = out.as_array().unwrap();
        assert_eq!(arr[0]["address"], "Jl. Merdeka");
        assert_eq!(arr[0]["latitude"], -6.2);
        assert_eq!(arr[0]["is_active"], true);
        assert!(arr[1]["address"].is_null());
        assert!(arr[1]["latitude"].is_null());
        assert_eq!(arr[1]["is_active"], false);
    }
}
