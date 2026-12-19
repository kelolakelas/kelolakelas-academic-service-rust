//! Rolling session generation and WIB reminder capture. Both use the existing
//! Go schema and transaction boundaries; delivery is never done under these locks.
use sqlx::PgPool;
use time::{Date, Duration, Month, OffsetDateTime, UtcOffset};
use uuid::Uuid;

fn generation_window(now: Date, months: i64) -> (Date, Date) {
    let start = now.replace_day(1).expect("valid month start");
    let index = i64::from(start.month() as u8) - 1 + months + 1;
    let next = Date::from_calendar_date(
        start.year() + (index / 12) as i32,
        Month::try_from((index % 12 + 1) as u8).unwrap(),
        1,
    )
    .unwrap();
    (start, next.previous_day().unwrap())
}

pub async fn generate(db: &PgPool, months: i64) -> Result<(), sqlx::Error> {
    let (start, horizon) = generation_window(OffsetDateTime::now_utc().date(), months);
    let mut cursor = Uuid::nil();
    loop {
        let mut tx = db.begin().await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT s.id FROM class_schedules s JOIN classes c ON c.id=s.class_id AND c.deleted_at IS NULL
             LEFT JOIN enrollments e ON e.id=s.enrollment_id
             WHERE s.deleted_at IS NULL AND (s.enrollment_id IS NULL OR (e.status IN ('pending','active') AND e.deleted_at IS NULL))
             AND s.id>$1 AND (s.sessions_generated_until IS NULL OR s.sessions_generated_until<$2)
             AND (s.valid_until IS NULL OR s.sessions_generated_until IS NULL OR s.valid_until>s.sessions_generated_until)
             ORDER BY s.id LIMIT 1 FOR UPDATE OF s SKIP LOCKED",
        ).bind(cursor).bind(horizon).fetch_optional(&mut *tx).await?;
        let Some(id) = id else { return Ok(()) };
        cursor = id;
        let result = async {
            sqlx::query(
                "INSERT INTO class_sessions(id,class_id,schedule_id,enrollment_id,tutor_id,session_date,start_time,end_time,status)
                 SELECT gen_random_uuid(),s.class_id,s.id,s.enrollment_id,coalesce(s.tutor_id,'00000000-0000-0000-0000-000000000000'::uuid),
                        d::date,s.start_time,s.end_time,'scheduled'
                 FROM class_schedules s CROSS JOIN LATERAL generate_series(
                   greatest($2::date,s.sessions_generated_until+1,s.valid_from)::timestamp,
                   least($3::date,s.valid_until)::timestamp,interval '1 day') d
                 WHERE s.id=$1 AND extract(isodow FROM d)=s.day_of_week
                 ON CONFLICT (schedule_id,session_date) WHERE schedule_id IS NOT NULL DO NOTHING",
            ).bind(id).bind(start).bind(horizon).execute(&mut *tx).await?;
            sqlx::query("UPDATE class_schedules SET sessions_generated_until=greatest(coalesce(sessions_generated_until,$2),$2) WHERE id=$1")
                .bind(id).bind(horizon).execute(&mut *tx).await?;
            tx.commit().await
        }.await;
        if result.is_err() {
            // The transaction rolls back on drop. Continue after the failed ID;
            // it remains due for the next pass.
            crate::http::log_error(
                &serde_json::json!({"msg":"session generation failed","schedule_id":id}),
            );
        }
    }
}

const ENROLLMENT_SCOPE: &str = " FROM enrollments e
 JOIN students st ON st.id=e.student_id AND st.deleted_at IS NULL
 WHERE e.class_id=cs.class_id AND e.tenant_id=c.tenant_id
 AND e.status='active' AND e.deleted_at IS NULL
 AND (CASE WHEN cs.enrollment_id IS NOT NULL THEN e.id=cs.enrollment_id
           ELSE e.schedule_id=notification_cohort_schedule(cs.id) END)
 AND NOT session_reminder_covered(cs.id,e.id)";

fn reminder_window(now: OffsetDateTime, ahead: i64, days: i64) -> (Date, Date) {
    let from = now.to_offset(UtcOffset::from_hms(7, 0, 0).unwrap()).date() + Duration::days(ahead);
    (from, from + Duration::days(days))
}

fn reminder_event(id: Uuid) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_OID,
        format!("kelolakelas/session-reminder/{id}").as_bytes(),
    )
}

pub async fn remind(db: &PgPool, ahead: i64, days: i64) -> Result<(), sqlx::Error> {
    let (from, until) = reminder_window(OffsetDateTime::now_utc(), ahead, days);
    let candidates = format!(
        "SELECT cs.id, 'Pengingat kelas ' || c.name || ', sesi ' || to_char(cs.session_date,'DD-MM-YYYY') ||
          ' ' || cs.start_time::text || '–' || cs.end_time::text || ' WIB.' AS body
         FROM class_sessions cs JOIN classes c ON c.id=cs.class_id AND c.deleted_at IS NULL
         WHERE cs.status='scheduled' AND cs.deleted_at IS NULL
         AND cs.session_date >= $1 AND cs.session_date < $2 AND EXISTS (SELECT 1 {ENROLLMENT_SCOPE})
         ORDER BY cs.session_date,cs.id LIMIT 100 FOR UPDATE OF cs SKIP LOCKED"
    );
    let capture = format!(
        "WITH eligible AS MATERIALIZED (
          SELECT recipient.* FROM class_sessions cs JOIN classes c ON c.id=cs.class_id AND c.deleted_at IS NULL
          JOIN LATERAL (SELECT e.id AS enrollment_id,c.tenant_id,st.parent_id,st.first_name,e.parent_email,e.joined_at {ENROLLMENT_SCOPE}) recipient ON true
          WHERE cs.id=$1 AND cs.status='scheduled' AND cs.deleted_at IS NULL
         ), grouped AS (
          SELECT tenant_id,parent_id,channels.channel,
           string_agg(DISTINCT first_name,', ' ORDER BY first_name) AS names,
           coalesce((array_agg(parent_email ORDER BY joined_at DESC,enrollment_id)
            FILTER (WHERE nullif(btrim(parent_email),'') IS NOT NULL))[1],'') AS email
          FROM eligible CROSS JOIN (VALUES ('chat'),('email')) channels(channel)
          WHERE channels.channel='chat' OR nullif(btrim(parent_email),'') IS NOT NULL
          GROUP BY tenant_id,parent_id,channels.channel
         ), deliveries AS (
          INSERT INTO parent_notification_outbox(event_id,tenant_id,parent_id,channel,recipient_email,body)
          SELECT $2,tenant_id,parent_id,channel,CASE WHEN channel='email' THEN email ELSE '' END,
           left($3 || E'\\nSiswa: ' || left(names,1000),2000) FROM grouped
          ON CONFLICT (event_id,parent_id,channel) DO NOTHING RETURNING id
         ), covered AS (
          INSERT INTO session_reminder_enrollments(session_id,enrollment_id,event_id)
          SELECT $1,enrollment_id,$2 FROM eligible
          ON CONFLICT (session_id,enrollment_id) DO NOTHING RETURNING enrollment_id
         ) SELECT count(*) FROM covered"
    );
    loop {
        let mut tx = db.begin().await?;
        let sessions: Vec<(Uuid, String)> =
            sqlx::query_as(sqlx::AssertSqlSafe(candidates.as_str()))
                .bind(from)
                .bind(until)
                .fetch_all(&mut *tx)
                .await?;
        let mut marked = 0i64;
        for (id, body) in &sessions {
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(capture.as_str()))
                .bind(id)
                .bind(reminder_event(*id))
                .bind(body)
                .fetch_one(&mut *tx)
                .await?;
            marked += count;
        }
        tx.commit().await?;
        if sessions.len() < 100 || marked == 0 {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{date, datetime};

    #[test]
    fn calendar_boundaries() {
        assert_eq!(
            generation_window(date!(2026 - 12 - 19), 1),
            (date!(2026 - 12 - 01), date!(2027 - 01 - 31))
        );
        assert_eq!(
            generation_window(date!(2027 - 02 - 28), 12),
            (date!(2027 - 02 - 01), date!(2028 - 02 - 29))
        );
        assert_eq!(
            reminder_window(datetime!(2026-12-31 16:59:59 UTC), 1, 1),
            (date!(2027 - 01 - 01), date!(2027 - 01 - 02))
        );
        assert_eq!(
            reminder_window(datetime!(2026-12-31 17:00:00 UTC), 1, 7),
            (date!(2027 - 01 - 02), date!(2027 - 01 - 09))
        );
    }

    #[test]
    fn stable_event_id() {
        let id = Uuid::nil();
        assert_eq!(
            reminder_event(id).to_string(),
            "6794c870-5a21-5972-8a82-020f4f8998ec"
        );
    }
}
