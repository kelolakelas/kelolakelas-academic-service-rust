//! Worker startup follows Go configuration, with one independent immediate/ticker
//! loop per enabled family. Shutdown cancels work before HTTP drain: uncommitted
//! SQL rolls back and any already-committed outbox claim retains its expiry.
use std::{future::Future, time::Duration};

use sqlx::PgPool;
use tokio::{task::JoinSet, time::MissedTickBehavior};

use crate::{env_value, outbox_workers, session_workers};

struct Schedule {
    enabled: bool,
    interval: Duration,
}

pub struct Config {
    generation: Schedule,
    reminder: Schedule,
    notification: Schedule,
    private: Schedule,
    horizon: i64,
    ahead: i64,
    window: i64,
    from: String,
    sender: Option<outbox_workers::Sender>,
}

fn integer(get: &impl Fn(&str) -> Option<String>, key: &str, default: i64) -> Result<i64, String> {
    get(key).map_or(Ok(default), |v| {
        v.parse().map_err(|_| format!("invalid {key}"))
    })
}

fn bounded(
    get: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: i64,
    max: i64,
) -> Result<i64, String> {
    let value = integer(get, key, default)?;
    if (1..=max).contains(&value) {
        Ok(value)
    } else {
        Err(format!("{key} must be between 1 and {max}"))
    }
}

fn enabled(get: &impl Fn(&str) -> Option<String>, key: &str) -> Result<bool, String> {
    match get(key).as_deref() {
        None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(false),
        _ => Err(format!("invalid {key}")),
    }
}

fn schedule(
    get: &impl Fn(&str) -> Option<String>,
    prefix: &str,
    default: i64,
) -> Result<Schedule, String> {
    Ok(Schedule {
        enabled: enabled(get, &format!("{prefix}_WORKER_ENABLED"))?,
        interval: Duration::from_secs(bounded(
            get,
            &format!("{prefix}_INTERVAL_SECONDS"),
            default,
            3600,
        )? as u64),
    })
}

fn valid_sender_address(value: &str) -> bool {
    if value.contains(['\r', '\n']) {
        return false;
    }
    let Ok(addresses) = mailparse::addrparse(value) else {
        return false;
    };
    match addresses.as_slice() {
        [mailparse::MailAddr::Single(addr)] => addr
            .addr
            .rsplit_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty()),
        _ => false,
    }
}

impl Config {
    pub fn load(credential: &str) -> Result<Self, String> {
        Self::parse(&env_value, credential)
    }

    fn parse(get: &impl Fn(&str) -> Option<String>, credential: &str) -> Result<Self, String> {
        let minutes = integer(get, "SESSION_GENERATION_INTERVAL_MINUTES", 60)?;
        let minutes = if minutes <= 0 { 60 } else { minutes };
        if minutes > i64::MAX / 1_000_000_000 / 60 {
            return Err("SESSION_GENERATION_INTERVAL_MINUTES is too large for a duration".into());
        }
        let horizon = integer(get, "SESSION_GENERATION_HORIZON_MONTHS", 1)?.max(1);
        if horizon > 12 {
            return Err("SESSION_GENERATION_HORIZON_MONTHS must not exceed 12".into());
        }
        let generation = Schedule {
            enabled: enabled(get, "SESSION_GENERATION_WORKER_ENABLED")?,
            interval: Duration::from_secs(minutes as u64 * 60),
        };
        let reminder = schedule(get, "SESSION_REMINDER", 900)?;
        let notification = schedule(get, "PARENT_NOTIFICATION", 15)?;
        let private = schedule(get, "PRIVATE_REQUEST_CHAT", 5)?;
        let ahead = bounded(get, "SESSION_REMINDER_DAYS_AHEAD", 1, 30)?;
        let window = bounded(get, "SESSION_REMINDER_WINDOW_DAYS", 1, 7)?;
        let from = get("RESEND_FROM_EMAIL").unwrap_or_default();
        if !from.is_empty() && !valid_sender_address(&from) {
            return Err("RESEND_FROM_EMAIL is invalid".into());
        }
        let sender = if notification.enabled || private.enabled {
            Some(outbox_workers::Sender::new(
                &get("CHAT_SERVICE_URL").unwrap_or_else(|| "http://localhost:8083".into()),
                credential,
                &get("RESEND_API_KEY").unwrap_or_default(),
            )?)
        } else {
            None
        };
        Ok(Self {
            generation,
            reminder,
            notification,
            private,
            horizon,
            ahead,
            window,
            from,
            sender,
        })
    }

    pub fn start(self, db: PgPool) -> JoinSet<()> {
        let mut tasks = JoinSet::new();
        let Self {
            generation,
            reminder,
            notification,
            private,
            horizon,
            ahead,
            window,
            from,
            sender,
        } = self;
        if generation.enabled {
            let db = db.clone();
            tasks.spawn(async move {
                run(generation.interval, "session generation", || {
                    session_workers::generate(&db, horizon)
                })
                .await
            });
        }
        if reminder.enabled {
            let db = db.clone();
            tasks.spawn(async move {
                run(reminder.interval, "session reminder", || {
                    session_workers::remind(&db, ahead, window)
                })
                .await
            });
        }
        if let Some(sender) = sender {
            if notification.enabled {
                let (db, sender) = (db.clone(), sender.clone());
                tasks.spawn(async move {
                    run(notification.interval, "parent notification", || {
                        outbox_workers::notifications(&db, &sender, &from)
                    })
                    .await
                });
            }
            if private.enabled {
                tasks.spawn(async move {
                    run(private.interval, "private request chat", || {
                        outbox_workers::private_chat(&db, &sender)
                    })
                    .await
                });
            }
        }
        tasks
    }
}

async fn run<F, Fut>(interval: Duration, name: &'static str, pass: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), sqlx::Error>>,
{
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        if pass().await.is_err() {
            crate::http::log_error(&serde_json::json!({"msg":"worker pass failed","worker":name}));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(overrides: &[(&str, &str)]) -> Result<Config, String> {
        Config::parse(
            &|key| {
                overrides
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_string())
            },
            "test",
        )
    }
    #[test]
    fn defaults_and_explicit_disable() {
        let defaults = parse(&[]).unwrap();
        assert!(
            defaults.generation.enabled
                && defaults.reminder.enabled
                && defaults.notification.enabled
                && defaults.private.enabled
        );
        assert_eq!(defaults.generation.interval, Duration::from_secs(3600));
        assert_eq!(defaults.reminder.interval, Duration::from_secs(900));
        assert_eq!(defaults.notification.interval, Duration::from_secs(15));
        assert_eq!(defaults.private.interval, Duration::from_secs(5));
        let c = parse(&[
            ("SESSION_GENERATION_WORKER_ENABLED", "false"),
            ("SESSION_GENERATION_INTERVAL_MINUTES", "0"),
            ("SESSION_GENERATION_HORIZON_MONTHS", "-1"),
        ])
        .unwrap();
        assert!(!c.generation.enabled);
        assert_eq!(c.horizon, 1);
        assert_eq!(c.generation.interval, Duration::from_secs(3600));
    }
    #[test]
    fn invalid_config_rejected_even_if_disabled() {
        for (key, value) in [
            ("SESSION_GENERATION_HORIZON_MONTHS", "13"),
            ("SESSION_GENERATION_INTERVAL_MINUTES", "9999999999999"),
            ("SESSION_REMINDER_DAYS_AHEAD", "0"),
            ("SESSION_REMINDER_WINDOW_DAYS", "8"),
            ("PRIVATE_REQUEST_CHAT_INTERVAL_SECONDS", "3601"),
            ("PARENT_NOTIFICATION_INTERVAL_SECONDS", "0"),
            ("RESEND_FROM_EMAIL", "not-an-email"),
        ] {
            assert!(
                parse(&[("SESSION_REMINDER_WORKER_ENABLED", "false"), (key, value)]).is_err(),
                "{key}"
            );
        }
        assert!(valid_sender_address("KelolaKelas <notify@example.test>"));
        assert!(!valid_sender_address("a@example.test, b@example.test"));
    }
}
