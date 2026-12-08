//! Read-only station feed for newly submitted guest service requests.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::scanner::local_storage::atomic_write_bytes;
use crate::scanner::workstation_client::{ApiError, request_json};

pub(super) const CURSOR_FILE: &str = "service_alert_cursor.json";

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
struct Cursor {
    created_at: DateTime<Utc>,
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Alert {
    #[serde(flatten)]
    cursor: Cursor,
    room_number: String,
    urgent: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AlertBatch {
    alerts: Vec<Alert>,
    next_cursor: Cursor,
}

impl AlertBatch {
    pub(super) fn notice(&self) -> Option<(String, String, bool)> {
        if self.alerts.is_empty() {
            return None;
        }
        let urgent = self.alerts.iter().any(|alert| alert.urgent);
        let title = if urgent {
            "Yêu cầu khẩn cấp từ khách"
        } else {
            "Có yêu cầu dịch vụ mới"
        };
        let message = if self.alerts.len() == 1 {
            let room = self.alerts[0]
                .room_number
                .chars()
                .filter(|character| !character.is_control())
                .take(32)
                .collect::<String>();
            format!("Phòng {room} vừa gửi yêu cầu.")
        } else {
            format!(
                "Có {} yêu cầu mới. Xem hàng đợi trên VietSage.",
                self.alerts.len()
            )
        };
        Some((title.to_string(), message, urgent))
    }
}

#[derive(Deserialize, Serialize)]
struct SavedCursor {
    scope: String,
    cursor: Cursor,
}

pub(super) struct ServiceAlertFeed {
    path: PathBuf,
    saved: Option<SavedCursor>,
}

impl ServiceAlertFeed {
    pub(super) fn new(runtime_dir: &Path) -> Self {
        let path = runtime_dir.join(CURSOR_FILE);
        let saved = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        Self { path, saved }
    }

    pub(super) fn scope(base_url: &str, token: &str) -> String {
        let mut digest = Sha256::new();
        digest.update(base_url.as_bytes());
        digest.update([0]);
        digest.update(token.as_bytes());
        hex::encode(digest.finalize())
    }

    fn cursor_for(&self, scope: &str) -> Option<&Cursor> {
        self.saved
            .as_ref()
            .filter(|saved| saved.scope == scope)
            .map(|saved| &saved.cursor)
    }

    fn url(&self, base_url: &str, scope: &str) -> Result<Url, ApiError> {
        let mut url = Url::parse(&format!(
            "{}/api/biometric-workstations/service-alerts",
            base_url.trim_end_matches('/')
        ))
        .map_err(|_| ApiError::value("Địa chỉ VietSage không hợp lệ"))?;
        if let Some(cursor) = self.cursor_for(scope) {
            url.query_pairs_mut()
                .append_pair(
                    "after",
                    &cursor
                        .created_at
                        .to_rfc3339_opts(SecondsFormat::Millis, true),
                )
                .append_pair("afterId", &cursor.id);
        }
        Ok(url)
    }

    pub(super) fn poll(
        &self,
        base_url: &str,
        token: &str,
        scope: &str,
    ) -> Result<AlertBatch, ApiError> {
        let url = self.url(base_url, scope)?;
        let response = request_json(url.as_str(), "GET", Some(token), None, 5.0)?;
        let batch = serde_json::from_value(response)
            .map_err(|_| ApiError::value("Phản hồi thông báo của VietSage không hợp lệ"))?;
        self.validate_batch(scope, batch)
    }

    fn validate_batch(&self, scope: &str, batch: AlertBatch) -> Result<AlertBatch, ApiError> {
        let current = self.cursor_for(scope);
        let contents_valid = if let Some(mut previous) = current {
            batch.alerts.iter().all(|alert| {
                let valid = !alert.cursor.id.is_empty() && &alert.cursor > previous;
                previous = &alert.cursor;
                valid
            }) && &batch.next_cursor >= previous
        } else {
            batch.alerts.is_empty() && batch.next_cursor.id.is_empty()
        };
        contents_valid
            .then_some(batch)
            .ok_or_else(|| ApiError::value("Thứ tự thông báo của VietSage không hợp lệ"))
    }

    pub(super) fn accept(&mut self, scope: String, batch: AlertBatch) {
        if self.cursor_for(&scope) == Some(&batch.next_cursor) {
            return;
        }
        let saved = SavedCursor {
            scope,
            cursor: batch.next_cursor,
        };
        if let Ok(bytes) = serde_json::to_vec(&saved) {
            let _ = atomic_write_bytes(&self.path, &bytes);
        }
        self.saved = Some(saved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn batch(value: Value) -> Result<AlertBatch, serde_json::Error> {
        serde_json::from_value(value)
    }

    #[test]
    fn new_credentials_start_empty_and_saved_cursor_survives_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let origin = "https://example.test";
        let first = ServiceAlertFeed::scope(origin, "station secret");
        let mut feed = ServiceAlertFeed::new(directory.path());
        assert!(feed.url(origin, &first)?.query().is_none());

        let initial = batch(json!({
            "alerts": [],
            "nextCursor": { "createdAt": "2026-12-08T08:00:00.000Z", "id": "" }
        }))?;
        let initial = feed.validate_batch(&first, initial)?;
        feed.accept(first.clone(), initial);
        let feed = ServiceAlertFeed::new(directory.path());
        assert_eq!(
            feed.url(origin, &first)?
                .query_pairs()
                .find(|(key, _)| key == "afterId")
                .map(|(_, value)| value.into_owned()),
            Some(String::new())
        );
        assert!(
            feed.url(origin, &ServiceAlertFeed::scope(origin, "different"))?
                .query()
                .is_none()
        );
        assert!(
            feed.url(
                origin,
                &ServiceAlertFeed::scope("https://different.test", "station secret")
            )?
            .query()
            .is_none()
        );
        assert!(
            !fs::read_to_string(directory.path().join(CURSOR_FILE))?.contains("station secret")
        );
        Ok(())
    }

    #[test]
    fn ordered_batch_advances_once_and_uses_urgent_notice() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let mut feed = ServiceAlertFeed::new(directory.path());
        let initial = batch(json!({
            "alerts": [],
            "nextCursor": { "createdAt": "2026-12-08T08:00:00.000Z", "id": "" }
        }))?;
        feed.accept("scope".to_string(), initial);
        let response = json!({
            "alerts": [
                { "createdAt": "2026-12-08T08:00:00.000Z", "id": "req-a", "roomNumber": "101", "urgent": false },
                { "createdAt": "2026-12-08T08:00:00.000Z", "id": "req-b", "roomNumber": "206", "urgent": true }
            ],
            "nextCursor": { "createdAt": "2026-12-08T08:00:00.000Z", "id": "req-b" }
        });
        let alerts = feed.validate_batch("scope", batch(response.clone())?)?;
        assert_eq!(
            alerts.notice(),
            Some((
                "Yêu cầu khẩn cấp từ khách".to_string(),
                "Có 2 yêu cầu mới. Xem hàng đợi trên VietSage.".to_string(),
                true
            ))
        );
        feed.accept("scope".to_string(), alerts);
        assert!(feed.validate_batch("scope", batch(response)?).is_err());
        Ok(())
    }
}
