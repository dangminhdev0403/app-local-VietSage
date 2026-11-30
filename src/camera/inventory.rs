//! Authoritative camera inventory sync tracking (`POST /api/camera-inventory/sync`).

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const INVENTORY_SYNC_INTERVAL: Duration = Duration::from_secs(25);
pub const INVENTORY_MAX_CAMERAS: usize = 500;
pub const INVENTORY_RETRY_DELAYS_SECONDS: &[u64] = &[2, 4, 8, 16, 25];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CameraInventoryStatus {
    Running,
    Connecting,
    Stopped,
    Error,
}

impl CameraInventoryStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "RUNNING",
            Self::Connecting => "CONNECTING",
            Self::Stopped => "STOPPED",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CameraInventoryItem {
    pub camera_id: String,
    pub name: String,
    pub status: CameraInventoryStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CameraInventoryPayload {
    pub cameras: Vec<CameraInventoryItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CameraInventorySnapshot {
    /// Authoritative snapshot of camera inventory (can be empty: `vec![]`).
    Valid(Vec<CameraInventoryItem>),
    /// Profile reading or parsing failed; MUST NOT send sync.
    ReadError,
}

pub struct CameraInventoryTracker {
    snapshot: Mutex<CameraInventorySnapshot>,
    dirty: AtomicBool,
    last_synced: Mutex<Option<Vec<CameraInventoryItem>>>,
    last_sync_time: Mutex<Option<Instant>>,
    sync_in_flight: AtomicBool,
    retry_count: AtomicU32,
    next_retry_at: Mutex<Option<Instant>>,
}

impl Default for CameraInventoryTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl CameraInventoryTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            snapshot: Mutex::new(CameraInventorySnapshot::ReadError),
            dirty: AtomicBool::new(false),
            last_synced: Mutex::new(None),
            last_sync_time: Mutex::new(None),
            sync_in_flight: AtomicBool::new(false),
            retry_count: AtomicU32::new(0),
            next_retry_at: Mutex::new(None),
        }
    }

    /// Update the authoritative snapshot from the UI or config reader.
    pub fn update_snapshot(&self, new_snapshot: CameraInventorySnapshot) {
        let mut guard = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard != new_snapshot {
            *guard = new_snapshot;
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// Mark as dirty (e.g. on new workstation connection/pairing).
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Reset sync state on logout/revocation.
    pub fn reset(&self) {
        *self
            .last_synced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .last_sync_time
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .next_retry_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.retry_count.store(0, Ordering::Release);
        self.dirty.store(true, Ordering::Release);
    }

    /// Determine if an inventory sync is due now.
    pub fn should_sync(&self, now: Instant) -> bool {
        if self.sync_in_flight.load(Ordering::Acquire) {
            return false;
        }

        // Never sync on read error
        let snapshot_guard = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let CameraInventorySnapshot::Valid(_) = *snapshot_guard else {
            return false;
        };

        // If backoff retry is active, wait until next_retry_at
        let next_retry = *self
            .next_retry_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(retry_at) = next_retry {
            if now < retry_at {
                return false;
            }
        }

        // Check if not yet synced at all
        let last_synced_guard = self
            .last_synced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last_synced_guard.is_none() {
            return true;
        }

        // Check if marked dirty (e.g. camera status changed, or newly paired/connected)
        if self.dirty.load(Ordering::Acquire) {
            return true;
        }

        // Check ~25s interval
        let last_time_guard = self
            .last_sync_time
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(last_time) = *last_time_guard {
            if now.saturating_duration_since(last_time) >= INVENTORY_SYNC_INTERVAL {
                return true;
            }
        } else {
            return true;
        }

        false
    }

    /// Acquire the right to perform a sync request (enforces serial sending).
    pub fn begin_sync(&self) -> Option<CameraInventoryPayload> {
        if self.sync_in_flight.swap(true, Ordering::AcqRel) {
            return None;
        }
        let snapshot_guard = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match *snapshot_guard {
            CameraInventorySnapshot::Valid(ref items) => {
                if items.len() > INVENTORY_MAX_CAMERAS {
                    // Do NOT truncate: omitted cameras would be retired by backend!
                    // Reject the full send when exceeding max supported inventory.
                    self.sync_in_flight.store(false, Ordering::Release);
                    None
                } else {
                    Some(CameraInventoryPayload {
                        cameras: items.clone(),
                    })
                }
            }
            CameraInventorySnapshot::ReadError => {
                self.sync_in_flight.store(false, Ordering::Release);
                None
            }
        }
    }

    /// Record a successful sync completion.
    pub fn record_success(&self, synced_cameras: Vec<CameraInventoryItem>, now: Instant) {
        // Hold snapshot lock while deciding whether dirty can be cleared so
        // concurrent updates arriving during the in-flight HTTP request are not swallowed.
        let snapshot_matches = {
            let guard = self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            matches!(&*guard, CameraInventorySnapshot::Valid(current) if current == &synced_cameras)
        };
        *self
            .last_synced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(synced_cameras);
        *self
            .last_sync_time
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(now);
        *self
            .next_retry_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.retry_count.store(0, Ordering::Release);
        self.dirty.store(!snapshot_matches, Ordering::Release);
        self.sync_in_flight.store(false, Ordering::Release);
    }

    /// Record a failure with backoff.
    pub fn record_failure(&self, now: Instant) {
        let attempts = self.retry_count.fetch_add(1, Ordering::AcqRel);
        let idx = (attempts as usize).min(INVENTORY_RETRY_DELAYS_SECONDS.len() - 1);
        let delay = Duration::from_secs(INVENTORY_RETRY_DELAYS_SECONDS[idx]);
        *self
            .next_retry_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(now + delay);
        self.sync_in_flight.store(false, Ordering::Release);
    }

    /// Release in flight if cancelled without calling success/failure.
    pub fn cancel_sync(&self) {
        self.sync_in_flight.store(false, Ordering::Release);
    }

    /// Check if inventory has been successfully synced at least once.
    pub fn has_synced_successfully(&self) -> bool {
        self.last_synced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Returns the current known status of a camera by its ID, if available in the snapshot.
    #[must_use]
    pub fn get_camera_status(&self, camera_id: &str) -> Option<CameraInventoryStatus> {
        let guard = self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            CameraInventorySnapshot::Valid(items) => {
                items.iter().find(|i| i.camera_id == camera_id).map(|i| i.status)
            }
            CameraInventorySnapshot::ReadError => None,
        }
    }
}
