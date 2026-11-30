//! Live WebRTC camera session management, SDP negotiation, and lifecycle tracking.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::thread;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::camera::inventory::{CameraInventoryStatus, CameraInventoryTracker};
use crate::camera::relay::{exchange_sdp, stream_name};

pub const ERROR_SOURCE_UNAVAILABLE: &str = "SOURCE_UNAVAILABLE";
pub const ERROR_NEGOTIATION_FAILED: &str = "NEGOTIATION_FAILED";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveCameraSessionItem {
    pub session_id: String,
    pub camera_code: String,
    pub offer_sdp: String,
    pub expires_at: String, // RFC 3339 UTC
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionPhase {
    Negotiating,
    Answered { answer_sdp: String },
    Failed { error_code: String },
    Closed,
}

#[derive(Debug, Clone)]
pub struct ManagedSession {
    pub session_id: String,
    pub camera_code: String,
    pub offer_sdp: String,
    pub expires_at: DateTime<Utc>,
    pub phase: SessionPhase,
}

pub trait LiveAnswerSubmitter: Send + Sync {
    fn submit_live_answer(
        &self,
        session_id: &str,
        token: &str,
        answer_sdp: Option<&str>,
        error_code: Option<&str>,
    ) -> Result<serde_json::Value, String>;

    fn is_token_valid(&self, token: &str) -> bool;
}

pub type SdpExchanger = Arc<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>;

pub struct LiveSessionManager {
    sessions: Arc<Mutex<HashMap<String, ManagedSession>>>,
    inventory_tracker: Option<Arc<CameraInventoryTracker>>,
    submitter: Arc<Mutex<Option<Arc<dyn LiveAnswerSubmitter>>>>,
    custom_exchanger: Option<SdpExchanger>,
}

impl LiveSessionManager {
    #[must_use]
    pub fn new(inventory_tracker: Option<Arc<CameraInventoryTracker>>) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            inventory_tracker,
            submitter: Arc::new(Mutex::new(None)),
            custom_exchanger: None,
        }
    }

    #[must_use]
    pub fn with_submitter(self, submitter: Arc<dyn LiveAnswerSubmitter>) -> Self {
        *self
            .submitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(submitter);
        self
    }

    pub fn set_submitter(&self, submitter: Arc<dyn LiveAnswerSubmitter>) {
        *self
            .submitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(submitter);
    }

    #[must_use]
    pub fn with_custom_exchanger(mut self, exchanger: SdpExchanger) -> Self {
        self.custom_exchanger = Some(exchanger);
        self
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|s| s.phase != SessionPhase::Closed)
            .count()
    }

    pub fn get_session_phase(&self, session_id: &str) -> Option<SessionPhase> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(session_id)
            .map(|s| s.phase.clone())
    }

    pub fn close_all(&self) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for session in guard.values_mut() {
            session.phase = SessionPhase::Closed;
        }
        guard.clear();
    }

    pub fn handle_sessions(
        &self,
        desired: Vec<LiveCameraSessionItem>,
        token: &str,
        now: DateTime<Utc>,
    ) {
        let Some(submitter) = self
            .submitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return;
        };

        let desired_ids: HashSet<&str> = desired.iter().map(|s| s.session_id.as_str()).collect();

        // 1. Prune removed or expired sessions
        {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|id, session| {
                if !desired_ids.contains(id.as_str()) || now >= session.expires_at {
                    session.phase = SessionPhase::Closed;
                    false
                } else {
                    true
                }
            });
        }

        // 2. Identify new sessions to negotiate
        for item in desired {
            let Ok(parsed_dt) = DateTime::parse_from_rfc3339(&item.expires_at) else {
                continue;
            };
            let expires_at = parsed_dt.with_timezone(&Utc);
            if now >= expires_at {
                continue;
            }

            let is_new = {
                let mut guard = self
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(existing) = guard.get(&item.session_id) {
                    if matches!(existing.phase, SessionPhase::Negotiating | SessionPhase::Answered { .. }) {
                        false
                    } else {
                        guard.insert(
                            item.session_id.clone(),
                            ManagedSession {
                                session_id: item.session_id.clone(),
                                camera_code: item.camera_code.clone(),
                                offer_sdp: item.offer_sdp.clone(),
                                expires_at,
                                phase: SessionPhase::Negotiating,
                            },
                        );
                        true
                    }
                } else {
                    guard.insert(
                        item.session_id.clone(),
                        ManagedSession {
                            session_id: item.session_id.clone(),
                            camera_code: item.camera_code.clone(),
                            offer_sdp: item.offer_sdp.clone(),
                            expires_at,
                            phase: SessionPhase::Negotiating,
                        },
                    );
                    true
                }
            };

            if is_new {
                let session_id = item.session_id.clone();
                let camera_code = item.camera_code.clone();
                let offer_sdp = item.offer_sdp;
                let sessions_ref = Arc::clone(&self.sessions);
                let tracker = self.inventory_tracker.clone();
                let exchanger = self.custom_exchanger.clone();
                let submitter_clone = Arc::clone(&submitter);
                let token_string = token.to_string();

                // Process negotiation asynchronously without blocking the polling loop
                thread::spawn(move || {
                    if !submitter_clone.is_token_valid(&token_string) {
                        return;
                    }

                    let is_running = match tracker.as_ref() {
                        Some(t) => {
                            t.get_camera_status(&camera_code)
                                == Some(CameraInventoryStatus::Running)
                        }
                        None => true,
                    };

                    if !is_running {
                        {
                            let mut guard = sessions_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(s) = guard.get_mut(&session_id) {
                                s.phase = SessionPhase::Failed {
                                    error_code: ERROR_SOURCE_UNAVAILABLE.to_string(),
                                };
                            }
                        }
                        let _ = submitter_clone.submit_live_answer(
                            &session_id,
                            &token_string,
                            None,
                            Some(ERROR_SOURCE_UNAVAILABLE),
                        );
                        return;
                    }

                    let Ok(stream) = stream_name(&camera_code) else {
                        {
                            let mut guard = sessions_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(s) = guard.get_mut(&session_id) {
                                s.phase = SessionPhase::Failed {
                                    error_code: ERROR_SOURCE_UNAVAILABLE.to_string(),
                                };
                            }
                        }
                        let _ = submitter_clone.submit_live_answer(
                            &session_id,
                            &token_string,
                            None,
                            Some(ERROR_SOURCE_UNAVAILABLE),
                        );
                        return;
                    };

                    let result = if let Some(ref custom) = exchanger {
                        custom(&stream, &offer_sdp)
                    } else {
                        exchange_sdp(&stream, &offer_sdp)
                    };

                    match result {
                        Ok(answer_sdp) => {
                            {
                                let mut guard = sessions_ref
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(s) = guard.get_mut(&session_id) {
                                    s.phase = SessionPhase::Answered {
                                        answer_sdp: answer_sdp.clone(),
                                    };
                                }
                            }
                            let _ = submitter_clone.submit_live_answer(
                                &session_id,
                                &token_string,
                                Some(&answer_sdp),
                                None,
                            );
                        }
                        Err(_) => {
                            {
                                let mut guard = sessions_ref
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(s) = guard.get_mut(&session_id) {
                                    s.phase = SessionPhase::Failed {
                                        error_code: ERROR_NEGOTIATION_FAILED.to_string(),
                                    };
                                }
                            }
                            let _ = submitter_clone.submit_live_answer(
                                &session_id,
                                &token_string,
                                None,
                                Some(ERROR_NEGOTIATION_FAILED),
                            );
                        }
                    }
                });
            }
        }
    }
}
