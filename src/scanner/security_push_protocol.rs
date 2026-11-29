//! ZKTeco Security PUSH protocol builders and parsers.

use std::collections::HashMap;
use std::sync::LazyLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_JPEG_BYTES: usize = 1024 * 1024;

pub fn validate_pin(value: &str) -> Result<String, String> {
    let pin = value.trim();
    if pin.is_empty() || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("Invalid numeric PIN: '{value}'"));
    }
    Ok(pin.to_string())
}

pub fn sanitize_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if matches!(c, '\t' | '\r' | '\n') { ' ' } else { c })
        .collect();
    cleaned.chars().take(24).collect()
}

pub fn validate_jpeg(photo: &[u8], max_size: usize) -> Result<(), String> {
    if photo.is_empty() || photo.len() > max_size {
        return Err(format!(
            "Photo size {} bytes out of bounds (1..{max_size})",
            photo.len()
        ));
    }
    if photo.len() < 4 || !photo.starts_with(&[0xFF, 0xD8]) || !photo.ends_with(&[0xFF, 0xD9]) {
        return Err(
            "Photo missing valid JPEG SOI (0xFF 0xD8) or EOI (0xFF 0xD9) markers".to_string(),
        );
    }
    Ok(())
}

pub fn build_user_command(cmd_id: i64, pin: &str, name: &str) -> Result<String, String> {
    if cmd_id <= 0 {
        return Err(format!(
            "CmdID must be a positive non-zero integer, got: {cmd_id}"
        ));
    }
    let valid_pin = validate_pin(pin)?;
    let clean_name = sanitize_name(name);
    Ok(format!(
        "C:{cmd_id}:DATA UPDATE user CardNo=\tPin={valid_pin}\tPassword=\tGroup=0\tStartTime=0\tEndTime=0\tName={clean_name}\tPrivilege=0\tDisable=0"
    ))
}

pub fn build_biophoto_command(
    cmd_id: i64,
    pin: &str,
    photo: &[u8],
    max_size: usize,
) -> Result<String, String> {
    if cmd_id <= 0 {
        return Err(format!(
            "CmdID must be a positive non-zero integer, got: {cmd_id}"
        ));
    }
    let valid_pin = validate_pin(pin)?;
    validate_jpeg(photo, max_size)?;
    let encoded_b64 = STANDARD.encode(photo);
    let exact_size = encoded_b64.len();
    Ok(format!(
        "C:{cmd_id}:DATA UPDATE biophoto PIN={valid_pin}\tType=9\tNo=0\tIndex=0\tSize={exact_size}\tContent={encoded_b64}\tFormat=0\tPostBackTmpFlag=1"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushAck {
    pub cmd_id: i64,
    pub return_code: i64,
}

#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static ACK_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[&\s\n])ID=(\d+)(?:[&\s\n]|$)").expect("valid ack id regex"));
#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static ACK_RET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[&\s\n])Return=(-?\d+)(?:[&\s\n]|$)").expect("valid ack return regex")
});

pub fn parse_ack(body: &str) -> Option<PushAck> {
    if body.is_empty() {
        return None;
    }
    let cmd_id = ACK_ID_RE
        .captures(body)?
        .get(1)?
        .as_str()
        .parse::<i64>()
        .ok()?;
    let return_code = ACK_RET_RE
        .captures(body)?
        .get(1)?
        .as_str()
        .parse::<i64>()
        .ok()?;
    Some(PushAck {
        cmd_id,
        return_code,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedPushEvent {
    pub sn: String,
    pub pin: String,
    pub timestamp: String,
    pub verifytype: String,
    pub event_code: String,
    pub device_index: String,
    pub in_out_status: String,
    pub source_table: String,
    pub raw_line: String,
    pub raw_fields: HashMap<String, String>,
}

pub fn parse_rtlog_or_transaction(
    body_line: &str,
    sn: Option<&str>,
    source_table: &str,
) -> ParsedPushEvent {
    let line = body_line.trim().to_string();
    let fields: Vec<&str> = line.split('\t').collect();
    let mut raw_fields = HashMap::new();
    let is_kv = fields.iter().any(|f| f.contains('='));

    let (pin, timestamp, verifytype, event_code, device_index, in_out_status) = if is_kv {
        for f in &fields {
            if let Some((k, v)) = f.split_once('=') {
                raw_fields.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        let get_any = |keys: &[&str]| -> String {
            for k in keys {
                if let Some(v) = raw_fields.get(*k) {
                    if !v.is_empty() {
                        return v.clone();
                    }
                }
            }
            String::new()
        };
        (
            get_any(&["pin", "PIN", "user_id"]),
            get_any(&["time", "timestamp"]),
            get_any(&["verifytype", "verify_type"]),
            get_any(&["event", "eventcode", "status"]),
            raw_fields.get("index").cloned().unwrap_or_default(),
            raw_fields.get("inoutstatus").cloned().unwrap_or_default(),
        )
    } else {
        let pin_first = source_table.eq_ignore_ascii_case("ATTLOG");
        let pin = if fields.len() > 1 {
            fields[if pin_first { 0 } else { 1 }].to_string()
        } else {
            String::new()
        };
        let timestamp = if fields.len() > 1 {
            fields[if pin_first { 1 } else { 0 }].to_string()
        } else {
            String::new()
        };
        let verifytype = fields.get(2).copied().unwrap_or("").to_string();
        let event_code = fields.get(3).copied().unwrap_or("").to_string();
        let in_out_status = fields.get(4).copied().unwrap_or("").to_string();
        let device_index = fields.get(5).copied().unwrap_or("").to_string();
        for (idx, val) in fields.iter().enumerate() {
            raw_fields.insert(format!("col_{idx}"), (*val).to_string());
        }
        (
            pin,
            timestamp,
            verifytype,
            event_code,
            device_index,
            in_out_status,
        )
    };

    ParsedPushEvent {
        sn: sn.filter(|s| !s.is_empty()).unwrap_or("unknown").to_string(),
        pin,
        timestamp,
        verifytype,
        event_code,
        device_index,
        in_out_status,
        source_table: source_table.to_string(),
        raw_line: line,
        raw_fields,
    }
}

pub fn upload_response(path: &str, query: &HashMap<String, String>) -> String {
    if path == "/iclock/fdata" {
        return "OK".to_string();
    }
    let table = query.get("tablename").map(|s| s.as_str()).unwrap_or("");
    let count = query.get("count").map(|s| s.as_str()).unwrap_or("1");
    if !table.is_empty() {
        format!("{table}={count}")
    } else {
        "OK".to_string()
    }
}

pub fn mask_sn(sn: &str) -> String {
    let s = sn.trim();
    if s.is_empty() {
        "***".to_string()
    } else {
        let tail: String = s.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
        format!("***{tail}")
    }
}

pub fn mask_pin(pin: &str) -> String {
    mask_sn(pin)
}
