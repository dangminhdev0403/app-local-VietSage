# VietSage Station Rules (`camera-ai-agents`)

Canonical engineering, security, and packaging rules for the VietSage Trạm lễ tân Windows Desktop App.

## 1. Repository & Boundary Rules

- `camera-ai-agents` owns only the Windows Desktop App (`vietsage-station.exe`). Backend auth/workstation APIs and web portals live in `fullstack-vietSage`.
- Never place untracked runtime artifacts, DPAPI secrets, personal RTSP credentials, or `.runtime-dev/` inside source files or distributable archives.
- Keep `README.md`, `AGENTS.md`, `RULES.md`, and `scripts/release-prod.ps1` aligned with actual build behavior.

## 2. Security & Auth Invariants

1. **Production HTTPS Enforcement:** Production builds (`!cfg!(debug_assertions) && !cfg!(feature = "local-dev")`) must have `is_local_dev_mode() == false`, disallow `http://` and loopback hosts for VietSage server URLs, and default `DEFAULT_BASE_URL` to `https://vietsage.com`.
2. **Loopback Server Security:** Local HTTP receiver (`127.0.0.1:8765`) must keep strict `Host`, `Origin`, and `Sec-Fetch-Site` validation.
3. **Auto-Bind Safety:**
   - Auto-bind after login (`try_auto_bind_workstation`) must always pass `replaceExisting = false` so it never silently steals an active workstation from another PC (show 409 conflict UI instead).
   - Auto-bind must work uniformly for every role holding station permissions (`SUPER_ADMIN`, `TENANT_OWNER`, `HOTEL_MANAGER`, `HOTEL_FRONTDESK`).
   - Explicit disconnect ("Ngắt kết nối trạm") writes `DISCONNECT_MARKER` (`.workstation_disconnected`) and blocks auto-bind until the user explicitly reconnects.
   - Explicit account logout (`logout_account_and_disconnect`) clears local session/workstation artifacts (`account.dpapi`, `workstation.dpapi`, queues) and removes `DISCONNECT_MARKER` so the next login can auto-bind cleanly.
4. **Secret Protection:** All account tokens, workstation tokens, and RTSP direct URLs must be encrypted at rest via Windows DPAPI (`local_secrets.rs`).

## 3. Updater & Packaging Rules

1. **Dev Isolation:** The self-updater (`src/updater.rs`) must remain strictly disabled in debug builds, `--features local-dev`, and when `VIETSAGE_LOCAL_DEV=1`.
2. **Config Preservation:** Updates and installers must never overwrite user `camera_settings.json`, `go2rtc/go2rtc.yaml`, or `%APPDATA%\VietSage\Scanner`.
3. **Clean Portable Distribution:**
   - Any portable `.zip` distributed for testing on another PC must be built in clean Production Release mode (`release-prod.ps1` without `local-dev`).
   - Exclude dev `dist\camera_settings.json` (which contains local dev profiles) and sanitize `go2rtc\go2rtc.yaml` to empty `streams: {}` while keeping the file present (required by `camera_panel.rs` `ensure_relay()`).
   - Required bundled files: `vietsage-station.exe`, `models\yolo26n.onnx`, `assets\bus-simulated.mp4`, `assets\bus.jpg`, `assets\vietsage-logo.png`, `go2rtc\go2rtc.exe`, and clean `go2rtc\go2rtc.yaml`.

## 4. Code & UI Standards

- Use clean, natural Vietnamese for all UI labels, alerts, modals, and error messages; normalize raw HTTP/network/Rust errors before displaying to users.
- Zero compiler warnings and zero clippy warnings on `cargo clippy --lib --bins -- -D warnings`.
- Never alter `Cargo.toml` dependencies or bump versions without task requirement or user request.
