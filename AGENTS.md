# Agent Instructions for camera-ai-agents (VietSage Trạm lễ tân)

These instructions apply to all AI coding agents working in `camera-ai-agents`.

## 1. Execution & Communication Defaults

- **Strict Prompt Fidelity:** Implement exactly what was requested. Do not modify sibling repos (`fullstack-vietSage`), backend APIs, or web frontends unless explicitly requested.
- **Language:** Report results, status updates, and UI copy in concise Vietnamese.
- **Zero Unsolicited Publish:** Never run `git commit`, `git push`, `git tag`, `-Publish`, or `-UploadViaGh` without explicit user authorization.

## 2. Environment & Toolchain (Windows)

- Rust toolchain lives in `$env:USERPROFILE\.cargo\bin`. If `cargo` is missing from `PATH` in a shell session, prepend `$env:USERPROFILE\.cargo\bin` before invoking `cargo` or `scripts\release-prod.ps1`.
- **Required validation after Rust code changes:**
  1. `cargo clippy --lib --bins -- -D warnings` (must exit with 0 warnings/errors).
  2. `cargo test` (all integration tests in `tests/rust_suite.rs` must pass).
- Do not fail builds on `cargo clippy --all-targets` lints inside `tests/rust_suite.rs` unless you are actively refactoring tests.

## 3. Default Build & Packaging Profiles (No Need to Ask)

### A. Local Dev Mode
- Run via `.\run-dev.ps1` / `.\run-dev.cmd` (or `cargo build --features local-dev`).
- Defaults to `VIETSAGE_LOCAL_DEV=1`, `https://vietsage.localhost`, loopback port `18765`, runtime dir `.runtime-dev`, and Portless CA `~/.portless/ca.pem`.

### B. Build App / Đóng gói test máy khác (Default Portable Production Build)
When the user asks to **build the app for testing on another machine** ("build app để test máy khác", "đóng gói app", "build bản cài/portable"):
1. **Default Target Server:** Production (`https://vietsage.com` — `DEFAULT_BASE_URL` in `src/scanner/receiver_server.rs`), built cleanly **without** `--features local-dev` and with `VIETSAGE_LOCAL_DEV` unset.
2. **Default Version:** Keep the current `Cargo.toml` version (`-Bump current`) unless the user explicitly asks to bump `patch`/`minor`/`major` or specifies `-Version`.
3. **Run Release Script:**
   ```powershell
   $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
   Remove-Item Env:\VIETSAGE_LOCAL_DEV -ErrorAction SilentlyContinue
   .\scripts\release-prod.ps1 -Bump current
   ```
4. **Create Clean Portable `.zip` Package:**
   Assemble a clean staging directory (never copy dev `dist\camera_settings.json` or dev `dist\go2rtc\go2rtc.yaml` RTSP URLs!) containing:
   - `vietsage-station.exe` (from `target\release\vietsage-station.exe`)
   - `models\yolo26n.onnx`
   - `assets\bus-simulated.mp4`, `assets\bus.jpg`, `assets\vietsage-logo.png`
   - `go2rtc\go2rtc.exe`
   - Clean `go2rtc\go2rtc.yaml` (`api: listen "127.0.0.1:1984"`, `rtsp: listen "127.0.0.1:8554"`, `webrtc: listen ""`, `streams: {}`)
   Compress into `dist\release\v<Version>\vietsage-station-v<Version>-portable.zip` (and report path, size, SHA-256, and machine prerequisites such as `ffmpeg`/`ffprobe` in `PATH` if testing Camera RTSP/Video mẫu, and `HN212 Plugin` if testing CCCD scanner).

### C. Publishing to GitHub Releases
- Only run `.\scripts\release-prod.ps1 ... -Publish` (or `-UploadViaGh`) when the user explicitly requests pushing a release tag or publishing an auto-update.
- **Prompt to Publish After Improvements & Git Sync:** Whenever the agent finishes code improvements/fixes involving git `commit`/`push` or a Production build, it MUST proactively ask the user whether to bump the version and publish a new GitHub Release tag (`.\scripts\release-prod.ps1 -Bump patch -Notes "..." -Publish`) so other stations receive the latest update automatically via the built-in auto-updater. Never run `-Publish` without user confirmation.

## 4. Key Source Locations

- `src/main.rs`: Entrypoint, single-instance lock, `--silent`, `--camera-worker` mode.
- `src/scanner/receiver_server.rs`: Loopback Axum HTTP server (`127.0.0.1:8765`), auth lifecycle, `try_auto_bind_workstation`, logout cascade.
- `src/scanner/account_client.rs`: PKCE S256 login, password login, refresh rotation, hotel entitlements.
- `src/scanner/workstation_client.rs`: Workstation enrollment DPAPI, command polling, intake push, `is_local_dev_mode()`.
- `src/scanner/local_storage.rs`: `%APPDATA%\VietSage\Scanner` atomic storage & `DISCONNECT_MARKER`.
- `src/camera/`: ONNX CPU YOLO26n (`detector.rs`), tracker, isolated `--camera-worker`, `go2rtc` relay, `camera_settings.json` (`profiles.rs`), SQLite outbox.
- `src/ui/`: `eframe`/`egui` window (`station_window.rs`), camera tab (`camera_panel.rs`), theme (`theme.rs`).
- `src/updater.rs`: Production-only GitHub Release manifest & SHA-256 delta updater.
