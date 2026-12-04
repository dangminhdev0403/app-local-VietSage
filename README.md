# VietSage · Trạm lễ tân (Pure Rust)

Ứng dụng Windows viết 100% bằng **Rust (`egui` / `eframe` + `ort` ONNX Runtime CPU + `axum` + `rusqlite`)**, hợp nhất **Máy quét CCCD (HN-212)** và **Camera đếm lượt (ONNX Runtime CPU)** trong một tệp thực thi duy nhất có khay hệ thống, tách tiến trình camera độc lập (`--camera-worker`) để sự cố camera không bao giờ làm gián đoạn luồng quét CCCD.

> Bản mã nguồn Python trước khi chuyển đổi được lưu nguyên vẹn ở nhánh `backup-python`.

## Kiến trúc mã nguồn

```text
Cargo.toml                       Cấu hình Cargo (zero Python, zero Node/WebView2, zero OpenCV)
src/
  main.rs                        Điểm chạy chính (single-instance, khay hệ thống, chế độ --camera-worker)
  lib.rs                         Thư viện lõi cho kiểm thử tích hợp
  scanner/
    receiver_server.rs           Axum HTTP loopback server (127.0.0.1:8765) kiểm tra Host/Origin/Sec-Fetch-Site
    headless_scanner.rs          Bộ ghép dữ liệu CCCD HN-212 trên RAM (exact-once, chống trộn khách)
    hn212_client.rs              WebSocket client localhost-only (giới hạn frame 1 MiB, ping/pong)
    pkce_flow.rs                 PKCE S256 & callback server tạm trên 127.0.0.1:0
    workstation_client.rs        Xác thực trạm DPAPI, polling lệnh & đẩy sự kiện nhận diện / camera outbox
    local_secrets.rs             Mã hóa Windows DPAPI (CryptProtectData / CryptUnprotectData)
    local_storage.rs             Thư mục %APPDATA%\VietSage\Scanner, ghi nguyên tử & migration 1 lần
    face_device_settings.rs      Cấu hình thiết bị SenseFace & khóa giao tiếp DPAPI
    security_push_protocol.rs    Giao thức ZKTeco Security PUSH (user, biophoto, ACK, RTLOG/ATTLOG)
    security_push_store.rs       Hàng đợi & spool sự kiện SQLite (rusqlite bundled)
    security_push_server.rs      HTTPS listener LAN tùy chọn (rustls)
  camera/
    detector.rs                  ONNX Runtime CPU detector (YOLO26n NMS-free, pure-Rust letterbox)
    tracker.rs                   Pure-Rust two-stage ByteTrack-style multi-object tracker
    worker.rs                    Tiến trình con độc lập (--camera-worker): FFmpeg RGB24 + scrcpy pipe + ONNX + HSV
    capture.rs                   Quản lý vòng đời tiến trình camera & kiểm tra RTSP (ffprobe)
    runtime.rs                   Bộ đếm AppearanceCounter / PhonePresenceCounter + SQLite outbox
    outbox.rs                    Hàng đợi SQLite ngoại tuyến (UUID ổn định, backoff 1s..300s)
    profiles.rs                  Lưu cấu hình camera_settings.json (mã hóa URL RTSP bằng Windows DPAPI)
    relay.rs                     Đăng ký luồng RTSP vào go2rtc cục bộ (127.0.0.1:1984 / :8554)
    geometry.rs                  Tọa độ 960x540, vùng đếm và đường dẫn tài nguyên
  ui/
    theme.rs                     Bảng màu VietSage & font Segoe UI tiếng Việt
    station_window.rs            Cửa sổ eframe 2 tab in-place + Windows tray icon + tự khởi động
    camera_panel.rs              Giao diện tab Camera (danh sách, live texture, khoanh vùng đếm, modal cấu hình)
models/yolo26n.onnx              Mô hình YOLO26n NMS-free (9.44 MB)
assets/                          Tệp mẫu chạy thử chế độ Video mẫu
tests/rust_suite.rs              Bộ kiểm thử tích hợp Rust (DPAPI, HTTP, PUSH, Outbox, ONNX CPU)
```

## Build, chạy và kiểm thử trên Windows

```powershell
# Chạy toàn bộ bộ kiểm thử tích hợp
cargo test

# Build bản phát hành tối ưu (tạo target/release/vietsage-station.exe + onnxruntime.dll)
cargo build --release

# Chạy ứng dụng
.\target\release\vietsage-station.exe

# Chạy bản Local Dev kết nối VietSage Portless (https://vietsage.localhost)
# Mặc định bật Auto-Reload (tự build lại & khởi động lại khi lưu file trong src/ hoặc Cargo.toml),
# tách cổng (18765), thư mục dữ liệu (.runtime-dev) và tự nạp CA Portless (~/.portless/ca.pem).
# Có thể double-click trực tiếp run-dev.cmd trong Explorer.
.\run-dev.cmd

# Chạy 1 lần không watch, hoặc trỏ trực tiếp tới Next.js HTTP local (không qua Portless)
.\run-dev.ps1 -Once
.\run-dev.ps1 -BaseUrl http://localhost:3000
```

- Trên app, chọn **Ghép trạm với khách sạn**, rồi chọn khách sạn trên web VietSage. Trạm dùng quyền của thiết bị và tự kết nối lại sau khi khởi động.
- Thông tin xác thực của trạm (DPAPI) và hàng đợi sự kiện Camera (`camera_outbox.db`) lưu tại `%APPDATA%\VietSage\Scanner` (hoặc `VIETSAGE_RUNTIME_DIR`).
- Cấu hình camera lưu tại `camera_settings.json`.
- Để đếm lượt xuất hiện, chọn nguồn **RTSP**, nhập URL của camera hoặc đầu ghi, thử kết nối, lưu rồi bấm **Bắt đầu**. PC chạy trạm cần truy cập được địa chỉ RTSP. Hồ sơ dùng nguồn chụp cửa sổ cũ cần nhập URL RTSP và khoanh lại vùng đếm sau khi đổi nguồn.
- Cần có `ffmpeg.exe` và `ffprobe.exe` trong `PATH` để chạy luồng camera RTSP / Video mẫu / Phone.

## Ảnh theo lượt đếm

- Khi camera đã đồng bộ lên đúng khách sạn trên VietSage, mở cấu hình camera trên trạm và bật **Chụp ảnh lượt đếm**. Để ghi riêng lượt vào và ra, chọn chế độ đếm qua vạch và cấu hình hướng vào.
- Ảnh lưu trên máy lễ tân dưới `Desktop\VietSage\images`, theo tên phòng đã gán trên web hoặc tên camera và ngày chụp. Ví dụ `phong-101\2026-11-30`. Nếu Desktop nằm trong thư mục đồng bộ, trạm dùng thư mục cục bộ và tạo lối tắt VietSage ngoài Desktop khi có thể.
- Mở nhật ký camera trên VietSage từ máy lễ tân và chọn **Xem ảnh** ở lượt cần kiểm tra. Trình duyệt có thể yêu cầu quyền kết nối với trạm trên máy này.
- Trạm tự dọn ảnh do trạm quản lý sau 30 ngày. Để xem lại bản sao, giữ tên file gốc và chép vào thư mục `khoi-phuc` bên trong thư mục phòng/camera. Lần mở lại đầu tiên đăng ký ảnh khôi phục và bắt đầu thời hạn 30 ngày.

## Cập nhật phiên bản (chỉ Production)

- Chế độ `local-dev` và bản debug **tắt hoàn toàn** kiểm tra/tải/đẩy cập nhật.
- Bản Production tự kiểm tra `latest.json` từ GitHub Releases (xác minh HTTPS + SHA-256 từng tệp thay đổi, bảo toàn `camera_settings.json`, `go2rtc/go2rtc.yaml` và dữ liệu `%APPDATA%`).
- Đóng gói và đẩy bản cập nhật Production:

```powershell
# Đóng gói local vào dist\ và dist\release\vX.Y.Z\ (không bật local-dev)
.\scripts\release-prod.ps1 -Bump patch -Notes "Mô tả thay đổi"

# Hoặc build + commit version + đẩy tag để GitHub Actions tự phát hành Release
.\scripts\release-prod.ps1 -Bump patch -Notes "Mô tả thay đổi" -Publish
```
