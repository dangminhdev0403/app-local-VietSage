# VietSage · Trạm lễ tân

Ứng dụng Windows hợp nhất **Máy quét CCCD (HN-212)** và **Camera đếm lượt (ONNX Runtime CPU)** trong một cửa sổ chung có khay hệ thống, tách tiến trình camera độc lập để sự cố camera không làm gián đoạn luồng quét CCCD.

## Kiến trúc mã nguồn

```text
main.py                    Điểm chạy chính (khay hệ thống, single-instance, cửa sổ hợp nhất)
app/
  station_window.py        Cửa sổ chính 2 tab in-place: Máy quét CCCD & Camera
  scanner/                 Backend Máy quét CCCD HN-212, PKCE kết nối trạm/tài khoản, DPAPI, HTTP 127.0.0.1:8765
  camera/
    detector.py            ONNX Runtime CPU detector (YOLO26n NMS-free, không cần PyTorch/CUDA)
    tracker.py             Pure-NumPy ByteTrack-style multi-object tracker
    worker.py              Tiến trình con độc lập chạy FFmpeg + ONNX + Tracker
    capture.py             Quản lý vòng đời tiến trình camera & kiểm tra RTSP (ffprobe)
    runtime.py             Bộ đếm lượt + ghi sự kiện bền vào SQLite outbox
    outbox.py              Hàng đợi SQLite ngoại tuyến (UUID ổn định, backoff 1s..300s)
    profiles.py            Lưu cấu hình camera, mã hóa URL RTSP bằng Windows DPAPI
    relay.py               Đăng ký luồng RTSP vào go2rtc cục bộ (127.0.0.1:1984 / :8554)
    panel.py               Giao diện tab Camera nhúng trực tiếp trong cửa sổ chính
models/yolo26n.onnx        Mô hình YOLO26n NMS-free (9.44 MB)
assets/                    Tệp mẫu chạy thử chế độ Video mẫu
go2rtc/                    Relay RTSP cục bộ
tests/                     Bộ kiểm thử hợp nhất (Scanner + Camera ONNX + Outbox + UI)
```

## Chạy và kiểm thử trên Windows

```powershell
# Chạy ứng dụng hợp nhất
.\.venv\Scripts\python.exe main.py

# Chạy toàn bộ bộ kiểm thử
.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
```

- Dữ liệu ghép nối trạm, tài khoản (DPAPI) và hàng đợi sự kiện camera (`camera_outbox.db`) lưu tại `%APPDATA%\VietSage\Scanner` (hoặc `VIETSAGE_RUNTIME_DIR`).
- Cấu hình camera lưu tại `camera_settings.json`.
- Cần có `ffmpeg.exe` và `ffprobe.exe` trong `PATH` để chạy luồng camera RTSP / Video mẫu / Phone.
