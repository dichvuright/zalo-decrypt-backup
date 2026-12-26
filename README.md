# Zalo Key Capture — Công cụ bắt khóa & giải mã backup Zalo PC

Ứng dụng desktop đa nền tảng (**macOS** & **Windows**) hỗ trợ quét ứng dụng Zalo PC đang cài đặt, bắt khóa mã hóa (`dkey`) an toàn qua proxy MITM nội bộ, giải mã tệp sao lưu `.zl.zip` (V2) / `.zip` (V1) và phân tích dữ liệu tin nhắn, hội thoại, tệp & media hoàn toàn ngoại tuyến.

---

## Tính năng nổi bật

- **Hoạt động 100% cục bộ**: Mọi thao tác quét, bắt khóa, giải mã và đọc dữ liệu đều thực hiện trên máy cá nhân, không gửi thông tin ra bên ngoài.
- **Quét máy & Cô lập đa tài khoản**:
  - Tự nhận diện tất cả phiên bản Zalo trên **macOS** (`/Applications/Zalo*.app`, `~/Applications/Zalo*.app`) và **Windows** (`%LOCALAPPDATA%\Programs\Zalo*`, `Program Files`, `Zalo.exe`).
  - Hỗ trợ nhiều profile (`--user-data-dir`) và tự cô lập PID theo từng instance để không làm gián đoạn các phiên bản Zalo khác đang chạy.
- **Bắt `dkey` tự động qua MITM Proxy**:
  - Hỗ trợ chứng chỉ động theo host có đồng bộ luồng, xử lý `chunked`/`gzip`/`deflate`, `204`/`304`, và WebSocket `101 Switching Protocols`.
  - Hiển thị tiến trình 4 giai đoạn, telemetry kết nối, hỗ trợ hủy sạch và tự động khôi phục Zalo về chế độ thường.
