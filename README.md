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
- **Giải mã chuẩn Zalo PC V2 & V1**:
  - Giải mã `.zl.zip` (V2: `SHA256(dkey)` + IV `"zie" + dkey[:13]`) và `.zip` (V1: `EVP_BytesToKey_MD5(SHA256(dkey))`), kiểm tra `ustar` TAR và giải nén an toàn chống path traversal.
  - Trên Windows đóng gói chạy thuần **Node.js** tích hợp sẵn (không cần cài Python hay OpenSSL CLI).
- **Trình phân tích dữ liệu tích hợp**:
  - Thống kê tổng quan hội thoại, phân bố loại tin nhắn, top người gửi, biểu đồ hoạt động theo ngày/giờ và định dạng tệp.
  - Duyệt hội thoại, tìm kiếm & lọc tin nhắn, soi JSON gốc, xuất **JSON / CSV (UTF-8 BOM) / TXT**, xem trước tệp `.zdb`/`.json`/ảnh (`.jxl` hỗ trợ decode PNG trực tiếp trên macOS).
- **Giao diện shadcn/ui phẳng Dark & White**:
  - Dựng trên chuẩn `shadcn/ui dashboard-01` với hai chế độ Dark (`#09090b`) và White (`#ffffff`), không sử dụng gradient, hỗ trợ macOS `hiddenInset` native và responsive từ `520px` đến desktop.

---

## Nền tảng & Định dạng hỗ trợ

| Thành phần | macOS (`arm64` / `x64`) | Windows (`x64`) |
| --- | --- | --- |
| Backend thực thi | Python 3 stdlib + OpenSSL + `sips` (kèm fallback Node.js) | Thuần Node.js 20 tích hợp sẵn |
| Định dạng backup | `.zl.zip` (V2), `.zip` (V1) | `.zl.zip` (V2), `.zip` (V1) |
| Cơ sở dữ liệu tin nhắn | `.zdb` (V4 NDJSON), `.zb` (V0 XOR) | `.zdb` (V4 NDJSON), `.zb` (V0 XOR) |
| Bộ cài phát hành | `.dmg`, `.pkg`, `.zip` | Setup `.exe` (NSIS), Portable `.exe`, `.msi` |

---

## Cài đặt nhanh

Tải bộ cài đặt cho **Windows** (`.exe` Setup, `.exe` Portable, `.msi`) hoặc **macOS** (`.dmg`, `.pkg`, `.zip`) tại trang **Releases**, hoặc xem chi tiết xử lý SmartScreen / Gatekeeper trong [docs/INSTALLERS.md](docs/INSTALLERS.md).

---

## Chạy phát triển & Build từ mã nguồn

```sh
cd electron_app
npm install
npm run build        # Kiểm tra TypeScript + build giao diện Vite
npm start            # Khởi chạy ứng dụng Electron
```

Đóng gói bộ cài đặt:
```sh
npm run build:mac         # Tạo .dmg, .pkg, .zip (macOS arm64)
npm run build:win         # Tạo Setup .exe & Portable .exe (Windows x64)
npm run build:installers  # Tạo toàn bộ bộ cài macOS & Windows .exe
```

---

## Tài liệu chi tiết

- [Hướng dẫn sử dụng từng bước](docs/USER_GUIDE.md)
- [Hướng dẫn cài đặt & Build bộ cài đặt](docs/INSTALLERS.md)
- [Kiến trúc hệ thống & IPC Contract](docs/ARCHITECTURE.md)
- [Lịch sử phiên bản (Changelog)](CHANGELOG.md)
- [Giấy phép MIT](LICENSE)

---

## Lưu ý miễn trừ trách nhiệm

Công cụ chỉ phục vụ mục đích sao lưu, khôi phục và kiểm tra dữ liệu cá nhân thuộc quyền sở hữu hợp pháp của người dùng trên thiết bị của chính mình.
