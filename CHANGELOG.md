# Lịch sử phiên bản (Changelog)

Mọi thay đổi đáng chú ý của dự án **Zalo Key Capture** đều được ghi nhận tại đây.

## [1.0.0] - 2026-12-27

### Hỗ trợ đa nền tảng macOS & Windows + Bộ cài đặt hoàn chỉnh
- **Backend thuần Node.js (`electron_app/backend/`)** cho Windows và bản đóng gói độc lập (không cần cài Python hay OpenSSL CLI):
  - `crypto_decrypt.js`: Giải mã stream AES-256-CBC cho backup Zalo V2 (`.zl.zip`) và V1 (`.zip`), kiểm tra chữ ký `ustar` và giải nén TAR thuần JS kèm chặn path traversal/symlink escape.
  - `mitm_proxy.js`: Proxy MITM thuần Node.js sử dụng `crypto` + `node-forge` sinh CA/leaf cert có cache & lock, xử lý `Transfer-Encoding: chunked`, `204`/`304`/`1xx`/`HEAD`, relay WebSocket `101 Switching Protocols`, ép `Accept-Encoding: gzip` + giải nén `gzip`/`deflate`.
  - `win_scanner.js`: Quét ứng dụng `Zalo.exe`, đọc `FileVersionInfo` và tiến trình `Get-CimInstance Win32_Process` (fallback `wmic`), tách UID từ `sh_zlast_uid` / `Database/_production`, tắt và mở lại cô lập đúng instance qua `taskkill /PID`.
  - `backup_analyzer.js`: Phân tích `.zdb`/`.zb`, truy vấn tin nhắn, xem trước tệp an toàn (hỗ trợ `.jxl` qua `sips` trên macOS và fallback mở Explorer trên Windows), xuất JSON/CSV (UTF-8 BOM)/TXT.
- **Đóng gói độc lập macOS & Windows + CI/CD**:
  - `main.js` tự động định tuyến `py_backend` trong `process.resourcesPath` cho bản macOS đóng gói (`.dmg`, `.pkg`, `.zip`) và backend thuần Node.js cho Windows (NSIS Setup `.exe`, Portable `.exe`, `.msi`).
  - Cập nhật UI đa nền tảng (`Windows (win32)` / `macOS (darwin)`, `Mở trong Explorer` / `Mở trong Finder`, hướng dẫn & placeholder theo hệ điều hành).
  - Thêm workflow GitHub Actions `.github/workflows/release-installers.yml` build tự động bộ cài đặt Windows & macOS.

## [0.9.0] - 2026-12-27

### Dashboard Panel & Trình phân tích dữ liệu giải mã
- Chuyển bố cục giao diện sang chuẩn **shadcn/ui `dashboard-01`** (`SidebarProvider`, `AppSidebar` `variant="inset"` `collapsible="icon"`, Sheet drawer cho màn hình nhỏ, `SiteHeader`, `SectionCards`).
- Đồng bộ cửa sổ macOS native (`titleBarStyle: "hiddenInset"`, `trafficLightPosition`, `nativeTheme.themeSource`, `.app-drag` / `.app-no-drag`).
- Thêm mô-đun **`zalo_analyzer.py`** và tab **Phân tích dữ liệu**:
  - **Tổng quan**: KPI hội thoại/tin nhắn/media và 5 biểu đồ thanh phẳng monochrome.
  - **Hội thoại & Tin nhắn**: Split-pane tìm kiếm, lọc theo loại tin nhắn/người gửi, sắp xếp, phân trang, xuất JSON/CSV/TXT, hộp thoại `<dialog>` soi chi tiết & JSON thô.
  - **Tệp & Media**: Lọc theo nhóm tệp, xem trước trực tiếp ảnh `.jxl` (decode PNG qua `sips`), tệp `.zdb`/text và binary hex.
- Tối ưu proxy MITM (`zalo_key_capture.py`): thêm lock sinh chứng chỉ đa luồng, sửa framing chunked/gzip, hỗ trợ WebSocket `101`, emit telemetry theo 4 giai đoạn.
- Sửa triệt để responsive từ `520px` đến desktop bằng `@container/main` và xử lý bọc URL `zcid=...` dài.

## [0.8.0] - 2026-12-27

### Ứng dụng Electron + React + shadcn/ui theo từng tài khoản
- Tạo **`zalo_scanner.py`** quét nhiều bản Zalo đã cài, đọc `Info.plist`, nhóm tiến trình đang chạy theo `(appPath, userDataDirArg)`, đọc `sh_zlast_uid` và tên hiển thị an toàn.
- Hỗ trợ bắt khóa cô lập từng tài khoản (`startKeySearch` / `cancelKeySearch`), tự động khôi phục Zalo về chế độ thường khi hoàn tất/hủy/hết giờ.
- Xây dựng giao diện React + Vite + Tailwind CSS v4 + shadcn/ui đơn sắc Dark (`#09090b`) và White (`#ffffff`), tuyệt đối không sử dụng gradient.

## [0.5.0] - 2026-12-27

### MITM Proxy bắt `dkey` tự động
- Tạo **`zalo_key_capture.py`** và **`zalo_key_gui.py`**: proxy MITM HTTPS cục bộ tự sinh CA/leaf cert bằng `openssl`, trích `dkey` từ `/api/login/getLoginInfo` và hỗ trợ lưu `captured_dkey.json`.

## [0.1.0] - 2026-12-26

### CLI giải mã lõi
- Tạo **`zalo_decrypt.py`**: công cụ dòng lệnh Python 3 stdlib giải mã file backup Zalo V2 (`.zl.zip`), V1 (`.zip`), file database cũ `.zb` (V0 XOR), đọc `.zdb` (V4 NDJSON), giải mã payload `getLoginInfo` và `zpw_enk`.
