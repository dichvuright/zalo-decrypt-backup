# Kiến trúc hệ thống (Architecture)

**Zalo Key Capture** là ứng dụng desktop đa nền tảng (macOS & Windows) giúp quét trạng thái Zalo PC, thu thập khóa mã hóa (`dkey`) cục bộ qua proxy MITM có kiểm soát, giải mã file sao lưu (`.zl.zip` / `.zip`) và phân tích dữ liệu tin nhắn/media ngoại tuyến.

---

## 1. Thành phần chính

| Lớp | Công nghệ | Vai trò |
| :--- | :--- | :--- |
| **Desktop Shell** | Electron 33 (`main.js`, `preload.js`) | Quản lý cửa sổ (`hiddenInset` trên macOS, `nativeTheme`), `contextIsolation: true`, hộp thoại hệ thống, điều phối IPC & chọn backend theo OS. |
| **Giao diện (UI)** | React 19, TypeScript, Vite 6, Tailwind CSS v4, shadcn/ui (`dashboard-01`) | Giao diện phẳng đơn sắc Dark/White (0 gradient), responsive từ `520px` đến desktop bằng `@container/main`, Sheet drawer trên màn hình nhỏ. |
| **Backend Windows / Đóng gói thuần Node** | Node.js stdlib (`crypto`, `net`, `tls`, `zlib`) + `node-forge` (`electron_app/backend/*.js`) | Chạy trực tiếp trên Windows không cần cài Python hay OpenSSL CLI (`crypto_decrypt.js`, `mitm_proxy.js`, `win_scanner.js`, `backup_analyzer.js`). |
| **Backend macOS Python** | Python 3 stdlib + `openssl` + `sips` (`zalo_scanner.py`, `zalo_key_capture.py`, `zalo_decrypt.py`, `zalo_analyzer.py`) | Quét `.app`/LevelDB/SQLite read-only, proxy MITM, giải mã backup, chuyển đổi `.jxl` sang PNG xem trước trực tiếp. |

---

## 2. Cấu trúc thư mục

```text
.
├── zalo_decrypt.py                # Thuật toán giải mã lõi V2/V1/zb/zdb/login-resp/api-data
├── zalo_key_capture.py            # Proxy MITM Python (CertFactory, QuietServer, try_extract_dkey_info)
├── zalo_scanner.py                # Quét Zalo macOS, cô lập PID, điều phối capture/inspect/decrypt
├── zalo_analyzer.py               # Phân tích thư mục giải nén, truy vấn tin nhắn, preview .jxl, xuất file
├── .github/workflows/
│   └── release-installers.yml     # CI/CD build bộ cài đặt Windows & macOS
├── docs/                          # Tài liệu kiến trúc, cài đặt & hướng dẫn người dùng
└── electron_app/
    ├── main.js                    # Electron main process & định tuyến Dual Backend
    ├── preload.js                 # contextBridge phơi bày window.zkc an toàn
    ├── package.json               # Scripts build, phụ thuộc & cấu hình electron-builder
    ├── backend/                   # Backend thuần Node.js cho Windows / bản đóng gói
    │   ├── crypto_decrypt.js      # AES-256-CBC stream + TAR parser thuần JS
    │   ├── mitm_proxy.js          # Proxy MITM + node-forge CA/leaf cert + WebSocket relay
    │   ├── win_scanner.js         # Quét Zalo.exe, PowerShell process tree, taskkill cô lập
    │   └── backup_analyzer.js     # Phân tích .zdb/.zb, query, preview, export JSON/CSV/TXT
    └── src/                       # Mã nguồn React + TypeScript + shadcn/ui dashboard-01
        ├── App.tsx                # Điều phối state theo từng accountId & điều hướng 4 view
        ├── types/zkc.ts           # Định nghĩa TypeScript cho toàn bộ IPC contract
        └── components/            # AppSidebar, SiteHeader, AccountCard, AnalyzerView, GuideView...
```

---

## 3. Luồng dữ liệu & Cô lập tiến trình

### 3.1. Quét máy & Cô lập instance

```mermaid
flowchart TD
    UI["React UI (Overview)"] -->|"window.zkc.scanMachine()"| MAIN["Electron main.js"]
    MAIN -->|"darwin + Python sẵn có"| PYSCAN["zalo_scanner.py scan"]
    MAIN -->|"win32 hoặc thiếu Python"| WINSCAN["backend/win_scanner.js"]
    PYSCAN -->|"Đọc Info.plist, ps, LevelDB, Storage.db RO"| RES["Trả apps[] và accounts[] theo (appPath, userDataDirArg)"]
    WINSCAN -->|"Đọc Zalo.exe, CimInstance Win32_Process, LevelDB"| RES
```

- Mỗi tài khoản hoặc bản Zalo riêng có `accountId` định danh duy nhất được băm từ `(appPath, userDataDirArg, dataDir, uid)`.
- Khi bắt khóa trên một thẻ tài khoản, backend chỉ thu thập cây tiến trình con (`ppid` / `ParentProcessId`) khớp đúng `(appPath, userDataDirArg)` đó để đóng và khởi chạy lại qua proxy, không tác động tới các bản Zalo khác đang mở.

### 3.2. Luồng Proxy MITM bắt `dkey`

```mermaid
sequenceDiagram
    participant UI as AccountCard (UI)
    participant Main as Electron Main
    participant Proxy as MITM Proxy (127.0.0.1)
    participant Zalo as Zalo PC Instance

    UI->>Main: startKeySearch({ accountId, appPath, pids, ... })
    Main->>Proxy: Khởi tạo CA/leaf cert (khóa đồng bộ theo host)
    Main->>Zalo: Đóng đúng PID của instance mục tiêu
    Main->>Zalo: Mở lại với --proxy-server=127.0.0.1:port --ignore-certificate-errors --disable-quic
    Zalo->>Proxy: HTTPS CONNECT /api/login/getLoginInfo?zcid=...&zcid_ext=...
    Proxy-->>UI: keySearch:status (stageIndex 1..4, tlsHostsCount, elapsedSec)
    Proxy->>Proxy: Giải nén gzip/deflate, giải mã payload bằng enk(zcid, zcid_ext)
    Proxy-->>UI: keySearch:done ({ found: true, dkey, capturedUid, source })
    Main->>Zalo: Đóng instance proxy & mở lại Zalo chế độ bình thường
```

### 3.3. Giải mã Backup & An toàn đường dẫn

- **Backup V2 (`.zl.zip`)**: `key = SHA256(utf8(dkey))` (32 bytes), `iv = utf8("zie" + dkey[:13])` (16 bytes), giải mã AES-256-CBC thành tệp TAR chuẩn `ustar`.
- **Backup V1 (`.zip`)**: `seed = SHA256(utf8(dkey))`, dẫn xuất `key` (32 bytes) và `iv` (16 bytes) bằng `EVP_BytesToKey` (MD5 lặp không salt).
- **Bảo vệ giải nén & xem trước**:
  - Kiểm tra chữ ký `ustar` tại offset `257` trước khi giải nén.
  - Mọi entry TAR và thao tác `previewExtractedFile` đều chuẩn hóa đường dẫn qua `resolve()` và từ chối tuyệt đối mọi truy cập vượt ra ngoài thư mục đích (`PATH_TRAVERSAL`).

---

## 4. Hợp đồng IPC (`window.zkc`)

`preload.js` sử dụng `contextBridge.exposeInMainWorld("zkc", ...)` với `contextIsolation: true` và `nodeIntegration: false`:

| Nhóm | Phương thức / Sự kiện | Chức năng |
| :--- | :--- | :--- |
| **Môi trường & Theme** | `platform`, `setTheme(theme)` | Nhận diện OS (`darwin`/`win32`) và đồng bộ `nativeTheme` + màu nền cửa sổ. |
| **Quét & Bắt khóa** | `scanMachine()`, `startKeySearch(req)`, `cancelKeySearch(accountId)`, `readCapturedDkeyFile()` | Quét Zalo/tài khoản trên máy, bắt hoặc hủy bắt khóa cô lập từng tài khoản, đọc `captured_dkey.json` khi người dùng chủ động yêu cầu. |
| **Hộp thoại & Giải mã** | `pickBackupFile()`, `pickOutputDir()`, `inspectBackupPath(path)`, `decryptBackup(req)`, `openPath(path)` | Chọn tệp/thư mục thủ công (không tự quét ổ đĩa), kiểm tra định dạng V1/V2, giải mã backup, mở Finder/Explorer. |
| **Phân tích dữ liệu** | `pickExtractedDir()`, `analyzeBackupDir(req)`, `queryBackupMessages(req)`, `previewExtractedFile(req)`, `exportBackupData(req)` | Thống kê `.zdb`/`.zb`, lọc & phân trang tin nhắn, xem trước tệp/ảnh, xuất JSON/CSV/TXT. |
| **Sự kiện đẩy** | `onKeySearchStatus(cb)`, `onKeySearchLog(cb)`, `onKeySearchDone(cb)` | Trả về hàm hủy đăng ký (`unsubscribe`), mang theo `accountId` và telemetry theo từng giai đoạn. |
