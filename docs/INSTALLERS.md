# Hướng dẫn cài đặt & Build bộ cài đặt (Installers)

Tài liệu này hướng dẫn người dùng cuối cài đặt ứng dụng trên **Windows** và **macOS**, cũng như cách nhà phát triển đóng gói các định dạng bộ cài đặt cục bộ hoặc qua GitHub Actions.

---

## 1. Cài đặt cho người dùng cuối

### 1.1. Trên Windows (64-bit x64)

Tải một trong các định dạng từ trang **GitHub Releases** hoặc thư mục `electron_app/release/`:

1. **`Zalo Key Capture Setup x.x.x.exe` (NSIS Installer - Khuyên dùng)**:
   - Chạy tệp cài đặt, chọn thư mục cài đặt mong muốn, tự tạo shortcut trên Desktop và Start Menu.
2. **`Zalo Key Capture x.x.x.exe` (Portable)**:
   - Chạy trực tiếp ngay lập tức, không cần cài đặt hay quyền ghi vào `Program Files`.
3. **`Zalo Key Capture x.x.x.msi` (Windows Installer)**:
   - Phù hợp triển khai hoặc cài đặt chuẩn MSI trên Windows.

> [!NOTE]
> Phiên bản Windows sử dụng backend thuần Node.js tích hợp sẵn trong ứng dụng — **không cần cài Python hoặc OpenSSL**.

**Xử lý cảnh báo Windows SmartScreen (khi bản build chưa ký chứng chỉ EV)**:
- Nếu Windows hiện *"Windows protected your PC"*, bấm **More info** (Thông tin thêm) → chọn **Run anyway** (Vẫn chạy).

---

### 1.2. Trên macOS (Apple Silicon `arm64` / Intel `x64`)

1. **`Zalo Key Capture-x.x.x-arm64.dmg`**:
   - Mở tệp `.dmg`, kéo biểu tượng **Zalo Key Capture** vào thư mục **Applications**.
2. **`Zalo Key Capture-x.x.x-arm64.pkg`**:
   - Mở tệp `.pkg` và làm theo trình cài đặt để đưa ứng dụng vào `/Applications`.
3. **`Zalo Key Capture-x.x.x-arm64-mac.zip`**:
   - Giải nén và di chuyển `Zalo Key Capture.app` vào `/Applications`.

**Xử lý macOS Gatekeeper (khi bản build chưa ký Apple Developer ID)**:
- Nếu macOS báo *"App is damaged"* hoặc *"cannot be opened because the developer cannot be verified"*, hãy chạy lệnh sau trong Terminal:
  ```zsh
  xattr -cr "/Applications/Zalo Key Capture.app"
  ```
- Sau đó mở ứng dụng bình thường (hoặc **Chuột phải vào app → Open**).

---

## 2. Build bộ cài đặt từ mã nguồn

### Yêu cầu môi trường
- **Node.js 20+** (hoặc sử dụng Node.js đi kèm tại `electron_app/node/bin` trên macOS).
- Trong thư mục `electron_app/`:
  ```sh
  npm install
  ```

### Các lệnh build trong `electron_app/package.json`

| Lệnh | Đầu ra (`electron_app/release/`) | Ghi chú môi trường |
| :--- | :--- | :--- |
| `npm run build` | `dist/` (HTML/CSS/JS) | Kiểm tra TypeScript (`tsc --noEmit`) và build Vite bundle. |
| `npm run build:mac` | `.dmg`, `.pkg`, `.zip` (`arm64`) | Chạy trên macOS; tự đóng gói `zalo_*.py` vào `Resources/py_backend/`. |
| `npm run build:win` | NSIS Setup `.exe`, Portable `.exe` (`x64`) | Chạy được trên cả Windows và macOS (`signAndEditExecutable: false`). |
| `npm run build:win:msi` | Windows `.msi` (`x64`) | Yêu cầu môi trường Windows (WiX Toolset); trên macOS không có WiX/Wine nên dùng GitHub Actions CI. |
| `npm run build:installers` | `.dmg`, `.pkg`, `.zip`, NSIS `.exe`, Portable `.exe` | Build toàn bộ bộ cài macOS & Windows `.exe` trong một lệnh trên macOS. |

---

## 3. Tự động build & phát hành qua GitHub Actions

Repository đã cấu hình sẵn workflow tại `.github/workflows/release-installers.yml`:

- **Kích hoạt thủ công (`workflow_dispatch`)**:
  - Vào tab **Actions** trên GitHub → chọn **Build & Release Installers** → bấm **Run workflow**.
  - Tải toàn bộ sản phẩm trong mục **Artifacts**: `windows-installers` (`.msi`, Setup `.exe`, Portable `.exe`) và `macos-installers` (`.dmg`, `.pkg`, `.zip`).
- **Phát hành tự động theo tag (`v*`)**:
  ```sh
  git tag v1.0.0
  git push origin v1.0.0
  ```
  Workflow sẽ build đồng thời trên `windows-latest` và `macos-latest` và tự động đính kèm toàn bộ bộ cài vào trang **GitHub Releases**.
