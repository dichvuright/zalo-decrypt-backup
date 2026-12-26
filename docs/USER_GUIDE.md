# Hướng dẫn sử dụng Zalo Key Capture

Ứng dụng giúp bạn quét Zalo đang cài trên máy, tìm khóa mã hóa (`dkey`), giải mã file sao lưu tin nhắn và phân tích nội dung hoàn toàn **ngoại tuyến trên máy cá nhân**.

---

## Quy trình nhanh 4 bước

### Bước 1: Quét máy
1. Mở ứng dụng **Zalo Key Capture** — app tự động chạy **Quét máy** ngay khi khởi động (hoặc bấm nút **Quét máy** trên thanh tiêu đề bất kỳ lúc nào).
2. Thẻ **Tổng quan máy & Zalo** hiển thị:
   - Hệ điều hành (`macOS (darwin)` hoặc `Windows (win32)`).
   - Danh sách các phiên bản Zalo đã cài, số hiệu build, đường dẫn thực thi và trạng thái đang chạy.
   - Danh sách từng thẻ **Tài khoản & Giải mã** phát hiện được (hiển thị tên hiển thị, UID, thư mục dữ liệu và số tiến trình đang chạy).

> [!TIP]
> Nếu máy có nhiều phiên bản hoặc nhiều profile Zalo chạy song song, mỗi tài khoản có một thẻ riêng biệt. Thao tác tìm khóa trên thẻ nào chỉ tác động đúng tiến trình của thẻ đó.

---

### Bước 2: Tìm kiếm khóa mã hóa (`dkey`)
Bạn có 3 cách để đưa `dkey` vào ô **Khóa mã hóa (dkey)** của thẻ tài khoản:

1. **Tự động bắt qua proxy MITM**:
   - Bấm **Tìm kiếm khóa mã hóa**.
   - Theo dõi thanh tiến trình 4 giai đoạn: `1. Đóng app` → `2. Bật proxy` → `3. Bắt khóa` → `4. Khôi phục`.
   - Nếu quá 10 giây chưa thấy khóa, bấm vào cửa sổ Zalo vừa mở, kiểm tra đã đăng nhập chưa và bấm **Đồng bộ** hoặc mở **Cài đặt → Sao lưu / Khôi phục** để kích hoạt request API.
   - Ngay khi bắt được, app tự điền `dkey`, lưu cục bộ theo `accountId` và khôi phục Zalo về chế độ bình thường.
   - Có thể bấm **Hủy tìm kiếm** bất kỳ lúc nào để dừng ngay và mở lại Zalo bình thường.
2. **Nạp từ tệp có sẵn**: Bấm **Nạp `captured_dkey.json`** nếu bạn đã bắt khóa từ phiên CLI trước đó.
3. **Nhập thủ công**: Dán trực tiếp chuỗi `dkey` vào ô nhập.

---

### Bước 3: Chọn file backup & Giải mã
Trong phần **File backup & Giải mã** của thẻ tài khoản:

1. Bấm **Chọn file...** (hoặc dán trực tiếp đường dẫn tới tệp `.zl.zip` / `.zip`). Ứng dụng chỉ kiểm tra đúng tệp bạn chọn và không tự quét ổ đĩa.
2. Chọn **Định dạng backup**:
   - **Tự động**: Khuyến nghị — tự nhận diện `.zl.zip` là **V2** và `.zip` là **V1**.
   - **V2** / **V1**: Chọn thủ công nếu bạn đổi tên đuôi tệp.
3. *(Tùy chọn)* Chọn **Thư mục lưu kết quả** (nếu để trống, app tạo thư mục `*_extracted` ngay cạnh file backup).
4. Bấm **Giải mã**. Khi hoàn tất, thông báo kết quả hiển thị số tệp đã giải nén, dung lượng TAR và hai nút thao tác nhanh:
   - **Phân tích dữ liệu ngay**: Chuyển thẳng sang tab Phân tích dữ liệu và nạp sẵn thư mục vừa giải mã.
   - **Mở thư mục kết quả**: Mở thư mục chứa dữ liệu trong Finder (macOS) hoặc Explorer (Windows).

---

### Bước 4: Phân tích dữ liệu
Chuyển sang mục **Phân tích dữ liệu** trên thanh điều hướng bên trái để mở một thư mục đã giải nén bất kỳ (nhập tay hoặc bấm **Chọn thư mục...**). Nếu gặp database `.zb` cũ, nhập thêm `dkey` rồi bấm **Phân tích**.

- **Tab Tổng quan**:
  - KPI tổng hợp: số hội thoại (1-1, nhóm, ghim), tổng tin nhắn, khoảng thời gian, tổng số tệp & dung lượng media.
  - 5 biểu đồ thanh đơn sắc: *Phân bố loại tin nhắn*, *Top người gửi*, *Hoạt động theo giờ (00h–23h)*, *Hoạt động theo ngày*, *Thống kê định dạng tệp*.
- **Tab Hội thoại & Tin nhắn**:
  - Khung trái: tìm hội thoại và lọc theo *Tất cả / Cá nhân / Nhóm / Ghim*.
  - Khung phải: tìm kiếm nội dung/`msgId`, lọc theo loại tin nhắn thực tế, lọc theo người gửi, đổi chiều sắp xếp, phân trang, bấm **Soi chi tiết** để xem từng trường và sao chép JSON gốc.
  - Hỗ trợ xuất toàn bộ tin nhắn đang lọc ra **JSON**, **CSV** (chuẩn UTF-8 BOM mở trực tiếp bằng Excel) hoặc **TXT**.
- **Tab Tệp & Media**:
  - Lọc theo *Tất cả / Hình ảnh / Cơ sở dữ liệu / Tài liệu / Cache/Khác*.
  - Xem trước trực tiếp nội dung `.zdb`/`.json`/text, xem mã hex nhị phân, hoặc xem ảnh:
    - Trên **macOS**: ảnh `.jxl` được chuyển sang PNG tạm để xem ngay trong ứng dụng.
    - Trên **Windows**: bấm **Mở trong Explorer** để mở tệp `.jxl` bằng trình xem ảnh mặc định của Windows.

---

## Xử lý sự cố thường gặp

- **Giải mã báo sai khóa hoặc sai phiên bản**: Kiểm tra lại `dkey` không dư khoảng trắng ở đầu/cuối; đảm bảo chọn đúng `Tự động` hoặc chuyển thử giữa `V2` và `V1`.
- **Không thấy tài khoản nào khi quét máy**: Mở Zalo PC, đăng nhập vào tài khoản rồi bấm **Quét máy** lại.
- **Đổi giao diện Sáng / Tối**: Bấm nút **Sáng** / **Tối** trên thanh tiêu đề trên cùng — giao diện và khung cửa sổ sẽ đồng bộ ngay lập tức.
