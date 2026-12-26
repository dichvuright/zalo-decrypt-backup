import { ArrowRight, BookOpen, FileArchive, HelpCircle, KeyRound, Layers } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { NavSection } from "@/types/zkc";

export interface GuideViewProps {
  onJumpToSection: (section: NavSection) => void;
}

export function GuideView({ onJumpToSection }: GuideViewProps) {
  return (
    <div className="space-y-4 min-w-0">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1 min-w-0">
            <CardTitle className="flex items-center gap-2">
              <BookOpen className="size-4 shrink-0 text-[var(--fg-muted)]" aria-hidden="true" />
              <span>Hướng dẫn sử dụng cho người mới</span>
            </CardTitle>
            <CardDescription>
              Giải thích rõ quy trình bắt khóa mã hóa (dkey), giải mã backup Zalo PC và phân tích dữ liệu cục bộ.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Button type="button" size="sm" onClick={() => onJumpToSection("overview")}>
              <span>Về Tổng quan &amp; Tài khoản</span>
              <ArrowRight className="size-3.5" aria-hidden="true" />
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={() => onJumpToSection("analyzer")}>
              <span>Mở Phân tích dữ liệu</span>
            </Button>
          </div>
        </CardHeader>
      </Card>

      <div className="grid grid-cols-1 gap-4 @[700px]/main:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <KeyRound className="size-4 text-[var(--fg-muted)]" aria-hidden="true" />
              <span>1. Khóa mã hóa (dkey) là gì?</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs leading-relaxed text-[var(--fg-muted)]">
            <p>
              <strong className="text-[var(--fg)]">dkey</strong> (thường là chuỗi 32 ký tự hex hoặc UIN định danh) được máy chủ Zalo cấp trong phản hồi API đăng nhập / đồng bộ. Zalo PC dùng khóa này để mã hóa file sao lưu tin nhắn.
            </p>
            <p>
              Khi bạn bấm <strong className="text-[var(--fg)]">Tìm kiếm khóa mã hóa</strong> trên một thẻ tài khoản, ứng dụng chỉ đóng riêng tiến trình của phiên bản Zalo đó, mở lại kèm proxy nội bộ <code className="font-mono text-[var(--fg)]">127.0.0.1</code> để đọc khóa từ luồng API, rồi tự động khôi phục Zalo về chế độ bình thường.
            </p>
            <p>
              Khóa sau khi bắt được sẽ tự điền vào ô nhập và được lưu cục bộ theo <code className="font-mono text-[var(--fg)]">accountId</code> trong trình duyệt của app để bạn không phải bắt lại nhiều lần.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Layers className="size-4 text-[var(--fg-muted)]" aria-hidden="true" />
              <span>2. Khi máy có nhiều app hoặc nhiều tài khoản Zalo</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs leading-relaxed text-[var(--fg-muted)]">
            <p>
              Hỗ trợ chạy trực tiếp trên cả <strong className="text-[var(--fg)]">macOS</strong> lẫn{" "}
              <strong className="text-[var(--fg)]">Windows</strong>: trên Windows ứng dụng tự nhận diện{" "}
              <code className="font-mono text-[var(--fg)]">Zalo.exe</code> (trong{" "}
              <code className="font-mono text-[var(--fg)]">%LOCALAPPDATA%\Programs\Zalo</code>,{" "}
              <code className="font-mono text-[var(--fg)]">Program Files</code>) và tự xử lý giải mã/proxy mà{" "}
              <strong className="text-[var(--fg)]">không cần cài Python hay OpenSSL</strong>. Trên macOS quét{" "}
              <code className="font-mono text-[var(--fg)]">/Applications</code>,{" "}
              <code className="font-mono text-[var(--fg)]">~/Applications</code> và mọi profile{" "}
              <code className="font-mono text-[var(--fg)]">--user-data-dir</code>.
            </p>
            <p>
              Mỗi ứng dụng / tài khoản có một thẻ riêng biệt với PID, <code className="font-mono text-[var(--fg)]">dataDir</code>, nút tìm khóa, ô nhập <code className="font-mono text-[var(--fg)]">dkey</code> và khung giải mã độc lập. Thao tác tìm khóa chỉ tác động đúng PID của thẻ đó, không làm tắt các bản Zalo khác đang mở.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileArchive className="size-4 text-[var(--fg-muted)]" aria-hidden="true" />
              <span>3. Phân biệt các định dạng tệp Zalo</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs leading-relaxed text-[var(--fg-muted)]">
            <div className="flex items-start gap-2">
              <Badge variant="secondary" className="font-mono shrink-0">.zl.zip</Badge>
              <span>Backup V2 (chuẩn mới): AES-256-CBC với SHA256(dkey) và IV từ dkey (tối thiểu 13 ký tự).</span>
            </div>
            <div className="flex items-start gap-2">
              <Badge variant="secondary" className="font-mono shrink-0">.zip</Badge>
              <span>Backup V1 (bản cũ): AES-256-CBC với OpenSSL EVP_BytesToKey MD5 từ SHA256(dkey).</span>
            </div>
            <div className="flex items-start gap-2">
              <Badge variant="secondary" className="font-mono shrink-0">.zdb</Badge>
              <span>Database tin nhắn / hội thoại V4 dạng NDJSON thuần — trình Phân tích dữ liệu đọc trực tiếp.</span>
            </div>
            <div className="flex items-start gap-2">
              <Badge variant="secondary" className="font-mono shrink-0">.zb</Badge>
              <span>Database backup cũ (V0 XOR theo dòng) — cần nhập thêm <code className="font-mono text-[var(--fg)]">dkey</code> trong tab Phân tích.</span>
            </div>
            <div className="flex items-start gap-2">
              <Badge variant="secondary" className="font-mono shrink-0">.jxl</Badge>
              <span>Ảnh JPEG XL của Zalo — trên macOS tự chuyển qua PNG để xem trực tiếp; trên Windows bấm Mở trong Explorer để mở bằng ứng dụng mặc định.</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <HelpCircle className="size-4 text-[var(--fg-muted)]" aria-hidden="true" />
              <span>4. Xử lý sự cố thường gặp</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs leading-relaxed text-[var(--fg-muted)]">
            <div>
              <strong className="text-[var(--fg)]">Chờ quá 10 giây chưa thấy khóa:</strong> Bấm vào cửa sổ Zalo vừa mở, kiểm tra đã đăng nhập chưa, sau đó bấm <em>Đồng bộ tin nhắn</em> hoặc mở <em>Cài đặt → Sao lưu / Khôi phục</em> để kích hoạt request API.
            </div>
            <div>
              <strong className="text-[var(--fg)]">Giải mã báo lỗi sai khóa / sai phiên bản:</strong> Hãy kiểm tra bạn chọn đúng <code className="font-mono text-[var(--fg)]">Tự động</code> / <code className="font-mono text-[var(--fg)]">V2</code> / <code className="font-mono text-[var(--fg)]">V1</code> và <code className="font-mono text-[var(--fg)]">dkey</code> không dư khoảng trắng.
            </div>
            <div>
              <strong className="text-[var(--fg)]">Đã có thư mục giải nén sẵn:</strong> Chuyển thẳng sang tab <button type="button" onClick={() => onJumpToSection("analyzer")} className="underline text-[var(--fg)] cursor-pointer">Phân tích dữ liệu</button> và chọn thư mục đó mà không cần giải mã lại.
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
