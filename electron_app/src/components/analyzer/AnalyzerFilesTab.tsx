import * as React from "react";
import { FileCode2, FileText, FolderOpen, Image as ImageIcon, Loader2, Search } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { cn, formatBytes, formatIpcError, formatNumber, getOpenFolderLabel } from "@/lib/utils";
import type { AnalyzeDirData, ExtractedFileEntry, PreviewFileData } from "@/types/zkc";

export interface AnalyzerFilesTabProps {
  extractedDir: string;
  analysisData: AnalyzeDirData;
  jumpTarget?: { relPath: string; seq: number } | null;
  onOpenPath: (targetPath: string) => void;
}

type CategoryFilter = "all" | "image" | "database" | "document" | "other";

const CATEGORY_LABELS: { value: CategoryFilter; label: string }[] = [
  { value: "all", label: "Tất cả" },
  { value: "image", label: "Hình ảnh" },
  { value: "database", label: "Cơ sở dữ liệu" },
  { value: "document", label: "Tài liệu" },
  { value: "other", label: "Cache/Khác" },
];

function matchCategory(file: ExtractedFileEntry, filter: CategoryFilter): boolean {
  if (filter === "all") return true;
  const cat = (file.category || "").toLowerCase();
  if (filter === "image") return cat.includes("image") || cat.includes("img") || cat.includes("ảnh");
  if (filter === "database") return cat.includes("db") || cat.includes("database") || cat.includes("cơ sở");
  if (filter === "document") return cat.includes("doc") || cat.includes("tài liệu");
  return (
    !cat.includes("image") &&
    !cat.includes("img") &&
    !cat.includes("ảnh") &&
    !cat.includes("db") &&
    !cat.includes("database") &&
    !cat.includes("cơ sở") &&
    !cat.includes("doc") &&
    !cat.includes("tài liệu")
  );
}

export function AnalyzerFilesTab({
  extractedDir,
  analysisData,
  jumpTarget,
  onOpenPath,
}: AnalyzerFilesTabProps) {
  const [catFilter, setCatFilter] = React.useState<CategoryFilter>("all");
  const [searchText, setSearchText] = React.useState("");
  const [selectedFile, setSelectedFile] = React.useState<ExtractedFileEntry | null>(null);
  const [previewLoading, setPreviewLoading] = React.useState(false);
  const [previewError, setPreviewError] = React.useState<string | null>(null);
  const [previewData, setPreviewData] = React.useState<PreviewFileData | null>(null);

  const filteredFiles = React.useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return (analysisData.files || []).filter((f) => {
      if (!matchCategory(f, catFilter)) return false;
      if (q && !f.relPath.toLowerCase().includes(q) && !f.name.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [analysisData.files, catFilter, searchText]);

  const loadPreview = React.useCallback(
    async (file: ExtractedFileEntry) => {
      const api = window.zkc;
      setSelectedFile(file);
      if (!api) return;
      setPreviewLoading(true);
      setPreviewError(null);
      try {
        const res = await api.previewExtractedFile({
          extractedDir,
          filePath: file.relPath || file.absPath,
        });
        if (!res.ok || !res.data) {
          setPreviewData(null);
          setPreviewError(formatIpcError(res.error, "Không thể xem trước tệp"));
          return;
        }
        setPreviewData(res.data);
      } catch (err) {
        setPreviewData(null);
        setPreviewError(err instanceof Error ? err.message : String(err));
      } finally {
        setPreviewLoading(false);
      }
    },
    [extractedDir]
  );

  React.useEffect(() => {
    if (!jumpTarget?.relPath) return;
    const match = (analysisData.files || []).find(
      (f) => f.relPath === jumpTarget.relPath || f.absPath === jumpTarget.relPath
    );
    if (match) {
      setCatFilter("all");
      void loadPreview(match);
    }
  }, [analysisData.files, jumpTarget, loadPreview]);

  return (
    <div className="grid grid-cols-1 gap-4 @[780px]/main:grid-cols-12 min-w-0">
      {/* Left file list */}
      <Card className="@[780px]/main:col-span-5 flex flex-col min-w-0">
        <CardHeader className="space-y-2.5 pb-3">
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="text-sm">Danh sách tệp</CardTitle>
            <Badge variant="secondary" className="font-mono">
              {formatNumber(filteredFiles.length)}/{formatNumber(analysisData.files.length)}
            </Badge>
          </div>

          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-[var(--fg-muted)]"
              aria-hidden="true"
            />
            <Input
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder="Tìm tên tệp hoặc đường dẫn..."
              aria-label="Tìm tệp"
              className="pl-8"
            />
          </div>

          <div className="flex flex-wrap gap-1" role="group" aria-label="Lọc nhóm tệp">
            {CATEGORY_LABELS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                aria-pressed={catFilter === opt.value}
                onClick={() => setCatFilter(opt.value)}
                className={cn(
                  "rounded-md px-2 py-1 text-[11px] font-medium transition-colors cursor-pointer",
                  catFilter === opt.value
                    ? "bg-[var(--primary)] text-[var(--primary-fg)]"
                    : "border border-[var(--border)] bg-[var(--surface)] text-[var(--fg-muted)] hover:text-[var(--fg)]"
                )}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </CardHeader>

        <CardContent className="flex-1 min-w-0">
          <div className="zkc-scroller max-h-72 lg:max-h-[34rem] overflow-y-auto space-y-1.5 pr-1">
            {filteredFiles.length === 0 ? (
              <p className="py-8 text-center text-xs text-[var(--fg-muted)]">
                Không có tệp nào khớp bộ lọc.
              </p>
            ) : (
              filteredFiles.map((file) => {
                const active = selectedFile?.relPath === file.relPath;
                return (
                  <button
                    key={file.relPath}
                    type="button"
                    onClick={() => void loadPreview(file)}
                    className={cn(
                      "w-full rounded-lg border p-2.5 text-left text-xs transition-colors cursor-pointer space-y-1 min-w-0",
                      active
                        ? "border-[var(--border-strong)] bg-[var(--surface)] text-[var(--fg)]"
                        : "border-[var(--border)] bg-[var(--bg)] text-[var(--fg-muted)] hover:bg-[var(--surface)] hover:text-[var(--fg)]"
                    )}
                  >
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <span className="truncate font-medium text-[var(--fg)]">{file.name}</span>
                      <Badge variant="outline" className="font-mono uppercase text-[10px] shrink-0">
                        {file.ext || file.category}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="truncate opacity-80">{file.relPath}</span>
                      <span className="shrink-0">{formatBytes(file.size)}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </CardContent>
      </Card>

      {/* Right preview panel */}
      <Card className="@[780px]/main:col-span-7 flex flex-col min-w-0">
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between pb-3">
          <div className="min-w-0 space-y-0.5">
            <CardTitle className="text-sm truncate">
              {selectedFile ? selectedFile.name : "Xem trước tệp"}
            </CardTitle>
            <p className="font-mono text-[11px] text-[var(--fg-muted)] [overflow-wrap:anywhere]">
              {selectedFile
                ? `${selectedFile.relPath} · ${formatBytes(selectedFile.size)}`
                : "Chọn một tệp ở danh sách để xem trước ảnh (.jxl, .png, .jpg) hoặc nội dung text/.zdb."}
            </p>
          </div>

          {selectedFile ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => onOpenPath(selectedFile.absPath)}
              className="shrink-0"
            >
              <FolderOpen className="size-3.5" aria-hidden="true" />
              <span>{getOpenFolderLabel()}</span>
            </Button>
          ) : null}
        </CardHeader>

        <CardContent className="flex-1 min-w-0">
          {!selectedFile ? (
            <div className="flex h-64 items-center justify-center rounded-lg border border-dashed border-[var(--border)] bg-[var(--surface)] p-6 text-center text-xs text-[var(--fg-muted)]">
              Chưa chọn tệp nào. Bấm vào bất kỳ tệp nào bên cạnh để xem trước.
            </div>
          ) : previewLoading ? (
            <div className="flex h-64 items-center justify-center gap-2 text-xs text-[var(--fg-muted)]">
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
              <span>Đang tải bản xem trước...</span>
            </div>
          ) : previewError ? (
            <Alert variant="destructive">
              <AlertTitle>Không thể xem trước tệp</AlertTitle>
              <AlertDescription>{previewError}</AlertDescription>
            </Alert>
          ) : previewData ? (
            <div className="space-y-3 min-w-0">
              {previewData.kind === "image" && previewData.dataUrl ? (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--fg-muted)]">
                    <ImageIcon className="size-3.5" aria-hidden="true" />
                    <span>
                      Ảnh {previewData.mimeType || "image"}
                      {previewData.convertedFrom ? ` (đã chuyển từ ${previewData.convertedFrom})` : ""}
                    </span>
                  </div>
                  <div className="flex items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3">
                    <img
                      src={previewData.dataUrl}
                      alt={selectedFile.name}
                      className="max-h-[26rem] w-auto max-w-full rounded object-contain"
                    />
                  </div>
                </div>
              ) : previewData.kind === "text" ? (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--fg-muted)]">
                    <span className="flex items-center gap-1.5">
                      <FileText className="size-3.5" aria-hidden="true" />
                      <span>{formatNumber(previewData.lineCount)} dòng</span>
                    </span>
                    {previewData.truncated ? (
                      <Badge variant="warning">Hiển thị một phần đầu tệp</Badge>
                    ) : null}
                  </div>
                  <pre className="zkc-scroller max-h-[26rem] overflow-auto rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">
                    {previewData.text || ""}
                  </pre>
                </div>
              ) : previewData.kind === "unsupported" ? (
                <Alert variant="warning" className="flex-col @[460px]/main:flex-row @[460px]/main:items-center @[460px]/main:justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <AlertTitle>Chưa hỗ trợ xem trước trực tiếp tệp này</AlertTitle>
                    <AlertDescription className="[overflow-wrap:anywhere]">
                      {previewData.message ||
                        "Định dạng này chưa hỗ trợ xem trước trực tiếp trên hệ điều hành hiện tại. Bạn có thể mở thư mục để xem bằng ứng dụng mặc định."}
                    </AlertDescription>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => onOpenPath(selectedFile.absPath)}
                    className="shrink-0"
                  >
                    <FolderOpen className="size-3.5" aria-hidden="true" />
                    <span>{getOpenFolderLabel()}</span>
                  </Button>
                </Alert>
              ) : (
                <div className="space-y-2">
                  {previewData.message ? (
                    <Alert variant="default" className="flex-col @[460px]/main:flex-row @[460px]/main:items-center @[460px]/main:justify-between gap-3">
                      <AlertDescription className="[overflow-wrap:anywhere]">
                        {previewData.message}
                      </AlertDescription>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => onOpenPath(selectedFile.absPath)}
                        className="shrink-0"
                      >
                        <FolderOpen className="size-3.5" aria-hidden="true" />
                        <span>{getOpenFolderLabel()}</span>
                      </Button>
                    </Alert>
                  ) : null}
                  <div className="flex items-center gap-1.5 text-xs text-[var(--fg-muted)]">
                    <FileCode2 className="size-3.5" aria-hidden="true" />
                    <span>Xem trước dạng hex (nhị phân)</span>
                  </div>
                  <pre className="zkc-scroller max-h-[26rem] overflow-auto rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">
                    {previewData.hexPreview || "(Không có dữ liệu xem trước)"}
                  </pre>
                </div>
              )}
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
