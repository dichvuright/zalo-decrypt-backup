import * as React from "react";
import { AlertCircle, BarChart3, FolderOpen, Loader2, Play } from "lucide-react";
import { AnalyzerFilesTab } from "@/components/analyzer/AnalyzerFilesTab";
import { AnalyzerMessagesTab } from "@/components/analyzer/AnalyzerMessagesTab";
import { AnalyzerOverviewTab } from "@/components/analyzer/AnalyzerOverviewTab";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { isWindowsPlatform } from "@/lib/utils";
import type { AnalyzeDirData } from "@/types/zkc";

export interface AnalyzerViewProps {
  extractedDir: string;
  dkey: string;
  analyzing: boolean;
  analyzeError: string | null;
  analysisData: AnalyzeDirData | null;
  onChangeExtractedDir: (value: string) => void;
  onChangeDkey: (value: string) => void;
  onPickExtractedDir: () => void;
  onAnalyze: (dirOverride?: string, dkeyOverride?: string) => void;
  onOpenPath: (targetPath: string) => void;
  onLog: (level: "info" | "ok" | "warn" | "err", msg: string) => void;
}

export function AnalyzerView({
  extractedDir,
  dkey,
  analyzing,
  analyzeError,
  analysisData,
  onChangeExtractedDir,
  onChangeDkey,
  onPickExtractedDir,
  onAnalyze,
  onOpenPath,
  onLog,
}: AnalyzerViewProps) {
  const [subTab, setSubTab] = React.useState<"overview" | "messages" | "files">("overview");
  const [jumpTarget, setJumpTarget] = React.useState<{ relPath: string; seq: number } | null>(null);

  const dirInputId = React.useId();
  const dkeyInputId = React.useId();

  const handleJumpToFile = (relPath: string) => {
    setJumpTarget((prev) => ({ relPath, seq: (prev?.seq ?? 0) + 1 }));
    setSubTab("files");
  };

  return (
    <div className="space-y-4 min-w-0">
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2">
            <BarChart3 className="size-4 text-[var(--fg-muted)]" aria-hidden="true" />
            <span>Thư mục dữ liệu đã giải mã</span>
          </CardTitle>
          <CardDescription>
            Chọn thư mục kết quả sau khi giải mã backup để phân tích thống kê, hội thoại, tin nhắn và ảnh media.
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-3">
          <div className="space-y-1.5 min-w-0">
            <Label htmlFor={dirInputId}>Đường dẫn thư mục giải nén</Label>
            <div className="flex flex-col gap-2 @[560px]/main:flex-row @[560px]/main:items-center min-w-0">
              <Input
                id={dirInputId}
                value={extractedDir}
                onChange={(e) => onChangeExtractedDir(e.target.value)}
                placeholder={
                  isWindowsPlatform()
                    ? "Nhập đường dẫn thư mục đã giải mã (vd: C:\\...\\backup_extracted) hoặc chọn..."
                    : "Nhập đường dẫn thư mục đã giải mã hoặc chọn..."
                }
                className="font-mono flex-1 h-9"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
              />
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <Button
                  type="button"
                  variant="outline"
                  onClick={onPickExtractedDir}
                  className="h-9 border-border/70"
                >
                  <FolderOpen className="size-3.5" aria-hidden="true" />
                  <span>Chọn thư mục...</span>
                </Button>
                <Button
                  type="button"
                  variant="default"
                  disabled={analyzing || !extractedDir.trim()}
                  onClick={() => onAnalyze()}
                  className="h-9"
                >
                  {analyzing ? (
                    <>
                      <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                      <span>Đang phân tích...</span>
                    </>
                  ) : (
                    <>
                      <Play className="size-3.5" aria-hidden="true" />
                      <span>Phân tích</span>
                    </>
                  )}
                </Button>
              </div>
            </div>
          </div>

          <div className="space-y-1.5 min-w-0">
            <Label htmlFor={dkeyInputId}>Khóa dkey (tùy chọn, chỉ cần nếu gặp file .zb cũ)</Label>
            <Input
              id={dkeyInputId}
              value={dkey}
              onChange={(e) => onChangeDkey(e.target.value)}
              placeholder="Để trống nếu giải nén từ backup V1/V2 (.zdb)..."
              className="font-mono max-w-xl h-9"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
            />
          </div>

          {analyzeError ? (
            <Alert variant="destructive">
              <AlertCircle className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                <AlertTitle>Phân tích thất bại</AlertTitle>
                <AlertDescription className="break-words">{analyzeError}</AlertDescription>
              </div>
            </Alert>
          ) : null}
        </CardContent>
      </Card>

      {analysisData ? (
        <Tabs
          value={subTab}
          onValueChange={(v) => setSubTab(v as "overview" | "messages" | "files")}
        >
          <TabsList aria-label="Chế độ xem phân tích dữ liệu">
            <TabsTrigger value="overview">Tổng quan</TabsTrigger>
            <TabsTrigger value="messages">
              Hội thoại &amp; Tin nhắn ({analysisData.summary.totalMessages.toLocaleString("vi-VN")})
            </TabsTrigger>
            <TabsTrigger value="files">
              Tệp &amp; Media ({analysisData.files.length.toLocaleString("vi-VN")})
            </TabsTrigger>
          </TabsList>

          <TabsContent value="overview">
            <AnalyzerOverviewTab data={analysisData} />
          </TabsContent>

          <TabsContent value="messages">
            <AnalyzerMessagesTab
              extractedDir={analysisData.extractedDir}
              dkey={dkey}
              analysisData={analysisData}
              onLog={onLog}
              onJumpToFile={handleJumpToFile}
            />
          </TabsContent>

          <TabsContent value="files">
            <AnalyzerFilesTab
              extractedDir={analysisData.extractedDir}
              analysisData={analysisData}
              jumpTarget={jumpTarget}
              onOpenPath={onOpenPath}
            />
          </TabsContent>
        </Tabs>
      ) : !analyzing ? (
        <Card>
          <CardContent className="py-10 text-center text-xs text-[var(--fg-muted)] space-y-1">
            <p className="font-medium text-[var(--fg)]">Chưa phân tích thư mục nào</p>
            <p>
              Hãy chọn thư mục đã giải mã ở trên (hoặc bấm <strong>Phân tích dữ liệu ngay</strong>{" "}
              sau khi giải mã ở tab Tổng quan &amp; Tài khoản).
            </p>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
