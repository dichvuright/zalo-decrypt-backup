import * as React from "react";
import {
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Code2,
  Download,
  Loader2,
  Pin,
  Search,
  Users,
} from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { CopyButton } from "@/components/ui/copy-button";
import { ModalDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { cn, formatBytes, formatDateTime, formatIpcError, formatNumber } from "@/lib/utils";
import type {
  AnalyzeDirData,
  ConversationSummary,
  ExportFormat,
  MessageItem,
  QueryMessagesData,
} from "@/types/zkc";

export interface AnalyzerMessagesTabProps {
  extractedDir: string;
  dkey: string;
  analysisData: AnalyzeDirData;
  onLog: (level: "info" | "ok" | "warn" | "err", msg: string) => void;
  onJumpToFile?: (relPath: string) => void;
}

type ConvFilter = "all" | "direct" | "group" | "pinned";

const PAGE_LIMIT = 50;

export function AnalyzerMessagesTab({
  extractedDir,
  dkey,
  analysisData,
  onLog,
  onJumpToFile,
}: AnalyzerMessagesTabProps) {
  const [convFilter, setConvFilter] = React.useState<ConvFilter>("all");
  const [convSearch, setConvSearch] = React.useState("");
  const [selectedConvId, setSelectedConvId] = React.useState<string | null>(null);

  const [msgSearch, setMsgSearch] = React.useState("");
  const [debouncedSearch, setDebouncedSearch] = React.useState("");
  const [typeFilterKey, setTypeFilterKey] = React.useState("");
  const [fromUid, setFromUid] = React.useState("");
  const [sortDir, setSortDir] = React.useState<"desc" | "asc">("desc");
  const [offset, setOffset] = React.useState(0);

  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [result, setResult] = React.useState<QueryMessagesData | null>(null);
  const [exporting, setExporting] = React.useState<ExportFormat | null>(null);
  const [exportNotice, setExportNotice] = React.useState<string | null>(null);

  const [inspectMessage, setInspectMessage] = React.useState<MessageItem | null>(null);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      setDebouncedSearch(msgSearch.trim());
      setOffset(0);
    }, 250);
    return () => window.clearTimeout(id);
  }, [msgSearch]);

  const filteredConversations = React.useMemo(() => {
    const q = convSearch.trim().toLowerCase();
    return (analysisData.conversations || []).filter((c: ConversationSummary) => {
      if (convFilter === "direct" && c.isGroup) return false;
      if (convFilter === "group" && !c.isGroup) return false;
      if (convFilter === "pinned" && !c.pinned) return false;
      if (q) {
        const hay = `${c.title || ""} ${c.convId} ${c.lastPreview || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [analysisData.conversations, convFilter, convSearch]);

  const parsedTypeFilter = React.useMemo(() => {
    if (!typeFilterKey) return { msgType: undefined, originMsgType: undefined };
    const sep = typeFilterKey.indexOf("::");
    if (sep < 0) return { msgType: typeFilterKey, originMsgType: undefined };
    const mt = typeFilterKey.slice(0, sep);
    const omt = typeFilterKey.slice(sep + 2);
    return {
      msgType: mt || undefined,
      originMsgType: omt || undefined,
    };
  }, [typeFilterKey]);

  const fetchMessages = React.useCallback(async () => {
    const api = window.zkc;
    if (!api || !extractedDir) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.queryBackupMessages({
        extractedDir,
        convId: selectedConvId || undefined,
        search: debouncedSearch || undefined,
        msgType: parsedTypeFilter.msgType,
        originMsgType: parsedTypeFilter.originMsgType,
        fromUid: fromUid || undefined,
        sortDir,
        offset,
        limit: PAGE_LIMIT,
        dkey: dkey.trim() || undefined,
      });
      if (!res.ok || !res.data) {
        setError(formatIpcError(res.error, "Không thể truy vấn tin nhắn"));
        return;
      }
      setResult(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [
    debouncedSearch,
    dkey,
    extractedDir,
    fromUid,
    offset,
    parsedTypeFilter.msgType,
    parsedTypeFilter.originMsgType,
    selectedConvId,
    sortDir,
  ]);

  React.useEffect(() => {
    void fetchMessages();
  }, [fetchMessages]);

  const handleExport = async (format: ExportFormat) => {
    const api = window.zkc;
    if (!api || !extractedDir) return;
    setExporting(format);
    setExportNotice(null);
    try {
      const res = await api.exportBackupData({
        extractedDir,
        format,
        fmt: format,
        convId: selectedConvId || undefined,
        search: debouncedSearch || undefined,
        msgType: parsedTypeFilter.msgType,
        originMsgType: parsedTypeFilter.originMsgType,
        fromUid: fromUid || undefined,
        sortDir,
        dkey: dkey.trim() || undefined,
      });
      if (res.canceled) return;
      if (!res.ok || !res.data) {
        const msg = formatIpcError(res.error, "Xuất dữ liệu thất bại");
        setError(msg);
        onLog("err", msg);
        return;
      }
      const notice = `Đã xuất ${formatNumber(res.data.count)} tin nhắn (${String(res.data.format).toUpperCase()}) → ${res.data.outPath}`;
      setExportNotice(notice);
      onLog("ok", notice);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onLog("err", msg);
    } finally {
      setExporting(null);
    }
  };

  const items = result?.items ?? [];
  const total = result?.total ?? 0;
  const startIdx = total === 0 ? 0 : offset + 1;
  const endIdx = Math.min(total, offset + items.length);

  const selectedConvObj = React.useMemo(
    () => (analysisData.conversations || []).find((c) => c.convId === selectedConvId) || null,
    [analysisData.conversations, selectedConvId]
  );

  return (
    <div className="grid grid-cols-1 gap-4 @[820px]/main:grid-cols-12 min-w-0">
      {/* Left pane: Conversations */}
      <Card className="@[820px]/main:col-span-4 flex flex-col min-w-0">
        <CardHeader className="space-y-2.5 pb-3">
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="text-sm flex items-center gap-1.5">
              <Users className="size-4 text-[var(--fg-muted)]" aria-hidden="true" />
              <span>Hội thoại</span>
            </CardTitle>
            <Badge variant="secondary" className="font-mono">
              {filteredConversations.length}
            </Badge>
          </div>

          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-[var(--fg-muted)]"
              aria-hidden="true"
            />
            <Input
              value={convSearch}
              onChange={(e) => setConvSearch(e.target.value)}
              placeholder="Tìm tên hội thoại hoặc convId..."
              aria-label="Tìm hội thoại"
              className="pl-8"
            />
          </div>

          <div className="flex flex-wrap gap-1" role="group" aria-label="Lọc loại hội thoại">
            {(
              [
                ["all", "Tất cả"],
                ["direct", "Cá nhân"],
                ["group", "Nhóm"],
                ["pinned", "Ghim"],
              ] as [ConvFilter, string][]
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                aria-pressed={convFilter === val}
                onClick={() => setConvFilter(val)}
                className={cn(
                  "rounded-md px-2 py-1 text-[11px] font-medium transition-colors cursor-pointer",
                  convFilter === val
                    ? "bg-[var(--primary)] text-[var(--primary-fg)]"
                    : "border border-[var(--border)] bg-[var(--surface)] text-[var(--fg-muted)] hover:text-[var(--fg)]"
                )}
              >
                {label}
              </button>
            ))}
          </div>
        </CardHeader>

        <CardContent className="flex-1 min-w-0">
          <div className="zkc-scroller max-h-72 lg:max-h-[34rem] overflow-y-auto space-y-1.5 pr-1">
            <button
              type="button"
              onClick={() => {
                setSelectedConvId(null);
                setOffset(0);
              }}
              className={cn(
                "w-full rounded-lg border p-2.5 text-left text-xs transition-colors cursor-pointer",
                selectedConvId === null
                  ? "border-[var(--border-strong)] bg-[var(--surface)] text-[var(--fg)]"
                  : "border-[var(--border)] bg-[var(--bg)] text-[var(--fg-muted)] hover:bg-[var(--surface)] hover:text-[var(--fg)]"
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[var(--fg)]">Tất cả hội thoại</span>
                <span className="font-mono text-[11px]">
                  {formatNumber(analysisData.summary.totalMessages)} tin
                </span>
              </div>
            </button>

            {filteredConversations.map((conv) => {
              const active = selectedConvId === conv.convId;
              return (
                <button
                  key={conv.convId}
                  type="button"
                  onClick={() => {
                    setSelectedConvId(conv.convId);
                    setOffset(0);
                  }}
                  className={cn(
                    "w-full rounded-lg border p-2.5 text-left text-xs transition-colors cursor-pointer space-y-1 min-w-0",
                    active
                      ? "border-[var(--border-strong)] bg-[var(--surface)] text-[var(--fg)]"
                      : "border-[var(--border)] bg-[var(--bg)] text-[var(--fg-muted)] hover:bg-[var(--surface)] hover:text-[var(--fg)]"
                  )}
                >
                  <div className="flex items-center justify-between gap-1.5 min-w-0">
                    <span className="truncate font-semibold text-[var(--fg)]">
                      {conv.title || conv.convId}
                    </span>
                    <div className="flex items-center gap-1 shrink-0">
                      {conv.pinned ? (
                        <Pin className="size-3 text-[var(--fg)]" aria-label="Đã ghim" />
                      ) : null}
                      <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                        {conv.isGroup ? "Nhóm" : "1-1"}
                      </Badge>
                    </div>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="truncate opacity-80">{conv.convId}</span>
                    <span className="shrink-0">{formatNumber(conv.parsedMsgCount)} tin</span>
                  </div>
                  {conv.lastPreview ? (
                    <p className="truncate text-[11px] opacity-85">
                      {conv.lastSenderName ? `${conv.lastSenderName}: ` : ""}
                      {conv.lastPreview}
                    </p>
                  ) : null}
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* Right pane: Messages stream */}
      <Card className="@[820px]/main:col-span-8 flex flex-col min-w-0">
        <CardHeader className="space-y-3 pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <CardTitle className="text-sm truncate">
                {selectedConvObj ? selectedConvObj.title || selectedConvObj.convId : "Tất cả tin nhắn"}
              </CardTitle>
              <p className="text-xs text-[var(--fg-muted)]">
                Hiển thị {startIdx}–{endIdx} / {formatNumber(total)} tin nhắn
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(["json", "csv", "txt"] as ExportFormat[]).map((fmt) => (
                <Button
                  key={fmt}
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => handleExport(fmt)}
                  disabled={exporting !== null}
                >
                  {exporting === fmt ? (
                    <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <Download className="size-3.5" aria-hidden="true" />
                  )}
                  <span className="uppercase">{fmt}</span>
                </Button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 @[480px]/main:grid-cols-6">
            <div className="relative @[480px]/main:col-span-4 min-w-0">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-[var(--fg-muted)]"
                aria-hidden="true"
              />
              <Input
                value={msgSearch}
                onChange={(e) => setMsgSearch(e.target.value)}
                placeholder="Tìm nội dung tin nhắn, msgId..."
                aria-label="Tìm nội dung tin nhắn"
                className="pl-8"
              />
            </div>

            <div className="@[480px]/main:col-span-2 min-w-0">
              <Button
                type="button"
                variant="outline"
                className="w-full"
                onClick={() => {
                  setSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
                  setOffset(0);
                }}
              >
                <ArrowUpDown className="size-3.5" aria-hidden="true" />
                <span>{sortDir === "desc" ? "Mới nhất" : "Cũ nhất"}</span>
              </Button>
            </div>

            <div className="@[480px]/main:col-span-3 min-w-0">
              <NativeSelect
                aria-label="Lọc loại tin nhắn"
                value={typeFilterKey}
                onChange={(e) => {
                  setTypeFilterKey(e.target.value);
                  setOffset(0);
                }}
              >
                <option value="">Tất cả loại tin nhắn</option>
                {(result?.availableMsgTypes ?? []).map((t) => {
                  const optVal = `${String(t.msgType ?? "")}::${String(t.originMsgType ?? "")}`;
                  return (
                    <option key={optVal} value={optVal}>
                      {t.label || String(t.msgType ?? "")}
                      {t.count !== undefined ? ` (${t.count})` : ""}
                    </option>
                  );
                })}
              </NativeSelect>
            </div>

            <div className="@[480px]/main:col-span-3 min-w-0">
              <NativeSelect
                aria-label="Lọc người gửi"
                value={fromUid}
                onChange={(e) => {
                  setFromUid(e.target.value);
                  setOffset(0);
                }}
              >
                <option value="">Mọi người gửi</option>
                {(result?.availableSenders ?? []).map((s) => (
                  <option key={s.uid} value={s.uid}>
                    {s.displayName || s.uid}
                  </option>
                ))}
              </NativeSelect>
            </div>
          </div>

          {exportNotice ? (
            <Alert variant="success">
              <AlertTitle>Xuất dữ liệu thành công</AlertTitle>
              <AlertDescription className="[overflow-wrap:anywhere]">{exportNotice}</AlertDescription>
            </Alert>
          ) : null}

          {error ? (
            <Alert variant="destructive">
              <AlertTitle>Lỗi truy vấn tin nhắn</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
        </CardHeader>

        <CardContent className="space-y-3 flex-1 min-w-0">
          <div className="zkc-scroller max-h-[30rem] overflow-y-auto space-y-2 pr-1">
            {loading ? (
              <div className="flex items-center justify-center gap-2 py-12 text-xs text-[var(--fg-muted)]">
                <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                <span>Đang tải tin nhắn...</span>
              </div>
            ) : items.length === 0 ? (
              <p className="py-10 text-center text-xs text-[var(--fg-muted)]">
                Không có tin nhắn nào khớp bộ lọc.
              </p>
            ) : (
              items.map((item) => (
                <div
                  key={`${item.rowIndex}-${item.msgId ?? item.cliMsgId ?? ""}`}
                  className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3 space-y-1.5 min-w-0"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                      <span className="font-semibold text-[var(--fg)] truncate">
                        {item.dName || item.fromUid || "Không rõ"}
                      </span>
                      {item.isSelf ? (
                        <Badge variant="default" className="px-1.5 py-0 text-[10px]">
                          Tôi
                        </Badge>
                      ) : null}
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {item.typeLabel || item.msgType || "unknown"}
                      </Badge>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-[11px] text-[var(--fg-muted)]">
                        {formatDateTime(item.timestampMs)}
                      </span>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => setInspectMessage(item)}
                        aria-label={`Soi chi tiết tin nhắn ${item.msgId || item.rowIndex}`}
                      >
                        <Code2 className="size-3.5" aria-hidden="true" />
                        <span>Soi chi tiết</span>
                      </Button>
                    </div>
                  </div>

                  {item.quote ? (
                    <div className="rounded border-l-2 border-[var(--border-strong)] bg-[var(--bg)] px-2.5 py-1.5 text-[11px] text-[var(--fg-muted)] [overflow-wrap:break-word]">
                      Trả lời:{" "}
                      {typeof item.quote === "string"
                        ? item.quote
                        : JSON.stringify(item.quote)}
                    </div>
                  ) : null}

                  <p className="text-xs sm:text-sm text-[var(--fg)] whitespace-pre-wrap [overflow-wrap:anywhere]">
                    {item.text || item.summary || "(Không có nội dung văn bản)"}
                  </p>

                  {item.matchedFiles && item.matchedFiles.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      {item.matchedFiles.map((f) => (
                        <button
                          key={f.relPath}
                          type="button"
                          onClick={() => onJumpToFile?.(f.relPath)}
                          className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] bg-[var(--bg)] px-2 py-0.5 text-[11px] font-mono text-[var(--fg)] hover:bg-[var(--surface-hover)] cursor-pointer"
                        >
                          <span className="truncate max-w-48">{f.name}</span>
                          <span className="text-[var(--fg-muted)]">({formatBytes(f.size)})</span>
                        </button>
                      ))}
                    </div>
                  ) : null}
                </div>
              ))
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-3 text-xs">
            <span className="text-[var(--fg-muted)] font-mono">
              Trang {Math.floor(offset / PAGE_LIMIT) + 1} /{" "}
              {Math.max(1, Math.ceil(total / PAGE_LIMIT))}
            </span>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={offset <= 0 || loading}
                onClick={() => setOffset((p) => Math.max(0, p - PAGE_LIMIT))}
              >
                <ChevronLeft className="size-3.5" aria-hidden="true" />
                <span>Trang trước</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={offset + PAGE_LIMIT >= total || loading}
                onClick={() => setOffset((p) => p + PAGE_LIMIT)}
              >
                <span>Trang sau</span>
                <ChevronRight className="size-3.5" aria-hidden="true" />
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Native <dialog> Inspector for message fields & raw JSON */}
      <ModalDialog
        open={inspectMessage !== null}
        onClose={() => setInspectMessage(null)}
        title="Chi tiết tin nhắn & JSON thô"
        subtitle={
          inspectMessage
            ? `msgId: ${inspectMessage.msgId || "—"} · ${formatDateTime(inspectMessage.timestampMs)}`
            : undefined
        }
      >
        {inspectMessage ? (
          <div className="space-y-4 text-xs min-w-0">
            <dl className="grid grid-cols-1 gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3 sm:grid-cols-2">
              <div>
                <dt className="text-[var(--fg-muted)]">Người gửi</dt>
                <dd className="font-mono [overflow-wrap:anywhere]">
                  {inspectMessage.dName || "—"} ({inspectMessage.fromUid || "—"})
                </dd>
              </div>
              <div>
                <dt className="text-[var(--fg-muted)]">Hội thoại (convId)</dt>
                <dd className="font-mono [overflow-wrap:anywhere]">
                  {inspectMessage.convId || "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--fg-muted)]">Loại (msgType / origin)</dt>
                <dd className="font-mono">
                  {inspectMessage.msgType || "—"} / {String(inspectMessage.originMsgType ?? "—")}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--fg-muted)]">cliMsgId</dt>
                <dd className="font-mono [overflow-wrap:anywhere]">
                  {inspectMessage.cliMsgId || "—"}
                </dd>
              </div>
              {inspectMessage.localPath ? (
                <div className="sm:col-span-2">
                  <dt className="text-[var(--fg-muted)]">localPath</dt>
                  <dd className="font-mono [overflow-wrap:anywhere]">
                    {inspectMessage.localPath}
                  </dd>
                </div>
              ) : null}
            </dl>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-xs font-semibold text-[var(--fg)]">JSON gốc</h2>
                <CopyButton
                  value={JSON.stringify(inspectMessage.raw ?? inspectMessage, null, 2)}
                  label="Chép JSON"
                  copiedLabel="Đã chép"
                />
              </div>
              <pre className="zkc-scroller max-h-72 overflow-auto rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">
                {JSON.stringify(inspectMessage.raw ?? inspectMessage, null, 2)}
              </pre>
            </div>
          </div>
        ) : null}
      </ModalDialog>
    </div>
  );
}
