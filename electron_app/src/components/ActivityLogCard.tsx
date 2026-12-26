import * as React from "react";
import { Search, Terminal, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { CopyButton } from "@/components/ui/copy-button";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { cn } from "@/lib/utils";
import type { LogEntry } from "@/types/zkc";

export interface ActivityLogCardProps {
  logs: LogEntry[];
  onClearLogs: () => void;
  fullHeight?: boolean;
}

const LEVEL_PREFIX: Record<LogEntry["level"], string> = {
  info: "INFO",
  ok: "OK",
  warn: "WARN",
  err: "ERR",
};

const LEVEL_CLASS: Record<LogEntry["level"], string> = {
  info: "text-[var(--fg-muted)]",
  ok: "text-[var(--success-fg)]",
  warn: "text-[var(--warning-fg)]",
  err: "text-[var(--destructive-fg)]",
};

export function ActivityLogCard({ logs, onClearLogs, fullHeight = false }: ActivityLogCardProps) {
  const [filterAccount, setFilterAccount] = React.useState<string>("all");
  const [filterLevel, setFilterLevel] = React.useState<string>("all");
  const [searchText, setSearchText] = React.useState("");
  const scrollerRef = React.useRef<HTMLDivElement>(null);

  const accountFilters = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const item of logs) {
      if (item.accountId) {
        map.set(item.accountId, item.accountLabel || item.accountId);
      }
    }
    return Array.from(map.entries());
  }, [logs]);

  React.useEffect(() => {
    if (filterAccount !== "all" && !accountFilters.some(([id]) => id === filterAccount)) {
      setFilterAccount("all");
    }
  }, [accountFilters, filterAccount]);

  const visibleLogs = React.useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return logs.filter((entry) => {
      if (filterAccount !== "all" && entry.accountId !== filterAccount) return false;
      if (filterLevel !== "all" && entry.level !== filterLevel) return false;
      if (q && !entry.message.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [logs, filterAccount, filterLevel, searchText]);

  React.useEffect(() => {
    const el = scrollerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [visibleLogs.length]);

  const plainLogText = React.useMemo(() => {
    return visibleLogs
      .map((item) => {
        const tag = item.accountLabel ? ` [${item.accountLabel}]` : "";
        return `[${item.time}] [${LEVEL_PREFIX[item.level]}]${tag} ${item.message}`;
      })
      .join("\n");
  }, [visibleLogs]);

  return (
    <Card aria-labelledby="activity-log-title">
      <CardHeader className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Terminal className="size-4 shrink-0 text-[var(--fg-muted)]" aria-hidden="true" />
            <CardTitle id="activity-log-title">Nhật ký</CardTitle>
            <Badge variant="secondary" className="font-mono">
              {visibleLogs.length}/{logs.length}
            </Badge>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <CopyButton
              value={plainLogText}
              label="Sao chép"
              copiedLabel="Đã chép"
              ariaLabel="Sao chép nhật ký đang hiển thị"
              size="sm"
              variant="outline"
            />
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={onClearLogs}
              disabled={logs.length === 0}
            >
              <Trash2 className="size-3.5" aria-hidden="true" />
              <span>Xóa</span>
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2 @[580px]/main:grid-cols-12">
          <div className="relative @[580px]/main:col-span-5 min-w-0">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-[var(--fg-muted)]"
              aria-hidden="true"
            />
            <Input
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder="Tìm kiếm trong nhật ký..."
              aria-label="Tìm kiếm trong nhật ký"
              className="pl-8"
            />
          </div>

          <div className="@[580px]/main:col-span-3 min-w-0">
            <NativeSelect
              aria-label="Lọc theo mức độ nhật ký"
              value={filterLevel}
              onChange={(e) => setFilterLevel(e.target.value)}
            >
              <option value="all">Tất cả mức độ</option>
              <option value="ok">OK</option>
              <option value="warn">Cảnh báo</option>
              <option value="err">Lỗi</option>
              <option value="info">Thông tin</option>
            </NativeSelect>
          </div>

          <div className="@[580px]/main:col-span-4 min-w-0">
            <NativeSelect
              aria-label="Lọc theo tài khoản"
              value={filterAccount}
              onChange={(e) => setFilterAccount(e.target.value)}
            >
              <option value="all">Tất cả tài khoản</option>
              {accountFilters.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </NativeSelect>
          </div>
        </div>
      </CardHeader>

      <CardContent>
        <div
          ref={scrollerRef}
          tabIndex={0}
          aria-label="Nội dung nhật ký hoạt động"
          className={cn(
            "zkc-scroller w-full overflow-y-auto rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-xs leading-relaxed",
            fullHeight ? "h-[calc(100dvh-18rem)] min-h-64" : "h-56 sm:h-64"
          )}
        >
          {visibleLogs.length === 0 ? (
            <p className="text-[var(--fg-muted)]">
              {logs.length === 0
                ? "Chưa có nhật ký hoạt động."
                : "Không có dòng nhật ký nào khớp bộ lọc hiện tại."}
            </p>
          ) : (
            <ul className="space-y-1">
              {visibleLogs.map((entry) => (
                <li key={entry.id} className="[overflow-wrap:anywhere] whitespace-pre-wrap">
                  <span className="text-[var(--fg-muted)]">[{entry.time}] </span>
                  <span className={cn("font-semibold", LEVEL_CLASS[entry.level])}>
                    [{LEVEL_PREFIX[entry.level]}]
                  </span>
                  {entry.accountLabel ? (
                    <span className="text-[var(--fg-muted)]"> [{entry.accountLabel}]</span>
                  ) : null}{" "}
                  <span className="text-[var(--fg)]">{entry.message}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
