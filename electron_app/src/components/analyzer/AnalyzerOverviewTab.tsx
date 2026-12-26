import { AlertTriangle, Calendar, Files, MessageSquare, MessagesSquare } from "lucide-react";
import { SectionCards, type KpiCardItem } from "@/components/section-cards";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatBytes, formatNumber, formatShortDate } from "@/lib/utils";
import type { AnalyzeDirData } from "@/types/zkc";

export interface AnalyzerOverviewTabProps {
  data: AnalyzeDirData;
}

export function AnalyzerOverviewTab({ data }: AnalyzerOverviewTabProps) {
  const {
    summary,
    msgTypeBreakdown = [],
    timelineByDay = [],
    activityByHour = [],
    topSenders = [],
    fileStats = [],
  } = data;

  const maxTimeline = Math.max(1, ...timelineByDay.map((d) => d.count));
  const maxHour = Math.max(1, ...activityByHour.map((h) => h.count));
  const maxMsgType = Math.max(1, ...msgTypeBreakdown.map((m) => m.count));
  const maxSender = Math.max(1, ...topSenders.map((s) => s.count));
  const maxFileCount = Math.max(1, ...fileStats.map((f) => f.count));

  const hours24 = Array.from({ length: 24 }, (_, hour) => {
    const match = activityByHour.find((item) => item.hour === hour);
    return { hour, count: match?.count ?? 0 };
  });

  const dateText =
    summary.dateRange?.startMs || summary.dateRange?.endMs
      ? `${formatShortDate(summary.dateRange?.startMs)} → ${formatShortDate(summary.dateRange?.endMs)}`
      : "Chưa có dữ liệu";

  const kpiItems: KpiCardItem[] = [
    {
      id: "conversations",
      label: "Hội thoại",
      value: formatNumber(summary.totalConversations),
      badge: `1-1: ${formatNumber(summary.directConversations)}`,
      badgeVariant: "secondary",
      footerTitle: `Nhóm: ${formatNumber(summary.groupConversations)} · Ghim: ${formatNumber(summary.pinnedConversations)}`,
      icon: <MessagesSquare className="size-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "messages",
      label: "Tổng tin nhắn",
      value: formatNumber(summary.totalMessages),
      badge: `${data.dbFiles.length} DB`,
      badgeVariant: "outline",
      footerSub: data.ownerUid ? `Owner UID: ${data.ownerUid}` : "Dữ liệu hội thoại đã đọc",
      icon: <MessageSquare className="size-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "date-range",
      label: "Khoảng thời gian",
      value: dateText,
      footerSub: `${timelineByDay.length} ngày có hoạt động`,
      icon: <Calendar className="size-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "files",
      label: "Tệp & Media",
      value: formatNumber(summary.totalFiles),
      badge: formatBytes(summary.totalBytes),
      badgeVariant: "secondary",
      footerSub: `Ảnh: ${formatNumber(summary.imageCount)} · Tài liệu: ${formatNumber(summary.documentCount)}`,
      icon: <Files className="size-3.5 shrink-0" aria-hidden="true" />,
    },
  ];

  return (
    <div className="space-y-4 min-w-0">
      {summary.needsDkeyForZb ? (
        <Alert variant="warning">
          <AlertTriangle className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <AlertTitle>Phát hiện tệp database .zb cũ cần dkey</AlertTitle>
            <AlertDescription>
              Thư mục có chứa tệp <code className="font-mono">.zb</code> mã hóa XOR. Hãy nhập đúng{" "}
              <code className="font-mono">dkey</code> ở thanh phía trên và bấm{" "}
              <strong>Phân tích</strong> lại để giải mã đầy đủ nội dung.
            </AlertDescription>
          </div>
        </Alert>
      ) : null}

      <SectionCards items={kpiItems} />

      {/* Charts Grid — strictly flat monochrome, ZERO gradients */}
      <div className="grid grid-cols-1 gap-4 @[720px]/main:grid-cols-2">
        {/* 1. Phân bố loại tin nhắn */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Phân bố loại tin nhắn</CardTitle>
            <CardDescription>Thống kê theo msgType / originMsgType thực tế</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {msgTypeBreakdown.length === 0 ? (
              <p className="text-xs text-[var(--fg-muted)]">Chưa có dữ liệu loại tin nhắn.</p>
            ) : (
              msgTypeBreakdown.slice(0, 10).map((item) => {
                const widthPct = Math.max(2, Math.round((item.count / maxMsgType) * 100));
                return (
                  <div key={`${item.msgType}-${item.originMsgType ?? ""}`} className="space-y-1">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="truncate font-medium text-[var(--fg)]">
                        {item.label}{" "}
                        <span className="font-mono text-[11px] text-[var(--fg-muted)]">
                          ({item.msgType})
                        </span>
                      </span>
                      <span className="shrink-0 font-mono text-[11px] text-[var(--fg-muted)]">
                        {formatNumber(item.count)} ({item.percent.toFixed(1)}%)
                      </span>
                    </div>
                    <div className="h-2 w-full rounded bg-[var(--surface)] overflow-hidden">
                      <div
                        className="h-full rounded bg-[var(--fg)]"
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>

        {/* 2. Top người gửi */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Top người gửi</CardTitle>
            <CardDescription>Xếp hạng theo số lượng tin nhắn</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {topSenders.length === 0 ? (
              <p className="text-xs text-[var(--fg-muted)]">Chưa có dữ liệu người gửi.</p>
            ) : (
              topSenders.slice(0, 10).map((sender) => {
                const widthPct = Math.max(2, Math.round((sender.count / maxSender) * 100));
                return (
                  <div key={sender.uid} className="space-y-1">
                    <div className="flex items-center justify-between gap-2 text-xs min-w-0">
                      <span className="flex items-center gap-1.5 min-w-0 truncate font-medium text-[var(--fg)]">
                        <span className="truncate">{sender.displayName || sender.uid}</span>
                        {sender.isSelf ? (
                          <Badge variant="default" className="px-1.5 py-0 text-[10px]">
                            Tôi
                          </Badge>
                        ) : null}
                      </span>
                      <span className="shrink-0 font-mono text-[11px] text-[var(--fg-muted)]">
                        {formatNumber(sender.count)} ({sender.percent.toFixed(1)}%)
                      </span>
                    </div>
                    <div className="h-2 w-full rounded bg-[var(--surface)] overflow-hidden">
                      <div
                        className="h-full rounded bg-[var(--fg)]"
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>

        {/* 3. Hoạt động theo giờ (00h–23h) */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Hoạt động theo giờ (00h–23h)</CardTitle>
            <CardDescription>Mật độ nhắn tin theo khung giờ trong ngày</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex h-36 items-end gap-1 pt-4">
              {hours24.map((h) => {
                const heightPct = h.count > 0 ? Math.max(6, Math.round((h.count / maxHour) * 100)) : 2;
                return (
                  <div
                    key={h.hour}
                    className="flex flex-1 flex-col items-center justify-end gap-1 h-full min-w-0"
                    title={`${String(h.hour).padStart(2, "0")}h: ${formatNumber(h.count)} tin nhắn`}
                  >
                    <div className="w-full flex-1 flex items-end">
                      <div
                        className={
                          h.count > 0
                            ? "w-full rounded-t bg-[var(--fg)]"
                            : "w-full rounded-t bg-[var(--border)]"
                        }
                        style={{ height: `${heightPct}%` }}
                      />
                    </div>
                    <span className="font-mono text-[9px] text-[var(--fg-muted)]">
                      {h.hour % 3 === 0 ? String(h.hour).padStart(2, "0") : ""}
                    </span>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>

        {/* 4. Hoạt động theo ngày */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Hoạt động theo ngày</CardTitle>
            <CardDescription>
              {timelineByDay.length > 0
                ? `${timelineByDay.length} ngày gần nhất có dữ liệu`
                : "Chưa có dữ liệu theo ngày"}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {timelineByDay.length === 0 ? (
              <p className="text-xs text-[var(--fg-muted)]">Chưa có thống kê theo ngày.</p>
            ) : (
              <div className="zkc-scroller max-h-44 overflow-y-auto space-y-2 pr-1">
                {timelineByDay.slice(-24).reverse().map((day) => {
                  const widthPct = Math.max(3, Math.round((day.count / maxTimeline) * 100));
                  return (
                    <div key={day.date} className="flex items-center gap-2 text-xs">
                      <span className="w-24 shrink-0 font-mono text-[11px] text-[var(--fg-muted)]">
                        {day.date}
                      </span>
                      <div className="h-2.5 flex-1 rounded bg-[var(--surface)] overflow-hidden">
                        <div
                          className="h-full rounded bg-[var(--fg)]"
                          style={{ width: `${widthPct}%` }}
                        />
                      </div>
                      <span className="w-12 shrink-0 text-right font-mono text-[11px] text-[var(--fg)]">
                        {formatNumber(day.count)}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>

        {/* 5. Thống kê định dạng tệp */}
        <Card className="@[720px]/main:col-span-2">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Thống kê định dạng tệp</CardTitle>
            <CardDescription>Phân loại tệp đã giải nén theo đuôi tệp và dung lượng</CardDescription>
          </CardHeader>
          <CardContent>
            {fileStats.length === 0 ? (
              <p className="text-xs text-[var(--fg-muted)]">Không có tệp đính kèm nào.</p>
            ) : (
              <div className="grid grid-cols-1 gap-2.5 @[480px]/main:grid-cols-2 @[760px]/main:grid-cols-3">
                {fileStats.map((stat) => {
                  const widthPct = Math.max(4, Math.round((stat.count / maxFileCount) * 100));
                  return (
                    <div
                      key={`${stat.category}-${stat.ext}`}
                      className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-2.5 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <Badge variant="outline" className="font-mono uppercase">
                            {stat.ext || "khác"}
                          </Badge>
                          <span className="truncate text-[var(--fg-muted)]">{stat.category}</span>
                        </div>
                        <span className="shrink-0 font-mono text-[11px] text-[var(--fg)]">
                          {formatNumber(stat.count)} · {formatBytes(stat.totalBytes)}
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded bg-[var(--bg)] overflow-hidden">
                        <div
                          className="h-full rounded bg-[var(--fg)]"
                          style={{ width: `${widthPct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
