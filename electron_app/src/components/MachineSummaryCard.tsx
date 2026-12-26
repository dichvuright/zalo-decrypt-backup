import { AlertTriangle, AppWindow, CheckCircle2, Cpu, Monitor, Users } from "lucide-react";
import { SectionCards, type KpiCardItem } from "@/components/section-cards";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatPlatform, isWindowsPlatform } from "@/lib/utils";
import type { ScanMachineData } from "@/types/zkc";

export interface MachineSummaryCardProps {
  data: ScanMachineData | null;
  scanning: boolean;
  error: string | null;
  onRetry: () => void;
}

export function MachineSummaryCard({
  data,
  scanning,
  error,
  onRetry,
}: MachineSummaryCardProps) {
  const apps = data?.apps ?? [];
  const accounts = data?.accounts ?? [];

  const kpiItems: KpiCardItem[] = [
    {
      id: "zalo-presence",
      label: "Zalo trên máy",
      value: data ? (data.hasZalo ? "Có Zalo" : "Chưa thấy") : "—",
      badge: data ? (data.hasZalo ? "Sẵn sàng" : "Thiếu") : null,
      badgeVariant: data?.hasZalo ? "success" : "warning",
      icon: <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "platform",
      label: "Hệ điều hành",
      value: data ? formatPlatform(data.platform) : "—",
      icon: <Cpu className="size-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "apps",
      label: "App Zalo đã cài",
      value: data ? String(apps.length) : "—",
      badge: data ? `${data.runningProcessCount} PID` : null,
      badgeVariant: data && data.runningProcessCount > 0 ? "secondary" : "outline",
      icon: <AppWindow className="size-3.5 shrink-0" aria-hidden="true" />,
    },
    {
      id: "accounts",
      label: "Tài khoản phát hiện",
      value: data ? String(accounts.length) : "—",
      icon: <Users className="size-3.5 shrink-0" aria-hidden="true" />,
    },
  ];

  return (
    <Card aria-labelledby="machine-summary-title">
      <CardHeader className="flex flex-col gap-2 @[480px]/main:flex-row @[480px]/main:items-start @[480px]/main:justify-between">
        <div className="min-w-0 space-y-1">
          <CardTitle id="machine-summary-title" className="flex items-center gap-2">
            <Monitor className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
            <span>Tổng quan máy &amp; Zalo</span>
          </CardTitle>
          <CardDescription className="tabular-nums">
            {data?.scannedAt
              ? `Lần quét gần nhất: ${data.scannedAt}`
              : scanning
                ? "Đang kiểm tra ứng dụng Zalo và tiến trình trên máy..."
                : "Chưa có dữ liệu quét máy."}
          </CardDescription>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {data ? (
            data.hasZalo ? (
              <Badge variant="success">
                <CheckCircle2 className="size-3.5" aria-hidden="true" />
                <span>Có Zalo</span>
              </Badge>
            ) : (
              <Badge variant="warning">
                <AlertTriangle className="size-3.5" aria-hidden="true" />
                <span>Không tìm thấy Zalo</span>
              </Badge>
            )
          ) : (
            <Badge variant="outline">{scanning ? "Đang quét..." : "Chờ quét"}</Badge>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {error ? (
          <Alert variant="destructive" className="flex-col @[520px]/main:flex-row @[520px]/main:items-center @[520px]/main:justify-between">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                <AlertTitle>Không thể quét máy</AlertTitle>
                <AlertDescription className="[overflow-wrap:anywhere]">{error}</AlertDescription>
              </div>
            </div>
            <Button type="button" variant="outline" size="sm" onClick={onRetry} disabled={scanning}>
              Thử lại
            </Button>
          </Alert>
        ) : null}

        <SectionCards items={kpiItems} />

        {apps.length > 0 ? (
          <div className="space-y-2">
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              Danh sách ứng dụng Zalo ({apps.length})
            </h3>
            <div
              className={
                apps.length > 1
                  ? "grid grid-cols-1 gap-2.5 @[680px]/main:grid-cols-2"
                  : "grid grid-cols-1 gap-2.5"
              }
            >
              {apps.map((app) => {
                const isRunning = Boolean(app.isRunning || (app.pids && app.pids.length > 0));
                const versionText = app.version
                  ? `v${app.version}${app.buildVersion ? ` (${app.buildVersion})` : ""}`
                  : app.buildVersion
                    ? `build ${app.buildVersion}`
                    : "Chưa rõ phiên bản";

                return (
                  <div
                    key={app.appPath}
                    className="rounded-lg border border-border/70 bg-surface/80 p-3 space-y-2 min-w-0"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className="text-[13px] font-semibold text-foreground truncate">
                          {app.appName || "Zalo"}
                        </span>
                        <Badge variant="outline" className="font-mono tabular-nums">
                          {versionText}
                        </Badge>
                      </div>
                      <Badge variant={isRunning ? "success" : "secondary"}>
                        {isRunning
                          ? `Đang chạy${app.pids?.length ? ` (${app.pids.length} PID)` : ""}`
                          : "Đã cài đặt"}
                      </Badge>
                    </div>

                    <dl className="space-y-1 text-xs min-w-0">
                      <div className="flex flex-col gap-0.5 @[440px]/main:flex-row @[440px]/main:gap-2 min-w-0">
                        <dt className="shrink-0 text-muted-foreground">Bundle ID:</dt>
                        <dd className="font-mono [overflow-wrap:anywhere] text-foreground min-w-0">
                          {app.bundleId || "Không rõ"}
                        </dd>
                      </div>
                      <div className="flex flex-col gap-0.5 @[440px]/main:flex-row @[440px]/main:gap-2 min-w-0">
                        <dt className="shrink-0 text-muted-foreground">Đường dẫn:</dt>
                        <dd className="font-mono [overflow-wrap:anywhere] text-foreground min-w-0">
                          {app.appPath}
                        </dd>
                      </div>
                    </dl>
                  </div>
                );
              })}
            </div>
          </div>
        ) : data && !data.hasZalo ? (
          <Alert variant="warning">
            <AlertTriangle className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <AlertTitle>Không tìm thấy ứng dụng Zalo trên máy</AlertTitle>
              <AlertDescription>
                {isWindowsPlatform() || data.platform === "win32"
                  ? "Không phát hiện Zalo.exe trong %LOCALAPPDATA%\\Programs\\Zalo, Program Files hoặc các tiến trình đang chạy. Hãy cài đặt hoặc mở Zalo rồi bấm Quét máy."
                  : "Không phát hiện Zalo trong /Applications, ~/Applications hoặc các tiến trình đang chạy. Hãy cài đặt hoặc mở Zalo rồi bấm Quét máy."}
              </AlertDescription>
            </div>
          </Alert>
        ) : null}
      </CardContent>
    </Card>
  );
}
