import * as React from "react";
import {
  AlertCircle,
  BarChart3,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  FileKey2,
  FolderOpen,
  FolderSearch,
  KeyRound,
  Lightbulb,
  Loader2,
  LockOpen,
  Radio,
  Search,
  Square,
  UserCheck,
} from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { CopyButton } from "@/components/ui/copy-button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { cn, formatBytes, formatDurationSeconds, formatMb, isWindowsPlatform } from "@/lib/utils";
import type {
  BackupInspectData,
  BackupVersionOption,
  CapturedDkeyData,
  DecryptBackupData,
  ZaloAccountInfo,
} from "@/types/zkc";

export interface AccountKeySearchState {
  searching: boolean;
  progress: number | null;
  statusText: string;
  phase?: string;
  port?: number | null;
  source?: string | null;
  error?: string | null;
  stageIndex?: number | null;
  totalStages?: number | null;
  tlsHostsCount?: number | null;
  lastHost?: string | null;
  elapsedSec?: number | null;
  remainingSec?: number | null;
  startedAtMs?: number | null;
}

export interface AccountDecryptState {
  running: boolean;
  result: DecryptBackupData | null;
  error: string | null;
}

export interface AccountCardProps {
  account: ZaloAccountInfo;
  keySearch: AccountKeySearchState;
  dkey: string;
  dkeySavedLocally: boolean;
  capturedDkey: CapturedDkeyData | null;
  backupPath: string;
  backupInspecting: boolean;
  backupMeta: BackupInspectData | null;
  backupInspectError: string | null;
  backupVersion: BackupVersionOption;
  outDir: string;
  decryptState: AccountDecryptState;
  onStartKeySearch: (account: ZaloAccountInfo) => void;
  onCancelKeySearch: (accountId: string) => void;
  onChangeDkey: (accountId: string, value: string) => void;
  onLoadCapturedDkey: (accountId: string) => void;
  onChangeBackupPath: (accountId: string, value: string) => void;
  onBlurBackupPath: (accountId: string, value: string) => void;
  onPickBackupFile: (accountId: string) => void;
  onChangeBackupVersion: (accountId: string, version: BackupVersionOption) => void;
  onChangeOutDir: (accountId: string, value: string) => void;
  onPickOutputDir: (accountId: string) => void;
  onDecrypt: (accountId: string) => void;
  onOpenPath: (targetPath: string) => void;
  onAnalyzeExtractedDir: (dirPath: string, dkey?: string) => void;
}

const VERSION_OPTIONS: { value: BackupVersionOption; label: string; hint: string }[] = [
  { value: "auto", label: "Tự động", hint: "Tự nhận diện" },
  { value: "v2", label: "V2", hint: ".zl.zip" },
  { value: "v1", label: "V1", hint: ".zip" },
];

const SEARCH_STAGES = [
  { index: 1, label: "1. Đóng app" },
  { index: 2, label: "2. Bật proxy" },
  { index: 3, label: "3. Bắt khóa" },
  { index: 4, label: "4. Khôi phục" },
];

function resolveActiveStage(keySearch: AccountKeySearchState): number {
  if (typeof keySearch.stageIndex === "number" && keySearch.stageIndex >= 1) {
    return keySearch.stageIndex;
  }
  const phase = keySearch.phase;
  if (phase === "stopping") return 1;
  if (phase === "starting_proxy") return 2;
  if (phase === "launching_zalo" || phase === "waiting") return 3;
  if (phase === "restoring" || phase === "done" || phase === "cancelled" || phase === "timeout") {
    return 4;
  }
  return keySearch.searching ? 1 : 0;
}

export function AccountCard({
  account,
  keySearch,
  dkey,
  dkeySavedLocally,
  capturedDkey,
  backupPath,
  backupInspecting,
  backupMeta,
  backupInspectError,
  backupVersion,
  outDir,
  decryptState,
  onStartKeySearch,
  onCancelKeySearch,
  onChangeDkey,
  onLoadCapturedDkey,
  onChangeBackupPath,
  onBlurBackupPath,
  onPickBackupFile,
  onChangeBackupVersion,
  onChangeOutDir,
  onPickOutputDir,
  onDecrypt,
  onOpenPath,
  onAnalyzeExtractedDir,
}: AccountCardProps) {
  const uidLabel = account.uid || "Chưa đăng nhập";
  const isRunning =
    typeof account.isRunning === "boolean"
      ? account.isRunning
      : account.status === "running";
  const versionLabel = account.version
    ? `v${account.version}${account.buildVersion ? ` (${account.buildVersion})` : ""}`
    : null;

  const [pidsExpanded, setPidsExpanded] = React.useState(false);

  const dkeyInputId = React.useId();
  const backupInputId = React.useId();
  const outDirInputId = React.useId();

  const [localElapsed, setLocalElapsed] = React.useState(0);
  React.useEffect(() => {
    if (!keySearch.searching || !keySearch.startedAtMs) {
      setLocalElapsed(0);
      return;
    }
    const update = () => {
      setLocalElapsed(Math.max(0, Math.floor((Date.now() - keySearch.startedAtMs!) / 1000)));
    };
    update();
    const id = window.setInterval(update, 1000);
    return () => window.clearInterval(id);
  }, [keySearch.searching, keySearch.startedAtMs]);

  const elapsedSec =
    typeof keySearch.elapsedSec === "number" ? keySearch.elapsedSec : localElapsed;
  const remainingSec =
    typeof keySearch.remainingSec === "number" ? keySearch.remainingSec : null;
  const activeStage = resolveActiveStage(keySearch);
  const showSearchTelemetry =
    keySearch.searching || Boolean(keySearch.statusText) || Boolean(keySearch.error);

  const tarSize = decryptState.result?.tarSize ?? decryptState.result?.tar_size;
  const extractedFiles =
    decryptState.result?.extractedFiles ?? decryptState.result?.extracted_files;
  const resolvedOutDir = decryptState.result?.outDir ?? decryptState.result?.out_dir ?? "";
  const pidList = account.pids ?? [];

  return (
    <Card aria-labelledby={`acc-title-${account.accountId}`}>
      <CardHeader className="space-y-3">
        <div className="flex flex-col gap-2.5 @[520px]:flex-row @[520px]:items-start @[520px]:justify-between min-w-0">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground min-w-0">
              <UserCheck className="size-3.5 shrink-0" aria-hidden="true" />
              <span>Tài khoản Zalo</span>
              {account.displayName ? (
                <span className="font-medium text-foreground truncate">
                  · {account.displayName}
                </span>
              ) : null}
            </div>
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <CardTitle
                id={`acc-title-${account.accountId}`}
                className="font-mono text-sm sm:text-[15px] tabular-nums [overflow-wrap:anywhere]"
              >
                {uidLabel}
              </CardTitle>
              {account.uid ? (
                <CopyButton
                  value={account.uid}
                  label="Chép UID"
                  copiedLabel="Đã chép"
                  ariaLabel={`Sao chép UID ${account.uid}`}
                  size="xs"
                  variant="ghost"
                />
              ) : null}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <Badge variant="outline" className="font-mono tabular-nums">
              <span>{account.appName || "Zalo"}</span>
              {versionLabel ? <span>{versionLabel}</span> : null}
            </Badge>
            <Badge variant={isRunning ? "success" : "secondary"}>
              {isRunning ? "Đang chạy" : "Đã cài đặt"}
            </Badge>
          </div>
        </div>

        <dl className="grid grid-cols-1 gap-2.5 rounded-lg border border-border/70 bg-surface/80 p-3 text-xs @[540px]:grid-cols-2 min-w-0">
          <div className="min-w-0 space-y-0.5">
            <dt className="text-[11px] font-medium text-muted-foreground">
              Đường dẫn ứng dụng (appPath)
            </dt>
            <dd className="font-mono [overflow-wrap:anywhere] text-foreground">
              {account.appPath}
            </dd>
          </div>
          <div className="min-w-0 space-y-0.5">
            <dt className="text-[11px] font-medium text-muted-foreground">
              Thư mục dữ liệu (dataDir)
            </dt>
            <dd className="font-mono [overflow-wrap:anywhere] text-foreground">
              {account.dataDir || "Chưa xác định"}
            </dd>
          </div>

          <div className="min-w-0 space-y-1.5 @[540px]:col-span-2">
            <dt className="text-[11px] font-medium text-muted-foreground">Tiến trình Zalo</dt>
            <dd className="min-w-0">
              {pidList.length > 0 ? (
                <div className="space-y-2">
                  <button
                    type="button"
                    aria-expanded={pidsExpanded}
                    onClick={() => setPidsExpanded((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-border/70 bg-background px-2.5 py-1 text-[11px] font-medium text-foreground tabular-nums hover:bg-surface-hover transition-colors cursor-pointer"
                  >
                    {pidsExpanded ? (
                      <ChevronDown className="size-3.5 text-muted-foreground" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="size-3.5 text-muted-foreground" aria-hidden="true" />
                    )}
                    <span>{pidList.length} tiến trình</span>
                  </button>
                  {pidsExpanded ? (
                    <div className="flex flex-wrap gap-1.5">
                      {pidList.map((pid) => (
                        <span
                          key={pid}
                          className="rounded border border-border/70 bg-background px-2 py-0.5 font-mono text-[11px] tabular-nums text-foreground"
                        >
                          {pid}
                        </span>
                      ))}
                    </div>
                  ) : null}
                </div>
              ) : (
                <span className="text-muted-foreground">Không có tiến trình đang chạy</span>
              )}
            </dd>
          </div>

          {account.userDataDirArg ? (
            <div className="min-w-0 space-y-0.5 @[540px]:col-span-2">
              <dt className="text-[11px] font-medium text-muted-foreground">--user-data-dir</dt>
              <dd className="font-mono [overflow-wrap:anywhere] text-foreground">
                {account.userDataDirArg}
              </dd>
            </div>
          ) : null}
        </dl>
      </CardHeader>

      <CardContent className="space-y-5">
        <Separator className="bg-border/70" />

        {/* Section 1: Tìm kiếm khóa mã hóa */}
        <section aria-label="Tìm kiếm khóa mã hóa" className="space-y-3.5 min-w-0">
          <div className="flex flex-col gap-2.5 @[520px]:flex-row @[520px]:items-center @[520px]:justify-between min-w-0">
            <div className="min-w-0 space-y-0.5">
              <h3 className="flex items-center gap-1.5 text-[13px] font-semibold text-foreground">
                <KeyRound className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                <span>Tìm kiếm khóa mã hóa</span>
              </h3>
              <p className="text-xs text-muted-foreground">
                Khởi động lại riêng Zalo này qua proxy MITM nội bộ để bắt{" "}
                <code className="font-mono">dkey</code> rồi tự khôi phục bình thường.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onLoadCapturedDkey(account.accountId)}
                disabled={keySearch.searching}
                className="h-8 border-border/70"
                title={
                  capturedDkey?.dkey
                    ? `Nạp dkey đã lưu trong captured_dkey.json (${capturedDkey.dkey})`
                    : "Kiểm tra & nạp từ file captured_dkey.json nếu có"
                }
              >
                <FileKey2 className="size-3.5" aria-hidden="true" />
                <span>Nạp captured_dkey.json</span>
              </Button>

              {keySearch.searching ? (
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => onCancelKeySearch(account.accountId)}
                  className="h-8"
                >
                  <Square className="size-3.5" aria-hidden="true" />
                  <span>Hủy tìm kiếm</span>
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="default"
                  size="sm"
                  onClick={() => onStartKeySearch(account)}
                  className="h-8"
                >
                  <Search className="size-3.5" aria-hidden="true" />
                  <span>Tìm kiếm khóa mã hóa</span>
                </Button>
              )}
            </div>
          </div>

          {showSearchTelemetry ? (
            <div className="rounded-lg border border-border/70 bg-surface/80 p-3 space-y-2.5 min-w-0 overflow-hidden">
              {/* 4-stage stepper: concise labels, zero truncation */}
              <ol className="grid grid-cols-2 gap-1.5 @[520px]:grid-cols-4 min-w-0">
                {SEARCH_STAGES.map((st) => {
                  const isDone =
                    !keySearch.searching && keySearch.phase === "done"
                      ? true
                      : activeStage > st.index;
                  const isCurrent = keySearch.searching && activeStage === st.index;
                  return (
                    <li
                      key={st.index}
                      className={cn(
                        "flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[11px] min-w-0",
                        isDone
                          ? "border-border/70 bg-background/80 text-foreground"
                          : isCurrent
                            ? "border-[var(--border-strong)] bg-background text-foreground font-semibold"
                            : "border-border/50 bg-background/40 text-muted-foreground"
                      )}
                    >
                      <span
                        className={cn(
                          "flex size-3.5 shrink-0 items-center justify-center rounded-full text-[9px] font-mono tabular-nums",
                          isDone
                            ? "bg-[var(--success-fg)] text-background"
                            : isCurrent
                              ? "bg-primary text-primary-foreground"
                              : "border border-border/80 text-muted-foreground"
                        )}
                        aria-hidden="true"
                      >
                        {isDone ? <Check className="size-2.5 stroke-[2.5]" /> : st.index}
                      </span>
                      <span className="truncate">{st.label}</span>
                    </li>
                  );
                })}
              </ol>

              {/* Status & telemetry row: guaranteed min-w-0 & wrap */}
              <div className="flex flex-col gap-1.5 @[540px]:flex-row @[540px]:items-center @[540px]:justify-between text-xs min-w-0">
                <span
                  role="status"
                  aria-live="polite"
                  className="font-medium text-foreground min-w-0 flex-1 [overflow-wrap:anywhere]"
                >
                  {keySearch.statusText || (keySearch.searching ? "Đang xử lý..." : "")}
                </span>
                <div className="flex flex-wrap items-center gap-2.5 shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                  {keySearch.port ? (
                    <span className="inline-flex items-center gap-1">
                      <Radio className="size-3" aria-hidden="true" />
                      <span>127.0.0.1:{keySearch.port}</span>
                    </span>
                  ) : null}
                  {typeof keySearch.tlsHostsCount === "number" ? (
                    <span>TLS: {keySearch.tlsHostsCount} host</span>
                  ) : null}
                  {keySearch.searching ? (
                    <span className="inline-flex items-center gap-1">
                      <Clock className="size-3" aria-hidden="true" />
                      <span>
                        {formatDurationSeconds(elapsedSec)}
                        {remainingSec !== null
                          ? ` / còn ${formatDurationSeconds(remainingSec)}`
                          : ""}
                      </span>
                    </span>
                  ) : null}
                  {typeof keySearch.progress === "number" ? (
                    <span>{Math.round(keySearch.progress)}%</span>
                  ) : null}
                </div>
              </div>

              {keySearch.source ? (
                <div className="flex items-center gap-2 rounded-md border border-border/60 bg-background/70 px-2.5 py-1.5 text-[11px] min-w-0">
                  <span className="shrink-0 text-muted-foreground">Nguồn API:</span>
                  <code
                    className="min-w-0 flex-1 truncate font-mono text-foreground"
                    title={keySearch.source}
                  >
                    {keySearch.source}
                  </code>
                  <CopyButton
                    value={keySearch.source}
                    label="Chép"
                    copiedLabel="Đã chép"
                    ariaLabel="Sao chép nguồn API"
                    size="xs"
                    variant="ghost"
                  />
                </div>
              ) : null}

              {keySearch.lastHost ? (
                <div className="text-[11px] text-muted-foreground font-mono truncate min-w-0">
                  Host gần nhất: {keySearch.lastHost}
                </div>
              ) : null}

              {keySearch.searching || typeof keySearch.progress === "number" ? (
                <Progress
                  value={keySearch.progress}
                  label={`Tiến trình tìm kiếm khóa mã hóa cho ${uidLabel}`}
                />
              ) : null}

              {keySearch.searching ? (
                <div
                  className={cn(
                    "flex items-start gap-2 rounded-md border p-2.5 text-xs",
                    elapsedSec >= 10
                      ? "border-[var(--warning-border)] bg-[var(--warning-bg)] text-[var(--warning-fg)]"
                      : "border-border/70 bg-background/70 text-muted-foreground"
                  )}
                >
                  <Lightbulb className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>
                    Nếu quá 10 giây chưa thấy khóa: bấm vào cửa sổ Zalo vừa mở, kiểm tra đã đăng nhập hoặc bấm <strong>Đồng bộ</strong> / mở <strong>Cài đặt → Sao lưu</strong>.
                  </span>
                </div>
              ) : null}

              {keySearch.error ? (
                <p className="text-xs text-[var(--destructive-fg)] flex items-start gap-1.5 [overflow-wrap:anywhere]">
                  <AlertCircle className="size-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{keySearch.error}</span>
                </p>
              ) : null}
            </div>
          ) : null}

          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor={dkeyInputId}>Khóa mã hóa (dkey)</Label>
              {dkeySavedLocally && dkey.trim() ? (
                <span className="text-[11px] text-muted-foreground">
                  Đã lưu cục bộ cho tài khoản này
                </span>
              ) : null}
            </div>
            <div className="flex flex-col gap-2 @[440px]:flex-row @[440px]:items-center min-w-0">
              <Input
                id={dkeyInputId}
                value={dkey}
                onChange={(e) => onChangeDkey(account.accountId, e.target.value)}
                placeholder="Tự động điền sau khi bắt được hoặc nhập dkey thủ công..."
                className="font-mono h-9"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
              />
              <CopyButton
                value={dkey.trim()}
                label="Sao chép"
                copiedLabel="Đã chép"
                ariaLabel={`Sao chép khóa mã hóa của ${uidLabel}`}
                size="default"
              />
            </div>
          </div>
        </section>

        <Separator className="bg-border/70" />

        {/* Section 2: File backup & Giải mã */}
        <section aria-label="File backup và giải mã" className="space-y-3.5 min-w-0">
          <div className="space-y-0.5">
            <h3 className="flex items-center gap-1.5 text-[13px] font-semibold text-foreground">
              <LockOpen className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span>File backup &amp; Giải mã</span>
            </h3>
            <p className="text-xs text-muted-foreground">
              Chọn hoặc nhập đường dẫn file backup thủ công — ứng dụng không tự quét ổ đĩa.
            </p>
          </div>

          <div className="space-y-1.5 min-w-0">
            <Label htmlFor={backupInputId}>Đường dẫn file backup</Label>
            <div className="flex flex-col gap-2 @[480px]:flex-row @[480px]:items-center min-w-0">
              <Input
                id={backupInputId}
                value={backupPath}
                onChange={(e) => onChangeBackupPath(account.accountId, e.target.value)}
                onBlur={(e) => onBlurBackupPath(account.accountId, e.target.value)}
                placeholder={
                  isWindowsPlatform()
                    ? "Nhập đường dẫn C:\\...\\backup_zalo.zl.zip hoặc chọn thủ công..."
                    : "Nhập đường dẫn file backup .zl.zip / .zip hoặc chọn thủ công..."
                }
                className="font-mono h-9"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                aria-invalid={Boolean(backupInspectError)}
              />
              <Button
                type="button"
                variant="outline"
                onClick={() => onPickBackupFile(account.accountId)}
                className="h-9 border-border/70"
              >
                <FolderSearch className="size-3.5" aria-hidden="true" />
                <span>Chọn file...</span>
              </Button>
            </div>

            {backupInspecting ? (
              <p className="text-xs text-muted-foreground flex items-center gap-1.5">
                <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                <span>Đang kiểm tra file backup...</span>
              </p>
            ) : backupInspectError ? (
              <p
                role="status"
                className="text-xs text-[var(--destructive-fg)] flex items-start gap-1.5 [overflow-wrap:anywhere]"
              >
                <AlertCircle className="size-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{backupInspectError}</span>
              </p>
            ) : backupMeta ? (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground min-w-0">
                <Badge variant="secondary" className="font-mono uppercase">
                  {backupMeta.version}
                </Badge>
                <span className="font-mono text-foreground [overflow-wrap:anywhere]">
                  {backupMeta.name}
                </span>
                <span className="tabular-nums">({formatBytes(backupMeta.size)})</span>
              </div>
            ) : null}
          </div>

          <div className="grid grid-cols-1 gap-3.5 @[560px]:grid-cols-12 min-w-0">
            <fieldset className="@[560px]:col-span-5 space-y-1.5 min-w-0">
              <legend className="text-xs font-medium text-foreground">Định dạng backup</legend>
              <div
                role="radiogroup"
                aria-label="Định dạng backup"
                className="grid grid-cols-3 gap-1 h-9 rounded-md border border-border/70 bg-surface p-1"
              >
                {VERSION_OPTIONS.map((opt) => {
                  const selected = backupVersion === opt.value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() => onChangeBackupVersion(account.accountId, opt.value)}
                      className={cn(
                        "rounded px-2 text-xs font-medium transition-colors cursor-pointer min-w-0 truncate",
                        selected
                          ? "bg-primary text-primary-foreground"
                          : "text-muted-foreground hover:text-foreground hover:bg-surface-hover"
                      )}
                      title={`${opt.label} (${opt.hint})`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </fieldset>

            <div className="@[560px]:col-span-7 space-y-1.5 min-w-0">
              <Label htmlFor={outDirInputId}>Thư mục lưu kết quả (tùy chọn)</Label>
              <div className="flex flex-col gap-2 @[440px]:flex-row @[440px]:items-center min-w-0">
                <Input
                  id={outDirInputId}
                  value={outDir}
                  onChange={(e) => onChangeOutDir(account.accountId, e.target.value)}
                  placeholder="Mặc định cạnh file backup..."
                  className="font-mono h-9"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => onPickOutputDir(account.accountId)}
                  className="h-9 border-border/70"
                >
                  <FolderOpen className="size-3.5" aria-hidden="true" />
                  <span>Chọn thư mục...</span>
                </Button>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
            <Button
              type="button"
              variant="default"
              onClick={() => onDecrypt(account.accountId)}
              disabled={decryptState.running}
              className="h-9"
            >
              {decryptState.running ? (
                <>
                  <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                  <span>Đang giải mã...</span>
                </>
              ) : (
                <>
                  <LockOpen className="size-4" aria-hidden="true" />
                  <span>Giải mã</span>
                </>
              )}
            </Button>
          </div>

          {decryptState.result ? (
            <Alert
              variant="success"
              className="flex-col @[640px]:flex-row @[640px]:items-center @[640px]:justify-between gap-3"
            >
              <div className="flex items-start gap-2.5 min-w-0">
                <CheckCircle2 className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
                <div className="min-w-0 space-y-1">
                  <AlertTitle>
                    Giải mã thành công
                    {decryptState.result.version
                      ? ` (${String(decryptState.result.version).toUpperCase()})`
                      : ""}
                  </AlertTitle>
                  <AlertDescription className="space-y-1">
                    <div className="tabular-nums">
                      Đã giải nén{" "}
                      <strong className="font-semibold">{extractedFiles ?? "?"}</strong> tệp ·
                      TAR <strong className="font-semibold">{formatMb(tarSize)}</strong>
                    </div>
                    {resolvedOutDir ? (
                      <div className="font-mono text-[11px] [overflow-wrap:anywhere] opacity-90">
                        {resolvedOutDir}
                      </div>
                    ) : null}
                  </AlertDescription>
                </div>
              </div>

              {resolvedOutDir ? (
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Button
                    type="button"
                    variant="default"
                    size="sm"
                    onClick={() => onAnalyzeExtractedDir(resolvedOutDir, dkey.trim() || undefined)}
                    className="h-8"
                  >
                    <BarChart3 className="size-3.5" aria-hidden="true" />
                    <span>Phân tích dữ liệu ngay</span>
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => onOpenPath(resolvedOutDir)}
                    className="h-8 border-border/70"
                  >
                    <FolderOpen className="size-3.5" aria-hidden="true" />
                    <span>Mở thư mục kết quả</span>
                  </Button>
                </div>
              ) : null}
            </Alert>
          ) : null}

          {decryptState.error ? (
            <Alert variant="destructive">
              <AlertCircle className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                <AlertTitle>Giải mã thất bại</AlertTitle>
                <AlertDescription className="[overflow-wrap:anywhere]">
                  {decryptState.error}
                </AlertDescription>
              </div>
            </Alert>
          ) : null}
        </section>
      </CardContent>
    </Card>
  );
}
