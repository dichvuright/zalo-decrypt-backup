import * as React from "react";
import { AlertTriangle, Info } from "lucide-react";
import {
  AccountCard,
  type AccountDecryptState,
  type AccountKeySearchState,
} from "@/components/AccountCard";
import { ActivityLogCard } from "@/components/ActivityLogCard";
import { AnalyzerView } from "@/components/analyzer/AnalyzerView";
import { AppSidebar } from "@/components/app-sidebar";
import { GuideView } from "@/components/GuideView";
import { MachineSummaryCard } from "@/components/MachineSummaryCard";
import { QuickStartStepper } from "@/components/QuickStartStepper";
import { SiteHeader, type ThemeMode } from "@/components/site-header";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Card, CardContent } from "@/components/ui/card";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { TooltipProvider } from "@/components/ui/tooltip";
import {
  formatIpcError,
  isWindowsPlatform,
  nowTimeLabel,
  readStoredDkeys,
  writeStoredDkey,
} from "@/lib/utils";
import type {
  AnalyzeDirData,
  BackupInspectData,
  BackupVersionOption,
  CapturedDkeyData,
  KeySearchDoneData,
  KeySearchLogEvent,
  KeySearchStatusEvent,
  LogEntry,
  NavSection,
  ScanMachineData,
  ZaloAccountInfo,
} from "@/types/zkc";

const THEME_STORAGE_KEY = "zkc-theme";

function readInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignore storage errors
  }
  return "dark";
}

function applyThemeToDocument(theme: ThemeMode) {
  const root = document.documentElement;
  root.setAttribute("data-theme", theme);
  root.classList.toggle("dark", theme === "dark");
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = theme === "light" ? "light" : "dark";
  }
}

function makeFallbackManualAccount(): ZaloAccountInfo {
  const isWin = isWindowsPlatform();
  const isMac =
    typeof window !== "undefined" &&
    (window.zkc?.platform
      ? window.zkc.platform === "darwin"
      : /Mac/i.test(navigator.platform || navigator.userAgent));

  return {
    accountId: "manual-fallback",
    uid: null,
    appName: "Zalo (Thủ công)",
    appPath: isWin
      ? "C:\\Users\\<User>\\AppData\\Local\\Programs\\Zalo\\Zalo.exe"
      : isMac
        ? "/Applications/Zalo.app"
        : "Zalo",
    dataDir: null,
    isRunning: false,
    pids: [],
    status: "manual",
  };
}

function normalizeLogLevel(raw?: string): LogEntry["level"] {
  if (!raw) return "info";
  const v = raw.toLowerCase();
  if (v === "ok" || v === "success") return "ok";
  if (v === "warn" || v === "warning") return "warn";
  if (v === "err" || v === "error") return "err";
  return "info";
}

function defaultAccountSearchState(): AccountKeySearchState {
  return {
    searching: false,
    progress: null,
    statusText: "",
    port: null,
    source: null,
    error: null,
    stageIndex: null,
    totalStages: null,
    tlsHostsCount: null,
    lastHost: null,
    elapsedSec: null,
    remainingSec: null,
    startedAtMs: null,
  };
}

function defaultDecryptState(): AccountDecryptState {
  return {
    running: false,
    result: null,
    error: null,
  };
}

export function App() {
  const [theme, setTheme] = React.useState<ThemeMode>(() => {
    const initial = readInitialTheme();
    applyThemeToDocument(initial);
    return initial;
  });

  const [activeSection, setActiveSection] = React.useState<NavSection>("overview");
  const [scanning, setScanning] = React.useState(false);
  const [scanData, setScanData] = React.useState<ScanMachineData | null>(null);
  const [scanError, setScanError] = React.useState<string | null>(null);

  // Saved dkey tracking (localStorage per accountId + captured_dkey.json)
  const [storedDkeys, setStoredDkeys] = React.useState<Record<string, string>>(() =>
    readStoredDkeys()
  );
  const [dkeyByAccount, setDkeyByAccount] = React.useState<Record<string, string>>(() =>
    readStoredDkeys()
  );
  const [capturedDkey, setCapturedDkey] = React.useState<CapturedDkeyData | null>(null);

  // Isolated per-account states keyed by accountId
  const [keySearchByAccount, setKeySearchByAccount] = React.useState<
    Record<string, AccountKeySearchState>
  >({});
  const [backupPathByAccount, setBackupPathByAccount] = React.useState<Record<string, string>>({});
  const [backupInspectingByAccount, setBackupInspectingByAccount] = React.useState<
    Record<string, boolean>
  >({});
  const [backupMetaByAccount, setBackupMetaByAccount] = React.useState<
    Record<string, BackupInspectData | null>
  >({});
  const [backupErrorByAccount, setBackupErrorByAccount] = React.useState<
    Record<string, string | null>
  >({});
  const [versionByAccount, setVersionByAccount] = React.useState<
    Record<string, BackupVersionOption>
  >({});
  const [outDirByAccount, setOutDirByAccount] = React.useState<Record<string, string>>({});
  const [decryptByAccount, setDecryptByAccount] = React.useState<
    Record<string, AccountDecryptState>
  >({});

  // Data Analyzer state
  const [analyzerDir, setAnalyzerDir] = React.useState("");
  const [analyzerDkey, setAnalyzerDkey] = React.useState("");
  const [analyzing, setAnalyzing] = React.useState(false);
  const [analyzeError, setAnalyzeError] = React.useState<string | null>(null);
  const [analysisData, setAnalysisData] = React.useState<AnalyzeDirData | null>(null);

  const [logs, setLogs] = React.useState<LogEntry[]>([]);
  const inspectTimersRef = React.useRef<Record<string, number>>({});
  const accountsRef = React.useRef<ZaloAccountInfo[]>([]);
  const recentDoneErrRef = React.useRef<Record<string, number>>({});

  const resolveAccountLabel = React.useCallback((accountId?: string): string | undefined => {
    if (!accountId) return undefined;
    const acc = accountsRef.current.find((item) => item.accountId === accountId);
    if (!acc) return accountId;
    return acc.uid || acc.appName || accountId;
  }, []);

  const appendLog = React.useCallback(
    (level: LogEntry["level"], message: string, accountId?: string, customTime?: string) => {
      if (!message) return;
      const entry: LogEntry = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        time: customTime || nowTimeLabel(),
        accountId,
        accountLabel: resolveAccountLabel(accountId),
        level,
        message,
      };
      setLogs((prev) => [...prev.slice(-499), entry]);
    },
    [resolveAccountLabel]
  );

  React.useEffect(() => {
    accountsRef.current = scanData?.accounts ?? [];
  }, [scanData]);

  React.useEffect(() => {
    applyThemeToDocument(theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
    void window.zkc?.setTheme?.(theme);
  }, [theme]);

  const handleToggleTheme = React.useCallback(() => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }, []);

  const saveAccountDkey = React.useCallback((accountId: string, val: string, persist = true) => {
    setDkeyByAccount((prev) => ({ ...prev, [accountId]: val }));
    if (persist) {
      writeStoredDkey(accountId, val);
      setStoredDkeys((prev) => {
        const next = { ...prev };
        if (val.trim()) next[accountId] = val.trim();
        else delete next[accountId];
        return next;
      });
    }
  }, []);

  const refreshCapturedDkeyFile = React.useCallback(async (): Promise<CapturedDkeyData | null> => {
    const api = window.zkc;
    if (!api?.readCapturedDkeyFile) return null;
    try {
      const res = await api.readCapturedDkeyFile();
      if (res.ok && res.data) {
        setCapturedDkey(res.data);
        return res.data;
      }
    } catch {
      // ignore optional file read error
    }
    return null;
  }, []);

  const handleScanMachine = React.useCallback(async () => {
    const api = window.zkc;
    if (!api) {
      setScanError("Không tìm thấy cầu nối IPC window.zkc (preload chưa sẵn sàng).");
      return;
    }
    setScanning(true);
    setScanError(null);
    appendLog("info", "Đang quét thông tin Zalo và tài khoản trên máy...");

    try {
      const res = await api.scanMachine();
      if (!res.ok || !res.data) {
        const errText = formatIpcError(res.error, "Quét máy thất bại");
        setScanError(errText);
        appendLog("err", `Quét máy thất bại: ${errText}`);
        return;
      }

      setScanData(res.data);
      const { hasZalo, apps, accounts, runningProcessCount } = res.data;
      appendLog(
        hasZalo ? "ok" : "warn",
        hasZalo
          ? `Phát hiện ${apps.length} app Zalo (${runningProcessCount} tiến trình chạy), ${accounts.length} tài khoản.`
          : "Không tìm thấy Zalo trên máy."
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setScanError(msg);
      appendLog("err", `Lỗi quét máy: ${msg}`);
    } finally {
      setScanning(false);
    }
  }, [appendLog]);

  React.useEffect(() => {
    void handleScanMachine();
    void refreshCapturedDkeyFile();
  }, [handleScanMachine, refreshCapturedDkeyFile]);

  React.useEffect(() => {
    const api = window.zkc;
    if (!api) return;

    const unsubStatus = api.onKeySearchStatus((raw: KeySearchStatusEvent | string) => {
      if (typeof raw === "string") {
        appendLog("info", raw);
        return;
      }
      const accountId = raw.accountId;
      if (!accountId) return;
      const msg = raw.message || raw.status || "";
      const isTerminalPhase =
        raw.phase === "done" || raw.phase === "cancelled" || raw.phase === "timeout";
      setKeySearchByAccount((prev) => {
        const cur = prev[accountId] ?? defaultAccountSearchState();
        return {
          ...prev,
          [accountId]: {
            ...cur,
            searching: isTerminalPhase ? false : true,
            statusText: msg || cur.statusText,
            phase: raw.phase ?? cur.phase,
            progress: typeof raw.progress === "number" ? raw.progress : cur.progress,
            port: raw.port ?? cur.port,
            stageIndex: raw.stageIndex ?? cur.stageIndex,
            totalStages: raw.totalStages ?? cur.totalStages,
            tlsHostsCount: raw.tlsHostsCount ?? cur.tlsHostsCount,
            lastHost: raw.lastHost ?? cur.lastHost,
            elapsedSec: raw.elapsedSec ?? cur.elapsedSec,
            remainingSec: raw.remainingSec ?? cur.remainingSec,
          },
        };
      });
    });

    const unsubLog = api.onKeySearchLog((raw: KeySearchLogEvent | string) => {
      if (typeof raw === "string") {
        appendLog("info", raw);
        return;
      }
      const text = raw.message || raw.line || "";
      if (!text) return;
      appendLog(normalizeLogLevel(raw.level), text, raw.accountId, raw.time);
    });

    const unsubDone = api.onKeySearchDone((payload: KeySearchDoneData) => {
      if (!payload?.accountId) return;
      const { accountId, found, cancelled, dkey, source, port, capturedUid, error } = payload;

      setKeySearchByAccount((prev) => {
        const cur = prev[accountId] ?? defaultAccountSearchState();
        let statusText = cur.statusText;
        let errText: string | null = null;

        if (found && dkey) {
          statusText = "Đã bắt được khóa mã hóa (dkey)";
        } else if (cancelled) {
          statusText = "Đã hủy tìm kiếm khóa mã hóa.";
        } else if (error) {
          errText = formatIpcError(error, "Tìm kiếm khóa mã hóa thất bại");
          statusText = "Tìm kiếm khóa mã hóa thất bại.";
        } else {
          statusText = "Không bắt được dkey trước khi hết thời gian chờ.";
        }

        return {
          ...prev,
          [accountId]: {
            ...cur,
            searching: false,
            progress: found ? 100 : null,
            phase: found ? "done" : cancelled ? "cancelled" : error ? "error" : "timeout",
            stageIndex: 4,
            statusText,
            port: port ?? cur.port,
            source: source ?? cur.source,
            error: errText,
          },
        };
      });

      if (found && dkey) {
        saveAccountDkey(accountId, dkey, true);
        const uidNote = capturedUid ? ` · UID ${capturedUid}` : "";
        appendLog("ok", `Bắt được dkey: ${dkey}${uidNote}${source ? ` (${source})` : ""}`, accountId);
        void refreshCapturedDkeyFile();
      } else if (cancelled) {
        appendLog("warn", "Đã hủy tìm kiếm khóa mã hóa.", accountId);
      } else if (error) {
        recentDoneErrRef.current[accountId] = Date.now();
        appendLog("err", formatIpcError(error, "Tìm kiếm thất bại"), accountId);
      } else {
        appendLog("warn", "Kết thúc tìm kiếm nhưng chưa bắt được dkey.", accountId);
      }
    });

    return () => {
      unsubStatus?.();
      unsubLog?.();
      unsubDone?.();
    };
  }, [appendLog, refreshCapturedDkeyFile, saveAccountDkey]);

  React.useEffect(() => {
    const timers = inspectTimersRef.current;
    return () => {
      for (const id of Object.values(timers)) {
        window.clearTimeout(id);
      }
    };
  }, []);

  const inspectBackupForAccount = React.useCallback(
    async (accountId: string, rawPath: string) => {
      const api = window.zkc;
      const trimmed = rawPath.trim();

      if (!trimmed) {
        setBackupInspectingByAccount((prev) => ({ ...prev, [accountId]: false }));
        setBackupMetaByAccount((prev) => ({ ...prev, [accountId]: null }));
        setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: null }));
        return;
      }

      if (!api) return;
      setBackupInspectingByAccount((prev) => ({ ...prev, [accountId]: true }));
      setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: null }));

      try {
        const res = await api.inspectBackupPath(trimmed);
        if (!res.ok || !res.data) {
          setBackupMetaByAccount((prev) => ({ ...prev, [accountId]: null }));
          setBackupErrorByAccount((prev) => ({
            ...prev,
            [accountId]: formatIpcError(res.error, "Đường dẫn file backup không hợp lệ"),
          }));
          return;
        }
        setBackupMetaByAccount((prev) => ({ ...prev, [accountId]: res.data! }));
        setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: null }));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setBackupMetaByAccount((prev) => ({ ...prev, [accountId]: null }));
        setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: msg }));
      } finally {
        setBackupInspectingByAccount((prev) => ({ ...prev, [accountId]: false }));
      }
    },
    []
  );

  const handleStartKeySearch = React.useCallback(
    async (account: ZaloAccountInfo) => {
      const api = window.zkc;
      if (!api) return;
      const { accountId } = account;

      setKeySearchByAccount((prev) => ({
        ...prev,
        [accountId]: {
          ...defaultAccountSearchState(),
          searching: true,
          progress: 10,
          phase: "stopping",
          stageIndex: 1,
          totalStages: 4,
          startedAtMs: Date.now(),
          statusText: "Đang khởi tạo proxy MITM và khởi động lại Zalo...",
        },
      }));
      appendLog("info", `Bắt đầu tìm kiếm khóa mã hóa cho ${account.appPath}...`, accountId);

      try {
        const res = await api.startKeySearch({
          accountId,
          appPath: account.appPath,
          dataDir: account.dataDir ?? undefined,
          userDataDirArg: account.userDataDirArg ?? undefined,
          pids: account.pids ?? [],
          uid: account.uid ?? undefined,
          timeoutSec: 90,
        });

        if (!res.ok) {
          const errText = formatIpcError(res.error, "Không thể bắt đầu tìm kiếm khóa mã hóa");
          setKeySearchByAccount((prev) => ({
            ...prev,
            [accountId]: {
              ...(prev[accountId] ?? defaultAccountSearchState()),
              searching: false,
              progress: null,
              statusText: "Tìm kiếm khóa mã hóa gặp lỗi.",
              error: errText,
            },
          }));
          const lastDoneTs = recentDoneErrRef.current[accountId] ?? 0;
          if (Date.now() - lastDoneTs > 1500) {
            appendLog("err", errText, accountId);
          }
          return;
        }

        const data = res.data;
        if (data) {
          setKeySearchByAccount((prev) => {
            const cur = prev[accountId] ?? defaultAccountSearchState();
            return {
              ...prev,
              [accountId]: {
                ...cur,
                searching: false,
                progress: data.found ? 100 : null,
                statusText: data.found
                  ? "Đã bắt được khóa mã hóa (dkey)"
                  : data.cancelled
                    ? "Đã hủy tìm kiếm khóa mã hóa."
                    : "Chưa bắt được dkey trong thời gian chờ.",
                port: data.port ?? cur.port,
                source: data.source ?? cur.source,
                error: null,
              },
            };
          });
          if (data.found && data.dkey) {
            saveAccountDkey(accountId, data.dkey, true);
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setKeySearchByAccount((prev) => ({
          ...prev,
          [accountId]: {
            ...(prev[accountId] ?? defaultAccountSearchState()),
            searching: false,
            progress: null,
            statusText: "Tìm kiếm khóa mã hóa gặp lỗi.",
            error: msg,
          },
        }));
        appendLog("err", `Lỗi tìm kiếm khóa: ${msg}`, accountId);
      }
    },
    [appendLog, saveAccountDkey]
  );

  const handleCancelKeySearch = React.useCallback(
    async (accountId: string) => {
      const api = window.zkc;
      if (!api) return;
      setKeySearchByAccount((prev) => ({
        ...prev,
        [accountId]: {
          ...(prev[accountId] ?? defaultAccountSearchState()),
          statusText: "Đang hủy tìm kiếm và khôi phục Zalo...",
        },
      }));
      appendLog("warn", "Đang gửi yêu cầu hủy tìm kiếm...", accountId);
      try {
        const res = await api.cancelKeySearch(accountId);
        if (!res.ok) {
          const msg = formatIpcError(res.error, "Hủy tìm kiếm thất bại");
          appendLog("err", msg, accountId);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        appendLog("err", `Lỗi khi hủy: ${msg}`, accountId);
      }
    },
    [appendLog]
  );

  const handleChangeDkey = React.useCallback(
    (accountId: string, value: string) => {
      saveAccountDkey(accountId, value, true);
    },
    [saveAccountDkey]
  );

  const handleLoadCapturedDkey = React.useCallback(
    async (accountId: string) => {
      const fresh = await refreshCapturedDkeyFile();
      if (!fresh || !fresh.exists || !fresh.dkey) {
        appendLog("warn", "Không tìm thấy khóa hợp lệ trong captured_dkey.json.", accountId);
        return;
      }
      saveAccountDkey(accountId, fresh.dkey, true);
      appendLog(
        "ok",
        `Đã nạp dkey từ captured_dkey.json: ${fresh.dkey}${fresh.source ? ` (${fresh.source})` : ""}`,
        accountId
      );
    },
    [appendLog, refreshCapturedDkeyFile, saveAccountDkey]
  );

  const handleChangeBackupPath = React.useCallback(
    (accountId: string, value: string) => {
      setBackupPathByAccount((prev) => ({ ...prev, [accountId]: value }));
      if (inspectTimersRef.current[accountId]) {
        window.clearTimeout(inspectTimersRef.current[accountId]);
      }
      if (!value.trim()) {
        setBackupMetaByAccount((prev) => ({ ...prev, [accountId]: null }));
        setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: null }));
        return;
      }
      inspectTimersRef.current[accountId] = window.setTimeout(() => {
        void inspectBackupForAccount(accountId, value);
      }, 350);
    },
    [inspectBackupForAccount]
  );

  const handleBlurBackupPath = React.useCallback(
    (accountId: string, value: string) => {
      if (inspectTimersRef.current[accountId]) {
        window.clearTimeout(inspectTimersRef.current[accountId]);
        delete inspectTimersRef.current[accountId];
      }
      void inspectBackupForAccount(accountId, value);
    },
    [inspectBackupForAccount]
  );

  const handlePickBackupFile = React.useCallback(
    async (accountId: string) => {
      const api = window.zkc;
      if (!api) return;
      try {
        const res = await api.pickBackupFile();
        if (res.canceled) return;
        if (!res.ok || !res.data) {
          const msg = formatIpcError(res.error, "Không thể chọn file backup");
          setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: msg }));
          appendLog("err", msg, accountId);
          return;
        }
        setBackupPathByAccount((prev) => ({ ...prev, [accountId]: res.data!.path }));
        setBackupMetaByAccount((prev) => ({ ...prev, [accountId]: res.data! }));
        setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: null }));
        appendLog("info", `Đã chọn file backup: ${res.data.path}`, accountId);
        void inspectBackupForAccount(accountId, res.data.path);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setBackupErrorByAccount((prev) => ({ ...prev, [accountId]: msg }));
        appendLog("err", `Lỗi chọn file backup: ${msg}`, accountId);
      }
    },
    [appendLog, inspectBackupForAccount]
  );

  const handleChangeBackupVersion = React.useCallback(
    (accountId: string, version: BackupVersionOption) => {
      setVersionByAccount((prev) => ({ ...prev, [accountId]: version }));
    },
    []
  );

  const handleChangeOutDir = React.useCallback((accountId: string, value: string) => {
    setOutDirByAccount((prev) => ({ ...prev, [accountId]: value }));
  }, []);

  const handlePickOutputDir = React.useCallback(
    async (accountId: string) => {
      const api = window.zkc;
      if (!api) return;
      try {
        const res = await api.pickOutputDir();
        if (res.canceled) return;
        if (!res.ok || !res.data?.path) {
          appendLog("err", formatIpcError(res.error, "Không thể chọn thư mục lưu kết quả"), accountId);
          return;
        }
        setOutDirByAccount((prev) => ({ ...prev, [accountId]: res.data!.path }));
        appendLog("info", `Thư mục kết quả: ${res.data.path}`, accountId);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        appendLog("err", `Lỗi chọn thư mục: ${msg}`, accountId);
      }
    },
    [appendLog]
  );

  const handleDecrypt = React.useCallback(
    async (accountId: string) => {
      const api = window.zkc;
      if (!api) return;
      const dkey = (dkeyByAccount[accountId] ?? "").trim();
      const backupPath = (backupPathByAccount[accountId] ?? "").trim();
      const outDir = (outDirByAccount[accountId] ?? "").trim();
      const version = versionByAccount[accountId] ?? "auto";

      if (!dkey) {
        const msg = "Vui lòng tìm kiếm hoặc nhập Khóa mã hóa (dkey) trước khi giải mã.";
        setDecryptByAccount((prev) => ({
          ...prev,
          [accountId]: { running: false, result: null, error: msg },
        }));
        appendLog("warn", msg, accountId);
        return;
      }
      if (!backupPath) {
        const msg = "Vui lòng chọn hoặc nhập đường dẫn file backup trước khi giải mã.";
        setDecryptByAccount((prev) => ({
          ...prev,
          [accountId]: { running: false, result: null, error: msg },
        }));
        appendLog("warn", msg, accountId);
        return;
      }

      setDecryptByAccount((prev) => ({
        ...prev,
        [accountId]: { running: true, result: null, error: null },
      }));
      appendLog("info", `Bắt đầu giải mã (${version.toUpperCase()}): ${backupPath}`, accountId);

      try {
        const res = await api.decryptBackup({
          accountId,
          backupPath,
          dkey,
          outDir: outDir || undefined,
          version,
        });

        if (!res.ok || !res.data) {
          const errMsg = formatIpcError(res.error, "Giải mã backup thất bại");
          setDecryptByAccount((prev) => ({
            ...prev,
            [accountId]: { running: false, result: null, error: errMsg },
          }));
          appendLog("err", errMsg, accountId);
          return;
        }

        setDecryptByAccount((prev) => ({
          ...prev,
          [accountId]: { running: false, result: res.data!, error: null },
        }));
        const outPath = res.data.outDir ?? res.data.out_dir ?? "";
        appendLog("ok", `Giải mã thành công → ${outPath}`, accountId);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setDecryptByAccount((prev) => ({
          ...prev,
          [accountId]: { running: false, result: null, error: msg },
        }));
        appendLog("err", `Lỗi giải mã: ${msg}`, accountId);
      }
    },
    [appendLog, backupPathByAccount, dkeyByAccount, outDirByAccount, versionByAccount]
  );

  const handleOpenPath = React.useCallback(
    async (targetPath: string) => {
      const api = window.zkc;
      if (!api || !targetPath) return;
      try {
        const res = await api.openPath(targetPath);
        if (!res.ok) {
          appendLog("err", formatIpcError(res.error, "Không mở được thư mục"));
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        appendLog("err", `Lỗi mở thư mục: ${msg}`);
      }
    },
    [appendLog]
  );

  const handleAnalyzeDir = React.useCallback(
    async (dirOverride?: string, dkeyOverride?: string) => {
      const api = window.zkc;
      if (!api?.analyzeBackupDir) {
        setAnalyzeError("API analyzeBackupDir chưa sẵn sàng trong preload.");
        return;
      }
      const targetDir = (dirOverride ?? analyzerDir).trim();
      const targetDkey = (dkeyOverride ?? analyzerDkey).trim();
      if (!targetDir) {
        setAnalyzeError("Vui lòng chọn thư mục đã giải mã để phân tích.");
        return;
      }

      setAnalyzing(true);
      setAnalyzeError(null);
      appendLog("info", `Đang phân tích dữ liệu tại: ${targetDir}`);

      try {
        const res = await api.analyzeBackupDir({
          extractedDir: targetDir,
          dkey: targetDkey || undefined,
        });
        if (!res.ok || !res.data) {
          const msg = formatIpcError(res.error, "Phân tích thư mục thất bại");
          setAnalyzeError(msg);
          appendLog("err", msg);
          return;
        }
        setAnalysisData(res.data);
        appendLog(
          "ok",
          `Phân tích xong: ${res.data.summary.totalConversations} hội thoại, ${res.data.summary.totalMessages} tin nhắn, ${res.data.summary.totalFiles} tệp.`
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setAnalyzeError(msg);
        appendLog("err", `Lỗi phân tích dữ liệu: ${msg}`);
      } finally {
        setAnalyzing(false);
      }
    },
    [analyzerDir, analyzerDkey, appendLog]
  );

  const handlePickExtractedDir = React.useCallback(async () => {
    const api = window.zkc;
    if (!api?.pickExtractedDir) return;
    try {
      const res = await api.pickExtractedDir();
      if (res.canceled) return;
      if (!res.ok || !res.data?.path) {
        const msg = formatIpcError(res.error, "Không thể chọn thư mục giải nén");
        setAnalyzeError(msg);
        appendLog("err", msg);
        return;
      }
      setAnalyzerDir(res.data.path);
      setAnalyzeError(null);
      void handleAnalyzeDir(res.data.path);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setAnalyzeError(msg);
      appendLog("err", `Lỗi chọn thư mục phân tích: ${msg}`);
    }
  }, [appendLog, handleAnalyzeDir]);

  const handleJumpToAnalyzerWithDir = React.useCallback(
    (dirPath: string, dkeyVal?: string) => {
      setAnalyzerDir(dirPath);
      if (dkeyVal) setAnalyzerDkey(dkeyVal);
      setActiveSection("analyzer");
      void handleAnalyzeDir(dirPath, dkeyVal);
    },
    [handleAnalyzeDir]
  );

  const activeSearchCount = Object.values(keySearchByAccount).filter((s) => s.searching).length;
  const activeDecryptCount = Object.values(decryptByAccount).filter((s) => s.running).length;

  let statusLabel = "Sẵn sàng";
  let statusColor: "neutral" | "success" | "warning" | "destructive" = "neutral";
  if (scanning) {
    statusLabel = "Đang quét máy...";
    statusColor = "neutral";
  } else if (activeSearchCount > 0) {
    statusLabel = `Đang tìm key (${activeSearchCount})`;
    statusColor = "warning";
  } else if (activeDecryptCount > 0) {
    statusLabel = "Đang giải mã...";
    statusColor = "neutral";
  } else if (analyzing) {
    statusLabel = "Đang phân tích...";
    statusColor = "neutral";
  } else if (scanError) {
    statusLabel = "Lỗi quét máy";
    statusColor = "destructive";
  } else if (scanData?.hasZalo) {
    statusLabel = "Có Zalo · Sẵn sàng";
    statusColor = "success";
  } else if (scanData && !scanData.hasZalo) {
    statusLabel = "Chưa thấy Zalo";
    statusColor = "warning";
  }

  const isDarwin =
    typeof window !== "undefined" &&
    (window.zkc?.platform
      ? window.zkc.platform === "darwin"
      : /Mac/i.test(navigator.platform || navigator.userAgent));

  const accounts = scanData?.accounts ?? [];
  const primaryAccount =
    accounts.find((a) => a.isRunning) ?? accounts.find((a) => a.uid) ?? accounts[0] ?? null;
  const showManualFallback = scanData !== null && accounts.length === 0;
  const fallbackAccount = React.useMemo(() => makeFallbackManualAccount(), []);

  const stepScanned = scanData !== null;
  const stepHasDkey = Object.values(dkeyByAccount).some((v) => v.trim().length > 0);
  const stepDecrypted =
    Object.values(decryptByAccount).some((s) => Boolean(s.result)) || analysisData !== null;
  const stepAnalyzed = analysisData !== null;

  return (
    <TooltipProvider>
      <SidebarProvider
        style={
          {
            "--sidebar-width": "15.5rem",
            "--header-height": "3rem",
          } as React.CSSProperties
        }
      >
        <AppSidebar
          isDarwin={isDarwin}
          activeSection={activeSection}
          onSelectSection={setActiveSection}
          accountCount={accounts.length}
          logCount={logs.length}
          hasAnalyzed={stepAnalyzed}
          primaryAccount={primaryAccount}
        />

        <SidebarInset className="min-w-0 overflow-x-clip">
          <SiteHeader
            isDarwin={isDarwin}
            activeSection={activeSection}
            theme={theme}
            onToggleTheme={handleToggleTheme}
            scanning={scanning}
            onScanMachine={handleScanMachine}
            statusLabel={statusLabel}
            statusColor={statusColor}
          />

          <div className="flex flex-1 flex-col min-w-0">
            <div className="@container/main mx-auto flex w-full max-w-6xl flex-1 flex-col gap-4 px-3 py-4 sm:px-5 md:gap-5 md:py-5 min-w-0">
              {!window.zkc ? (
                <Alert variant="destructive">
                  <AlertTriangle className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <div>
                    <AlertTitle>Thiếu cầu nối Electron IPC</AlertTitle>
                    <AlertDescription>
                      Không tìm thấy <code className="font-mono">window.zkc</code>. Vui lòng khởi chạy qua Electron.
                    </AlertDescription>
                  </div>
                </Alert>
              ) : null}

              {activeSection === "overview" ? (
                <>
                  <QuickStartStepper
                    stepScanned={stepScanned}
                    stepHasDkey={stepHasDkey}
                    stepDecrypted={stepDecrypted}
                    stepAnalyzed={stepAnalyzed}
                    onJumpToSection={setActiveSection}
                    onScanMachine={handleScanMachine}
                    scanning={scanning}
                  />

                  <MachineSummaryCard
                    data={scanData}
                    scanning={scanning}
                    error={scanError}
                    onRetry={handleScanMachine}
                  />

                  <section aria-label="Danh sách tài khoản Zalo" className="space-y-4 min-w-0">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        Tài khoản &amp; Giải mã ({accounts.length})
                      </h2>
                    </div>

                    {accounts.length > 0 ? (
                      <div className="grid grid-cols-1 gap-4 min-w-0">
                        {accounts.map((account) => (
                          <AccountCard
                            key={account.accountId}
                            account={account}
                            keySearch={
                              keySearchByAccount[account.accountId] ?? defaultAccountSearchState()
                            }
                            dkey={dkeyByAccount[account.accountId] ?? ""}
                            dkeySavedLocally={Boolean(storedDkeys[account.accountId])}
                            capturedDkey={capturedDkey}
                            backupPath={backupPathByAccount[account.accountId] ?? ""}
                            backupInspecting={Boolean(backupInspectingByAccount[account.accountId])}
                            backupMeta={backupMetaByAccount[account.accountId] ?? null}
                            backupInspectError={backupErrorByAccount[account.accountId] ?? null}
                            backupVersion={versionByAccount[account.accountId] ?? "auto"}
                            outDir={outDirByAccount[account.accountId] ?? ""}
                            decryptState={
                              decryptByAccount[account.accountId] ?? defaultDecryptState()
                            }
                            onStartKeySearch={handleStartKeySearch}
                            onCancelKeySearch={handleCancelKeySearch}
                            onChangeDkey={handleChangeDkey}
                            onLoadCapturedDkey={handleLoadCapturedDkey}
                            onChangeBackupPath={handleChangeBackupPath}
                            onBlurBackupPath={handleBlurBackupPath}
                            onPickBackupFile={handlePickBackupFile}
                            onChangeBackupVersion={handleChangeBackupVersion}
                            onChangeOutDir={handleChangeOutDir}
                            onPickOutputDir={handlePickOutputDir}
                            onDecrypt={handleDecrypt}
                            onOpenPath={handleOpenPath}
                            onAnalyzeExtractedDir={handleJumpToAnalyzerWithDir}
                          />
                        ))}
                      </div>
                    ) : showManualFallback ? (
                      <div className="space-y-3">
                        <Alert variant="default">
                          <Info className="size-4 shrink-0 mt-0.5" aria-hidden="true" />
                          <div>
                            <AlertTitle>Chưa phát hiện tài khoản Zalo tự động</AlertTitle>
                            <AlertDescription>
                              Bạn có thể đăng nhập Zalo rồi bấm <strong>Quét máy</strong>, hoặc giải mã thủ công bên dưới nếu đã có{" "}
                              <code className="font-mono">dkey</code>.
                            </AlertDescription>
                          </div>
                        </Alert>

                        <AccountCard
                          account={fallbackAccount}
                          keySearch={
                            keySearchByAccount[fallbackAccount.accountId] ??
                            defaultAccountSearchState()
                          }
                          dkey={dkeyByAccount[fallbackAccount.accountId] ?? ""}
                          dkeySavedLocally={Boolean(storedDkeys[fallbackAccount.accountId])}
                          capturedDkey={capturedDkey}
                          backupPath={backupPathByAccount[fallbackAccount.accountId] ?? ""}
                          backupInspecting={Boolean(
                            backupInspectingByAccount[fallbackAccount.accountId]
                          )}
                          backupMeta={backupMetaByAccount[fallbackAccount.accountId] ?? null}
                          backupInspectError={
                            backupErrorByAccount[fallbackAccount.accountId] ?? null
                          }
                          backupVersion={versionByAccount[fallbackAccount.accountId] ?? "auto"}
                          outDir={outDirByAccount[fallbackAccount.accountId] ?? ""}
                          decryptState={
                            decryptByAccount[fallbackAccount.accountId] ?? defaultDecryptState()
                          }
                          onStartKeySearch={handleStartKeySearch}
                          onCancelKeySearch={handleCancelKeySearch}
                          onChangeDkey={handleChangeDkey}
                          onLoadCapturedDkey={handleLoadCapturedDkey}
                          onChangeBackupPath={handleChangeBackupPath}
                          onBlurBackupPath={handleBlurBackupPath}
                          onPickBackupFile={handlePickBackupFile}
                          onChangeBackupVersion={handleChangeBackupVersion}
                          onChangeOutDir={handleChangeOutDir}
                          onPickOutputDir={handlePickOutputDir}
                          onDecrypt={handleDecrypt}
                          onOpenPath={handleOpenPath}
                          onAnalyzeExtractedDir={handleJumpToAnalyzerWithDir}
                        />
                      </div>
                    ) : (
                      <Card>
                        <CardContent className="py-6 text-center text-xs text-muted-foreground">
                          Đang quét danh sách tài khoản Zalo...
                        </CardContent>
                      </Card>
                    )}
                  </section>
                </>
              ) : activeSection === "analyzer" ? (
                <AnalyzerView
                  extractedDir={analyzerDir}
                  dkey={analyzerDkey}
                  analyzing={analyzing}
                  analyzeError={analyzeError}
                  analysisData={analysisData}
                  onChangeExtractedDir={setAnalyzerDir}
                  onChangeDkey={setAnalyzerDkey}
                  onPickExtractedDir={handlePickExtractedDir}
                  onAnalyze={handleAnalyzeDir}
                  onOpenPath={handleOpenPath}
                  onLog={(lvl, msg) => appendLog(lvl, msg)}
                />
              ) : activeSection === "guide" ? (
                <GuideView onJumpToSection={setActiveSection} />
              ) : (
                <ActivityLogCard logs={logs} onClearLogs={() => setLogs([])} fullHeight />
              )}
            </div>
          </div>
        </SidebarInset>
      </SidebarProvider>
    </TooltipProvider>
  );
}

export default App;
