export interface IpcError {
  code: string;
  message: string;
  detail?: string;
}

export interface IpcResult<T = unknown> {
  ok: boolean;
  data?: T;
  canceled?: boolean;
  error?: IpcError | string | null;
}

export interface ZaloAppInfo {
  appName: string;
  appPath: string;
  bundleId?: string | null;
  version?: string | null;
  buildVersion?: string | null;
  isRunning?: boolean;
  pids?: number[];
}

export interface ZaloAccountInfo {
  accountId: string;
  uid?: string | null;
  displayName?: string | null;
  appName?: string | null;
  appPath: string;
  bundleId?: string | null;
  version?: string | null;
  buildVersion?: string | null;
  dataDir?: string | null;
  userDataDirArg?: string | null;
  isRunning?: boolean;
  pids?: number[];
  status?: string | null;
}

export interface ScanMachineData {
  platform: string;
  scannedAt: string;
  hasZalo: boolean;
  runningProcessCount: number;
  apps: ZaloAppInfo[];
  accounts: ZaloAccountInfo[];
}

export interface StartKeySearchRequest {
  accountId: string;
  appPath: string;
  dataDir?: string | null;
  userDataDirArg?: string | null;
  pids?: number[];
  uid?: string | null;
  timeoutSec?: number;
}

export interface KeySearchDoneData {
  accountId: string;
  found: boolean;
  cancelled?: boolean;
  dkey?: string | null;
  source?: string | null;
  port?: number | null;
  capturedUid?: string | null;
  error?: IpcError | string | null;
}

export interface KeySearchStatusEvent {
  accountId: string;
  phase?: string;
  progress?: number | null;
  message?: string;
  status?: string;
  port?: number | null;
  stageIndex?: number | null;
  totalStages?: number | null;
  tlsHostsCount?: number | null;
  lastHost?: string | null;
  elapsedSec?: number | null;
  remainingSec?: number | null;
  timestamp?: string;
}

export interface KeySearchLogEvent {
  accountId?: string;
  level?: "info" | "ok" | "success" | "warn" | "err" | "error" | string;
  message?: string;
  line?: string;
  time?: string;
  timestamp?: string;
}

export type BackupVersionOption = "auto" | "v2" | "v1";

export interface BackupInspectData {
  path: string;
  name: string;
  size: number | null;
  version: string;
}

export interface DecryptBackupRequest {
  accountId: string;
  backupPath: string;
  dkey: string;
  outDir?: string;
  version?: BackupVersionOption;
}

export interface DecryptBackupData {
  accountId: string;
  version?: string;
  tarSize?: number | null;
  tar_size?: number | null;
  outDir?: string;
  out_dir?: string;
  extractedFiles?: number | null;
  extracted_files?: number | null;
}

export interface CapturedDkeyData {
  exists: boolean;
  dkey?: string | null;
  source?: string | null;
  capturedUid?: string | null;
  path?: string | null;
  updatedAt?: string | null;
}

/* ---------------- Analyzer types ---------------- */

export interface AnalyzerSummary {
  totalConversations: number;
  groupConversations: number;
  directConversations: number;
  pinnedConversations: number;
  totalMessages: number;
  totalFiles: number;
  totalBytes: number;
  mediaFileCount: number;
  imageCount: number;
  documentCount: number;
  otherFileCount: number;
  dateRange?: {
    startMs?: number | null;
    endMs?: number | null;
  } | null;
  needsDkeyForZb?: boolean;
}

export interface MsgTypeStat {
  msgType: string | number | null;
  originMsgType?: string | number | null;
  label: string;
  count: number;
  percent: number;
}

export interface SenderStat {
  uid: string;
  displayName?: string | null;
  isSelf?: boolean;
  count: number;
  percent: number;
}

export interface TimelineDayStat {
  date: string;
  count: number;
}

export interface ActivityHourStat {
  hour: number;
  count: number;
}

export interface FileTypeStat {
  category: string;
  ext: string;
  count: number;
  totalBytes: number;
}

export interface ConversationParticipant {
  uid: string;
  displayName?: string | null;
  count: number;
}

export interface ConversationSummary {
  convId: string;
  title?: string | null;
  isGroup: boolean;
  pinned?: boolean;
  label?: string | null;
  numMsgDeclared?: number | null;
  parsedMsgCount: number;
  mediaCount?: number;
  firstMessageMs?: number | null;
  lastMessageMs?: number | null;
  lastSenderName?: string | null;
  lastPreview?: string | null;
  participants?: ConversationParticipant[];
}

export interface DbFileEntry {
  relPath: string;
  name: string;
  size: number;
  rows?: number;
  kind?: string;
}

export interface ExtractedFileEntry {
  relPath: string;
  absPath: string;
  name: string;
  ext: string;
  size: number;
  category: string;
  convId?: string | null;
  mtimeMs?: number | null;
}

export interface AnalyzeDirData {
  extractedDir: string;
  ownerUid?: string | null;
  summary: AnalyzerSummary;
  msgTypeBreakdown: MsgTypeStat[];
  topSenders: SenderStat[];
  timelineByDay: TimelineDayStat[];
  activityByHour: ActivityHourStat[];
  fileStats: FileTypeStat[];
  conversations: ConversationSummary[];
  dbFiles: DbFileEntry[];
  files: ExtractedFileEntry[];
}

export interface QueryMessagesRequest {
  extractedDir: string;
  convId?: string | null;
  search?: string;
  msgType?: string | number | null;
  originMsgType?: string | number | null;
  fromUid?: string | null;
  dateFromMs?: number | null;
  dateToMs?: number | null;
  sortDir?: "asc" | "desc";
  offset?: number;
  limit?: number;
  dkey?: string | null;
}

export interface MatchedFileRef {
  relPath: string;
  name: string;
  category: string;
  size: number;
}

export interface MessageAttachment {
  name?: string;
  url?: string;
  size?: number;
  ext?: string;
  relPath?: string;
  absPath?: string;
  [key: string]: unknown;
}

export interface MessageItem {
  rowIndex: number;
  msgId?: string | null;
  cliMsgId?: string | null;
  convId?: string | null;
  fromUid?: string | null;
  toUid?: string | null;
  dName?: string | null;
  isSelf?: boolean;
  msgType?: string | number | null;
  originMsgType?: string | number | null;
  typeLabel?: string | null;
  timestampMs?: number | null;
  text?: string | null;
  summary?: string | null;
  quote?: Record<string, unknown> | string | null;
  mentions?: unknown[] | null;
  hasReact?: boolean;
  localPath?: string | null;
  attachments?: MessageAttachment[];
  matchedFiles?: MatchedFileRef[];
  raw?: Record<string, unknown>;
}

export interface QueryMessagesData {
  total: number;
  offset: number;
  limit: number;
  items: MessageItem[];
  availableMsgTypes?: {
    msgType: string | number | null;
    originMsgType?: string | number | null;
    label?: string;
    count?: number;
  }[];
  availableSenders?: {
    uid: string;
    displayName?: string | null;
    isSelf?: boolean;
    count?: number;
  }[];
}

export interface PreviewFileData {
  kind: "image" | "text" | "binary" | "unsupported" | string;
  dataUrl?: string;
  mimeType?: string;
  text?: string;
  lineCount?: number;
  truncated?: boolean;
  hexPreview?: string;
  message?: string;
  ext?: string;
  size?: number;
  name?: string;
  relPath?: string;
  absPath?: string;
  convertedFrom?: string | null;
}

export type ExportFormat = "json" | "csv" | "txt";

export interface ExportBackupRequest {
  extractedDir: string;
  outPath?: string;
  format: ExportFormat;
  fmt?: ExportFormat;
  convId?: string | null;
  search?: string;
  msgType?: string | number | null;
  originMsgType?: string | number | null;
  fromUid?: string | null;
  sortDir?: "asc" | "desc";
  dkey?: string | null;
}

export interface ExportBackupData {
  outPath: string;
  count: number;
  format: ExportFormat | string;
}

export interface LogEntry {
  id: string;
  time: string;
  accountId?: string;
  accountLabel?: string;
  level: "info" | "ok" | "warn" | "err";
  message: string;
}

export type NavSection = "overview" | "analyzer" | "guide" | "logs";

export interface ZkcApi {
  platform?: string;
  setTheme?: (theme: "dark" | "light") => Promise<IpcResult<{ theme: "dark" | "light" }>>;
  scanMachine: () => Promise<IpcResult<ScanMachineData>>;
  startKeySearch: (req: StartKeySearchRequest) => Promise<IpcResult<KeySearchDoneData>>;
  cancelKeySearch: (accountId: string) => Promise<IpcResult<void>>;
  pickBackupFile: () => Promise<IpcResult<BackupInspectData>>;
  pickOutputDir: () => Promise<IpcResult<{ path: string }>>;
  inspectBackupPath: (filePath: string) => Promise<IpcResult<BackupInspectData>>;
  decryptBackup: (req: DecryptBackupRequest) => Promise<IpcResult<DecryptBackupData>>;
  openPath: (targetPath: string) => Promise<IpcResult<void>>;
  onKeySearchStatus: (cb: (payload: KeySearchStatusEvent | string) => void) => () => void;
  onKeySearchLog: (cb: (payload: KeySearchLogEvent | string) => void) => () => void;
  onKeySearchDone: (cb: (payload: KeySearchDoneData) => void) => () => void;

  /* New Data Analyzer & Helper IPC methods */
  pickExtractedDir: () => Promise<IpcResult<{ path: string }>>;
  analyzeBackupDir: (req: { extractedDir: string; dkey?: string | null }) => Promise<IpcResult<AnalyzeDirData>>;
  queryBackupMessages: (req: QueryMessagesRequest) => Promise<IpcResult<QueryMessagesData>>;
  previewExtractedFile: (req: { extractedDir: string; filePath: string }) => Promise<IpcResult<PreviewFileData>>;
  exportBackupData: (req: ExportBackupRequest) => Promise<IpcResult<ExportBackupData>>;
  readCapturedDkeyFile: () => Promise<IpcResult<CapturedDkeyData>>;
}

declare global {
  interface Window {
    zkc?: ZkcApi;
  }
}
