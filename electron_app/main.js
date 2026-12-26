/* Zalo Key Capture — Electron Main Process
 * Điều phối IPC giữa React UI và backend Python (`zalo_scanner.py`, `zalo_decrypt.py`).
 */
const { app, BrowserWindow, ipcMain, dialog, shell, nativeTheme } = require("electron");
const { spawn, execFile } = require("child_process");
const path = require("path");
const fs = require("fs");
const os = require("os");

const PY_DIR = app.isPackaged
  ? path.join(process.resourcesPath, "py_backend")
  : path.resolve(__dirname, "..");
const SCANNER_SCRIPT = path.join(PY_DIR, "zalo_scanner.py");
const ANALYZER_SCRIPT = path.join(PY_DIR, "zalo_analyzer.py");
const CAPTURED_DKEY_FILE = path.join(PY_DIR, "captured_dkey.json");
const PY =
  process.env.ZALO_PY ||
  (fs.existsSync("/usr/bin/python3") ? "/usr/bin/python3" : "python3");

const nodeCryptoDecrypt = require("./backend/crypto_decrypt");
const nodeAnalyzer = require("./backend/backup_analyzer");
const nodeWinScanner = require("./backend/win_scanner");

function hasPythonScripts() {
  return fs.existsSync(SCANNER_SCRIPT) && fs.existsSync(ANALYZER_SCRIPT);
}

function shouldUseNodeDataBackend() {
  return process.platform === "win32" || !hasPythonScripts();
}

let win = null;
let currentTheme = "dark";

// Quản lý tiến trình capture đang chạy theo accountId
// Map<string, { proc: ChildProcess, cancelling: boolean, appPath: string, dataDir: string }>
const activeCaptures = new Map();

function makeError(code, message, detail) {
  const err = { code: String(code || "UNKNOWN_ERROR"), message: String(message || "Đã xảy ra lỗi.") };
  if (detail !== undefined && detail !== null && String(detail).trim() !== "") {
    err.detail = String(detail);
  }
  return err;
}

function send(channel, payload) {
  if (win && !win.isDestroyed()) {
    win.webContents.send(channel, payload);
  }
}

function expandHome(rawPath) {
  const s = String(rawPath || "").trim();
  if (!s) return "";
  if (s === "~") return os.homedir();
  if (s.startsWith("~/") || s.startsWith("~\\")) return path.join(os.homedir(), s.slice(2));
  return s;
}

function execPythonJson(args, { timeoutMs = 120000 } = {}) {
  return new Promise((resolve, reject) => {
    execFile(
      PY,
      ["-u", SCANNER_SCRIPT, ...args],
      { cwd: PY_DIR, timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 },
      (err, stdout, stderr) => {
        const out = (stdout || "").trim();
        if (out) {
          try {
            const idx = out.indexOf("{");
            if (idx >= 0) {
              const parsed = JSON.parse(out.slice(idx));
              resolve({ code: err ? err.code || 1 : 0, json: parsed, stdout: out, stderr: (stderr || "").trim() });
              return;
            }
          } catch {
            // rơi xuống nhánh reject/fallback bên dưới
          }
        }
        if (err) {
          reject(new Error((stderr || "").trim() || err.message || "Python error"));
          return;
        }
        reject(new Error("Phản hồi từ Python không phải JSON hợp lệ."));
      }
    );
  });
}

function execAnalyzerRpc(action, payload, { timeoutMs = 120000 } = {}) {
  return new Promise((resolve) => {
    const proc = spawn(PY, ["-u", ANALYZER_SCRIPT, "rpc"], {
      cwd: PY_DIR,
      stdio: ["pipe", "pipe", "pipe"],
    });
    const chunks = [];
    const errChunks = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        proc.kill("SIGKILL");
      } catch {
        // bỏ qua
      }
      resolve({
        ok: false,
        data: null,
        error: makeError("ANALYZER_TIMEOUT", "Quá thời gian xử lý dữ liệu phân tích."),
      });
    }, timeoutMs);

    proc.stdout.on("data", (d) => chunks.push(d));
    proc.stderr.on("data", (d) => errChunks.push(d));
    proc.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        ok: false,
        data: null,
        error: makeError("SPAWN_FAILED", "Không thể chạy tiến trình phân tích dữ liệu.", err.message),
      });
    });
    proc.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const out = Buffer.concat(chunks).toString("utf8").trim();
      const errStr = Buffer.concat(errChunks).toString("utf8").trim();
      if (out) {
        try {
          const idx = out.indexOf("{");
          if (idx >= 0) {
            resolve(JSON.parse(out.slice(idx)));
            return;
          }
        } catch {
          // rơi xuống báo lỗi
        }
      }
      resolve({
        ok: false,
        data: null,
        error: makeError(
          "ANALYZER_FAILED",
          "Không đọc được kết quả phân tích.",
          errStr || `zalo_analyzer.py exited ${code}`
        ),
      });
    });

    try {
      proc.stdin.end(JSON.stringify({ action, args: payload || {} }));
    } catch (err) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({
          ok: false,
          data: null,
          error: makeError("ANALYZER_STDIN_FAILED", "Không thể gửi yêu cầu phân tích.", err.message),
        });
      }
    }
  });
}

function inspectBackupSync(rawFilePath) {
  const trimmed = expandHome(rawFilePath);
  if (!trimmed) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("INVALID_PATH", "Vui lòng nhập đường dẫn file backup."),
    };
  }
  const resolved = path.resolve(trimmed);
  let st;
  try {
    st = fs.statSync(resolved);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return {
        ok: false,
        canceled: false,
        data: null,
        error: makeError("FILE_NOT_FOUND", "Không tìm thấy file backup tại đường dẫn đã nhập.", resolved),
      };
    }
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("STAT_FAILED", "Không thể truy cập file backup.", err.message || String(err)),
    };
  }
  if (!st.isFile()) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("NOT_A_FILE", "Đường dẫn đã nhập không phải là file.", resolved),
    };
  }
  if (st.size <= 0) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("EMPTY_FILE", "File backup bị rỗng (0 bytes).", resolved),
    };
  }
  const version = resolved.toLowerCase().endsWith(".zl.zip") ? "v2" : "v1";
  return {
    ok: true,
    canceled: false,
    data: {
      path: resolved,
      name: path.basename(resolved),
      size: st.size,
      version,
    },
    error: null,
  };
}

/* ------------------------------------------------ 1. scanMachine */
ipcMain.handle("machine:scan", async () => {
  if (process.platform === "win32") {
    try {
      return await nodeWinScanner.scanMachine();
    } catch (err) {
      return {
        ok: false,
        data: null,
        error: makeError("SCAN_FAILED", "Không thể quét trạng thái Zalo trên Windows.", err.message || String(err)),
      };
    }
  }
  if (!hasPythonScripts()) {
    return {
      ok: false,
      data: null,
      error: makeError("UNSUPPORTED_PACKAGED_MAC", "Chế độ quét Zalo trên bản đóng gói cần chạy trên Windows hoặc bản dev macOS."),
    };
  }
  try {
    const res = await execPythonJson(["scan"], { timeoutMs: 20000 });
    if (res.json && res.json.error) {
      return { ok: false, data: null, error: res.json.error };
    }
    return { ok: true, data: res.json, error: null };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: makeError("SCAN_FAILED", "Không thể quét trạng thái Zalo trên máy.", err.message || String(err)),
    };
  }
});

/* ------------------------------------------------ 2. startKeySearch & cancelKeySearch */
ipcMain.handle("keySearch:start", async (_event, req) => {
  const payload = req && typeof req === "object" ? req : {};
  const accountId = String(payload.accountId || "").trim();
  const appPath = expandHome(payload.appPath || "");
  const dataDir = expandHome(payload.dataDir || "");
  const userDataDirArg = payload.userDataDirArg ? expandHome(payload.userDataDirArg) : "";
  const pids = Array.isArray(payload.pids)
    ? payload.pids.map((p) => Number(p)).filter((n) => Number.isInteger(n) && n > 0)
    : [];
  const uid = payload.uid ? String(payload.uid) : "";
  const timeoutSecRaw = Number(payload.timeoutSec);
  const timeoutSec = Number.isFinite(timeoutSecRaw) && timeoutSecRaw > 0 ? Math.min(Math.max(Math.round(timeoutSecRaw), 10), 600) : 90;

  if (!accountId || !appPath) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_REQUEST", "Thiếu accountId hoặc appPath để tìm kiếm khóa mã hóa."),
    };
  }

  if (!fs.existsSync(appPath)) {
    return {
      ok: false,
      data: null,
      error: makeError("APP_NOT_FOUND", "Không tìm thấy ứng dụng Zalo đã chọn.", appPath),
    };
  }

  if (activeCaptures.has(accountId)) {
    return {
      ok: false,
      data: null,
      error: makeError("CAPTURE_IN_PROGRESS", "Tài khoản này đang trong quá trình tìm kiếm khóa."),
    };
  }

  for (const [, running] of activeCaptures) {
    if (running.appPath === path.resolve(appPath) && running.dataDir === (dataDir ? path.resolve(dataDir) : "")) {
      return {
        ok: false,
        data: null,
        error: makeError(
          "PROFILE_BUSY",
          "Đang có tiến trình tìm kiếm khóa khác chạy trên cùng ứng dụng và thư mục dữ liệu này."
        ),
      };
    }
  }

  if (process.platform === "win32") {
    const session = nodeWinScanner.createWinKeySearchSession(
      { accountId, appPath, dataDir, userDataDirArg, pids, uid, timeoutSec },
      {
        emitStatus: (ev) => send("keySearch:status", ev),
        emitLog: (ev) => send("keySearch:log", ev),
        emitDone: (ev) => send("keySearch:done", ev),
      }
    );
    const entry = {
      type: "node",
      session,
      cancelling: false,
      appPath: path.resolve(appPath),
      dataDir: dataDir ? path.resolve(dataDir) : "",
    };
    activeCaptures.set(accountId, entry);
    try {
      return await session.promise;
    } finally {
      activeCaptures.delete(accountId);
    }
  }

  if (!hasPythonScripts()) {
    return {
      ok: false,
      data: null,
      error: makeError("MISSING_SCANNER", "Không tìm thấy zalo_scanner.py để chạy bắt khóa."),
    };
  }

  const pyArgs = [
    "-u",
    SCANNER_SCRIPT,
    "capture",
    "--account-id",
    accountId,
    "--app-path",
    appPath,
    "--timeout",
    String(timeoutSec),
    "--preferred-port",
    "8888",
  ];
  if (dataDir) pyArgs.push("--data-dir", dataDir);
  if (userDataDirArg) pyArgs.push("--user-data-dir-arg", userDataDirArg);
  if (pids.length > 0) pyArgs.push("--pids", pids.join(","));
  if (uid) pyArgs.push("--uid", uid);

  return new Promise((resolve) => {
    const proc = spawn(PY, pyArgs, {
      cwd: PY_DIR,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const entry = {
      proc,
      cancelling: false,
      appPath: path.resolve(appPath),
      dataDir: dataDir ? path.resolve(dataDir) : "",
    };
    activeCaptures.set(accountId, entry);

    let buf = "";
    let stderrBuf = "";
    let doneEvent = null;
    let errorEvent = null;
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      activeCaptures.delete(accountId);
      resolve(result);
    };

    const handleLine = (line) => {
      if (!line) return;
      let ev;
      try {
        ev = JSON.parse(line);
      } catch {
        send("keySearch:log", {
          accountId,
          level: "info",
          message: line,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (ev.event === "status") {
        send("keySearch:status", {
          accountId: ev.accountId || accountId,
          phase: ev.phase || "waiting",
          progress: typeof ev.progress === "number" ? ev.progress : 0,
          message: ev.message || "",
          stageIndex: typeof ev.stageIndex === "number" ? ev.stageIndex : undefined,
          totalStages: typeof ev.totalStages === "number" ? ev.totalStages : undefined,
          tlsHostsCount: typeof ev.tlsHostsCount === "number" ? ev.tlsHostsCount : undefined,
          lastHost: ev.lastHost ?? null,
          elapsedSec: typeof ev.elapsedSec === "number" ? ev.elapsedSec : undefined,
          remainingSec: typeof ev.remainingSec === "number" ? ev.remainingSec : undefined,
          port: ev.port ?? null,
          timestamp: ev.timestamp || new Date().toISOString(),
        });
      } else if (ev.event === "log") {
        send("keySearch:log", {
          accountId: ev.accountId || accountId,
          level: ev.level || "info",
          message: ev.message || "",
          timestamp: ev.timestamp || new Date().toISOString(),
        });
      } else if (ev.event === "done") {
        doneEvent = {
          accountId: ev.accountId || accountId,
          found: Boolean(ev.found),
          cancelled: Boolean(ev.cancelled),
          dkey: ev.dkey || null,
          capturedUid: ev.capturedUid || null,
          source: ev.source || null,
          port: ev.port ?? null,
        };
        send("keySearch:done", doneEvent);
      } else if (ev.event === "error") {
        errorEvent = makeError(ev.code || "CAPTURE_FAILED", ev.message || "Tìm kiếm khóa thất bại.", ev.detail);
      }
    };

    proc.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        handleLine(line);
      }
    });

    proc.stderr.on("data", (chunk) => {
      const s = chunk.toString("utf8");
      stderrBuf += s;
      const trimmed = s.trim();
      if (trimmed) {
        send("keySearch:log", {
          accountId,
          level: "warn",
          message: trimmed,
          timestamp: new Date().toISOString(),
        });
      }
    });

    proc.on("error", (err) => {
      const errObj = makeError("SPAWN_FAILED", "Không thể khởi chạy tiến trình tìm kiếm khóa.", err.message);
      send("keySearch:done", {
        accountId,
        found: false,
        cancelled: false,
        dkey: null,
        source: null,
        port: null,
        error: errObj,
      });
      finish({ ok: false, data: null, error: errObj });
    });

    proc.on("close", (code) => {
      if (buf.trim()) {
        handleLine(buf.trim());
        buf = "";
      }
      if (doneEvent) {
        finish({ ok: true, data: doneEvent, error: null });
        return;
      }
      const errObj =
        errorEvent ||
        makeError(
          "CAPTURE_EXITED_UNEXPECTEDLY",
          "Tiến trình tìm kiếm khóa kết thúc bất thường.",
          stderrBuf.trim() || `Python exited with code ${code}`
        );
      send("keySearch:status", {
        accountId,
        phase: "error",
        progress: 100,
        message: errObj.message,
        port: null,
        timestamp: new Date().toISOString(),
      });
      send("keySearch:done", {
        accountId,
        found: false,
        cancelled: entry.cancelling,
        dkey: null,
        source: null,
        port: null,
        error: errObj,
      });
      finish({ ok: false, data: null, error: errObj });
    });
  });
});

ipcMain.handle("keySearch:cancel", async (_event, accountIdRaw) => {
  const accountId = String(accountIdRaw || "").trim();
  if (!accountId) {
    return { ok: false, error: makeError("INVALID_REQUEST", "Thiếu accountId cần hủy.") };
  }
  const entry = activeCaptures.get(accountId);
  if (!entry) {
    return { ok: true, error: null };
  }
  entry.cancelling = true;
  send("keySearch:status", {
    accountId,
    phase: "restoring",
    progress: 93,
    message: "Đang hủy tìm kiếm và khôi phục Zalo về chế độ thường...",
    port: null,
    timestamp: new Date().toISOString(),
  });
  if (entry.type === "node" && entry.session) {
    entry.session.cancel();
    return { ok: true, error: null };
  }
  try {
    if (entry.proc && entry.proc.stdin && !entry.proc.stdin.destroyed) {
      entry.proc.stdin.write("cancel\n");
    }
  } catch {
    // fallback dùng SIGTERM bên dưới
  }
  try {
    if (entry.proc && !entry.proc.killed) {
      entry.proc.kill("SIGTERM");
    }
  } catch {
    // bỏ qua
  }
  // Phòng hờ nếu Python bị treo bất thường quá 12s sau khi hủy
  setTimeout(() => {
    const still = activeCaptures.get(accountId);
    if (still && still.proc && still.proc === entry.proc && !entry.proc.killed) {
      try {
        entry.proc.kill("SIGKILL");
      } catch {
        // bỏ qua
      }
    }
  }, 12000).unref();

  return { ok: true, error: null };
});

/* ------------------------------------------------ 3. Backup pick & inspect */
ipcMain.handle("dialog:pickBackupFile", async () => {
  try {
    const r = await dialog.showOpenDialog(win, {
      title: "Chọn file backup Zalo",
      properties: ["openFile"],
      filters: [
        { name: "Backup Zalo (.zl.zip, .zip)", extensions: ["zip", "zl.zip"] },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (r.canceled || !r.filePaths || !r.filePaths[0]) {
      return { ok: true, canceled: true, data: null, error: null };
    }
    return inspectBackupSync(r.filePaths[0]);
  } catch (err) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("DIALOG_FAILED", "Không thể mở hộp thoại chọn file backup.", err.message || String(err)),
    };
  }
});

ipcMain.handle("dialog:pickOutputDir", async () => {
  try {
    const r = await dialog.showOpenDialog(win, {
      title: "Chọn thư mục lưu kết quả giải mã",
      properties: ["openDirectory", "createDirectory"],
    });
    if (r.canceled || !r.filePaths || !r.filePaths[0]) {
      return { ok: true, canceled: true, data: null, error: null };
    }
    return {
      ok: true,
      canceled: false,
      data: { path: r.filePaths[0] },
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("DIALOG_FAILED", "Không thể mở hộp thoại chọn thư mục.", err.message || String(err)),
    };
  }
});

ipcMain.handle("backup:inspectPath", async (_event, filePath) => {
  return inspectBackupSync(filePath);
});

/* ------------------------------------------------ 4. decryptBackup */
ipcMain.handle("backup:decrypt", async (_event, req) => {
  const payload = req && typeof req === "object" ? req : {};
  const accountId = payload.accountId ? String(payload.accountId) : "";
  const backupPath = expandHome(payload.backupPath || "");
  const dkey = String(payload.dkey || "").trim();
  const outDir = payload.outDir ? expandHome(payload.outDir) : "";
  const version = String(payload.version || "auto").trim().toLowerCase();

  const inspected = inspectBackupSync(backupPath);
  if (!inspected.ok) {
    return { ok: false, data: null, error: inspected.error };
  }
  if (!dkey) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_DKEY", "Vui lòng nhập khóa mã hóa (dkey) để giải mã."),
    };
  }
  if (!["auto", "v1", "v2"].includes(version)) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_VERSION", `Phiên bản backup không hợp lệ: ${version}`, "Chỉ hỗ trợ auto, v1 hoặc v2."),
    };
  }

  if (shouldUseNodeDataBackend()) {
    return nodeCryptoDecrypt.decryptBackup({
      accountId,
      backupPath: inspected.data.path,
      dkey,
      outDir,
      version,
    });
  }

  const args = ["decrypt", inspected.data.path, "--dkey", dkey, "--version", version];
  if (outDir) args.push("--out", outDir);
  if (accountId) args.push("--account-id", accountId);

  try {
    const res = await execPythonJson(args, { timeoutMs: 300000 });
    if (res.json && typeof res.json.ok === "boolean") {
      return res.json;
    }
    return {
      ok: false,
      data: null,
      error: makeError("DECRYPT_FAILED", "Kết quả giải mã không hợp lệ.", res.stdout),
    };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: makeError("DECRYPT_FAILED", "Không thể thực hiện giải mã backup.", err.message || String(err)),
    };
  }
});

/* ------------------------------------------------ 5. Analyzer & Saved Dkey */
ipcMain.handle("dialog:pickExtractedDir", async () => {
  try {
    const r = await dialog.showOpenDialog(win, {
      title: "Chọn thư mục backup Zalo đã giải mã",
      properties: ["openDirectory"],
    });
    if (r.canceled || !r.filePaths || !r.filePaths[0]) {
      return { ok: true, canceled: true, data: null, error: null };
    }
    return {
      ok: true,
      canceled: false,
      data: { path: r.filePaths[0] },
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("DIALOG_FAILED", "Không thể mở hộp thoại chọn thư mục giải mã.", err.message || String(err)),
    };
  }
});

ipcMain.handle("analyzer:analyzeDir", async (_event, req) => {
  const payload = req && typeof req === "object" ? req : {};
  const extractedDir = expandHome(payload.extractedDir || "");
  const dkey = payload.dkey ? String(payload.dkey).trim() : null;
  if (!extractedDir) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_PATH", "Vui lòng chọn thư mục backup đã giải mã."),
    };
  }
  if (shouldUseNodeDataBackend()) {
    return nodeAnalyzer.analyzeBackupDir({ extractedDir, dkey });
  }
  return execAnalyzerRpc("analyze", { extractedDir, dkey });
});

ipcMain.handle("analyzer:queryMessages", async (_event, req) => {
  const payload = req && typeof req === "object" ? req : {};
  const extractedDir = expandHome(payload.extractedDir || "");
  if (!extractedDir) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_PATH", "Thiếu đường dẫn thư mục đã giải mã."),
    };
  }
  if (shouldUseNodeDataBackend()) {
    return nodeAnalyzer.queryBackupMessages({ ...payload, extractedDir });
  }
  return execAnalyzerRpc("query", { ...payload, extractedDir });
});

ipcMain.handle("analyzer:previewFile", async (_event, req) => {
  const payload = req && typeof req === "object" ? req : {};
  const extractedDir = expandHome(payload.extractedDir || "");
  const filePath = String(payload.filePath || "").trim();
  if (!extractedDir || !filePath) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_REQUEST", "Thiếu thư mục giải mã hoặc đường dẫn tệp."),
    };
  }
  if (shouldUseNodeDataBackend()) {
    return nodeAnalyzer.previewExtractedFile({ extractedDir, filePath });
  }
  return execAnalyzerRpc("preview", { extractedDir, filePath });
});

ipcMain.handle("analyzer:exportData", async (_event, req) => {
  const payload = req && typeof req === "object" ? req : {};
  const extractedDir = expandHome(payload.extractedDir || "");
  const fmt = String(payload.format || payload.fmt || "json").trim().toLowerCase();
  if (!extractedDir) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("INVALID_PATH", "Thiếu thư mục giải mã để xuất dữ liệu."),
    };
  }
  if (!["json", "csv", "txt"].includes(fmt)) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("INVALID_FORMAT", `Định dạng xuất không hợp lệ: ${fmt}`),
    };
  }

  let outPath = payload.outPath ? expandHome(payload.outPath) : "";
  if (!outPath) {
    const convPart = payload.convId ? String(payload.convId).replace(/[^A-Za-z0-9_-]/g, "_") : "all";
    const r = await dialog.showSaveDialog(win, {
      title: "Lưu dữ liệu tin nhắn đã xuất",
      defaultPath: `zalo_messages_${convPart}.${fmt}`,
      filters: [{ name: fmt.toUpperCase(), extensions: [fmt] }],
    });
    if (r.canceled || !r.filePath) {
      return { ok: true, canceled: true, data: null, error: null };
    }
    outPath = r.filePath;
  }

  if (shouldUseNodeDataBackend()) {
    return nodeAnalyzer.exportBackupData({ ...payload, extractedDir, outPath, format: fmt });
  }
  const res = await execAnalyzerRpc("export", { ...payload, extractedDir, outPath, format: fmt });
  return { ...res, canceled: false };
});

ipcMain.handle("keySearch:readCapturedFile", async () => {
  const candidates = [
    path.join(app.getPath("userData"), "captured_dkey.json"),
    CAPTURED_DKEY_FILE,
  ];
  for (const file of candidates) {
    try {
      if (!fs.existsSync(file)) continue;
      const raw = fs.readFileSync(file, "utf8");
      const parsed = JSON.parse(raw);
      const dkey = parsed && parsed.dkey ? String(parsed.dkey).trim() : null;
      const source = parsed && parsed.source ? String(parsed.source) : null;
      if (dkey) {
        return {
          ok: true,
          data: { exists: true, dkey, source },
          error: null,
        };
      }
    } catch {
      // thử tiếp hoặc trả exists: false
    }
  }
  return {
    ok: true,
    data: { exists: false, dkey: null, source: null },
    error: null,
  };
});

/* ------------------------------------------------ 6. openPath */
ipcMain.handle("shell:openPath", async (_event, targetPathRaw) => {
  const expanded = expandHome(targetPathRaw);
  if (!expanded) {
    return { ok: false, error: makeError("INVALID_PATH", "Đường dẫn trống.") };
  }
  const resolved = path.resolve(expanded);
  let st;
  try {
    st = fs.statSync(resolved);
  } catch (err) {
    return {
      ok: false,
      error: makeError("PATH_NOT_FOUND", "Không tìm thấy thư mục hoặc file cần mở.", resolved),
    };
  }

  const dirToOpen = st.isDirectory() ? resolved : path.dirname(resolved);
  const openErr = await shell.openPath(dirToOpen);
  if (openErr) {
    return {
      ok: false,
      error: makeError("OPEN_PATH_FAILED", "Không thể mở thư mục.", openErr),
    };
  }
  return { ok: true, error: null };
});

/* ------------------------------------------------ 7. Theme sync */
ipcMain.handle("ui:setTheme", async (_event, rawTheme) => {
  const theme = String(rawTheme || "").trim().toLowerCase();
  if (theme !== "dark" && theme !== "light") {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_THEME", "Theme không hợp lệ (chỉ hỗ trợ dark hoặc light)."),
    };
  }
  currentTheme = theme;
  nativeTheme.themeSource = theme;
  if (win && !win.isDestroyed()) {
    win.setBackgroundColor(theme === "light" ? "#ffffff" : "#09090b");
  }
  return { ok: true, data: { theme }, error: null };
});

/* ------------------------------------------------ Window lifecycle */
function createWindow() {
  const isDarwin = process.platform === "darwin";
  nativeTheme.themeSource = currentTheme;
  const windowOpts = {
    width: 1120,
    height: 820,
    minWidth: 520,
    minHeight: 580,
    title: "Zalo Key Capture",
    backgroundColor: currentTheme === "light" ? "#ffffff" : "#09090b",
    titleBarStyle: isDarwin ? "hiddenInset" : "default",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  };
  if (isDarwin) {
    windowOpts.trafficLightPosition = { x: 16, y: 15 };
  }
  win = new BrowserWindow(windowOpts);

  const devServerUrl = process.env.VITE_DEV_SERVER_URL;
  if (devServerUrl) {
    win.loadURL(devServerUrl);
  } else {
    const distHtml = path.join(__dirname, "dist", "index.html");
    win.loadFile(fs.existsSync(distHtml) ? distHtml : path.join(__dirname, "index.html"));
  }
}

app.whenReady().then(() => {
  nativeTheme.themeSource = currentTheme;
  createWindow();
});

app.on("before-quit", () => {
  for (const [, entry] of activeCaptures) {
    try {
      if (entry.type === "node" && entry.session) {
        entry.session.cancel();
      } else if (entry.proc) {
        if (entry.proc.stdin && !entry.proc.stdin.destroyed) {
          entry.proc.stdin.write("cancel\n");
        }
        entry.proc.kill("SIGTERM");
      }
    } catch {
      // bỏ qua
    }
  }
});

app.on("window-all-closed", () => {
  app.quit();
});
