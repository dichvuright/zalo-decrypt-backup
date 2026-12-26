"use strict";

const { execFile, spawn } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const fsp = require("fs/promises");
const os = require("os");
const path = require("path");
const { ZaloMitmProxy } = require("./mitm_proxy");
const { makeError } = require("./crypto_decrypt");

const HELPER_EXE_NAMES = new Set([
  "zalohelper.exe",
  "zalocap.exe",
  "zalocall.exe",
  "update.exe",
  "squirrel.exe",
]);

function normWinPath(p) {
  if (!p) return "";
  return path.win32.normalize(String(p).trim()).replace(/[\\\/]+$/, "");
}

function sameWinPath(a, b) {
  return normWinPath(a).toLowerCase() === normWinPath(b).toLowerCase();
}

function makeAccountId(appPath, userDataDirArg, dataDir, uid) {
  const base = path.win32.basename(appPath || "Zalo.exe", ".exe").toLowerCase().replace(/[^a-z0-9]+/g, "-") || "zalo";
  const uidPart = uid || "guest";
  const src = `${normWinPath(appPath).toLowerCase()}|${normWinPath(userDataDirArg || "").toLowerCase()}|${normWinPath(dataDir).toLowerCase()}|${uid || ""}`;
  const hash = crypto.createHash("sha1").update(src, "utf8").digest("hex").slice(0, 8);
  return `${base}-${uidPart}-${hash}`;
}

function extractFlagValue(cmdLine, flag) {
  if (!cmdLine) return null;
  const esc = flag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(`${esc}=(["'])(.*?)\\1`, "i"),
    new RegExp(`${esc}\\s+(["'])(.*?)\\1`, "i"),
    new RegExp(`${esc}=(.+?)(?=\\s+--|\\s*$)`, "i"),
    new RegExp(`${esc}\\s+(?!-)(.+?)(?=\\s+--|\\s*$)`, "i"),
  ];
  for (const re of patterns) {
    const m = cmdLine.match(re);
    if (m) {
      const val = (m[m.length - 1] || "").trim().replace(/^["']|["']$/g, "");
      if (val) return val;
    }
  }
  return null;
}

function runPowerShell(script, timeoutMs = 10000) {
  return new Promise((resolve) => {
    execFile(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
      { timeout: timeoutMs, windowsHide: true, maxBuffer: 8 * 1024 * 1024 },
      (err, stdout, stderr) => {
        resolve({
          ok: !err,
          stdout: (stdout || "").trim(),
          stderr: (stderr || "").trim(),
        });
      }
    );
  });
}

function runTaskkill(pid) {
  return new Promise((resolve) => {
    execFile(
      "taskkill",
      ["/PID", String(pid), "/F"],
      { timeout: 5000, windowsHide: true },
      () => resolve()
    );
  });
}

function getDefaultDataDirCandidates(env = process.env) {
  const appData = env.APPDATA || path.win32.join(os.homedir(), "AppData", "Roaming");
  const localAppData = env.LOCALAPPDATA || path.win32.join(os.homedir(), "AppData", "Local");
  return [
    path.win32.join(appData, "ZaloData"),
    path.win32.join(localAppData, "ZaloPC"),
    path.win32.join(appData, "ZaloPC"),
    path.win32.join(appData, "Zalo"),
  ];
}

function resolveDefaultDataDir(env = process.env) {
  const candidates = getDefaultDataDirCandidates(env);
  for (const dir of candidates) {
    try {
      if (
        fs.existsSync(path.join(dir, "Database", "_production")) ||
        fs.existsSync(path.join(dir, "Partitions", "zalo", "Local Storage", "leveldb")) ||
        fs.existsSync(path.join(dir, "Local Storage", "leveldb"))
      ) {
        return dir;
      }
    } catch {
      // bỏ qua
    }
  }
  return candidates[0];
}

function parseVersionFromExePath(exePath) {
  const m = String(exePath || "").match(/[\\\/]app-([0-9]+(?:\.[0-9]+)*)[\\\/]Zalo\.exe$/i);
  return m ? m[1] : null;
}

function compareVersionsDesc(a, b) {
  const pa = String(a || "0").split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b || "0").split(".").map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pb[i] || 0) - (pa[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function discoverInstalledWindowsApps(runningExePaths = [], env = process.env) {
  const localAppData = env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  const roots = [
    path.join(localAppData, "Programs"),
    localAppData,
    env.ProgramFiles,
    env["ProgramFiles(x86)"],
  ].filter(Boolean);

  const candidates = new Set();

  for (const root of roots) {
    let entries = [];
    try {
      entries = fs.readdirSync(root, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (!ent.isDirectory() || !ent.name.toLowerCase().startsWith("zalo")) continue;
      const folder = path.join(root, ent.name);
      const directExe = path.join(folder, "Zalo.exe");
      if (fs.existsSync(directExe)) {
        candidates.add(directExe);
      }
      let subEntries = [];
      try {
        subEntries = fs.readdirSync(folder, { withFileTypes: true });
      } catch {
        continue;
      }
      const appSubExes = [];
      for (const sub of subEntries) {
        if (sub.isDirectory() && /^app-/i.test(sub.name)) {
          const exe = path.join(folder, sub.name, "Zalo.exe");
          if (fs.existsSync(exe)) {
            appSubExes.push({ exe, ver: sub.name.slice(4) });
          }
        }
      }
      if (appSubExes.length > 0) {
        appSubExes.sort((a, b) => compareVersionsDesc(a.ver, b.ver));
        // Ưu tiên bản đang chạy hoặc bản mới nhất trong thư mục đó
        const runningMatch = appSubExes.find((item) =>
          runningExePaths.some((rp) => sameWinPath(rp, item.exe))
        );
        candidates.add((runningMatch || appSubExes[0]).exe);
      }
    }
  }

  for (const rp of runningExePaths) {
    if (rp && /zalo\.exe$/i.test(rp)) {
      candidates.add(rp);
    }
  }

  const deduped = new Map();
  for (const c of candidates) {
    const key = normWinPath(c).toLowerCase();
    if (!deduped.has(key)) {
      deduped.set(key, normWinPath(c));
    }
  }
  return Array.from(deduped.values());
}

function parseWindowsProcesses(rawList, defaultDataDir) {
  const rows = Array.isArray(rawList) ? rawList : rawList ? [rawList] : [];
  const allRows = [];
  const zaloRows = [];

  for (const item of rows) {
    if (!item || typeof item !== "object") continue;
    const pid = Number(item.ProcessId);
    const ppid = Number(item.ParentProcessId);
    if (!Number.isInteger(pid) || pid <= 0) continue;

    const name = String(item.Name || "").trim();
    const exePath = normWinPath(item.ExecutablePath || "");
    const cmdLine = String(item.CommandLine || "").trim();

    const row = {
      pid,
      ppid: Number.isInteger(ppid) ? ppid : 0,
      name,
      exePath,
      cmdLine,
      isMain: false,
      userDataDirArg: null,
      proxyServerArg: null,
    };
    allRows.push(row);

    const exeBase = path.win32.basename(exePath || name).toLowerCase();
    const looksLikeZalo =
      exeBase === "zalo.exe" ||
      exeBase.startsWith("zalo") ||
      /\\zalo[^\\]*\\/i.test(exePath);
    if (!looksLikeZalo) continue;

    const isHelperExe = HELPER_EXE_NAMES.has(exeBase) || exeBase !== "zalo.exe";
    const hasTypeArg = /--type=/i.test(cmdLine);
    row.isMain = !isHelperExe && !hasTypeArg && exeBase === "zalo.exe";
    row.userDataDirArg = extractFlagValue(cmdLine, "--user-data-dir");
    row.proxyServerArg = extractFlagValue(cmdLine, "--proxy-server");
    zaloRows.push(row);
  }

  const childrenMap = new Map();
  for (const r of allRows) {
    if (!childrenMap.has(r.ppid)) childrenMap.set(r.ppid, []);
    childrenMap.get(r.ppid).push(r.pid);
  }

  const zaloByPid = new Map(zaloRows.map((r) => [r.pid, r]));
  const mainProcs = zaloRows.filter((r) => r.isMain);
  const instances = [];
  const assignedPids = new Set();

  for (const mp of mainProcs) {
    const queue = [mp.pid];
    const visited = new Set();
    const instPids = [];
    let childUserDataDir = null;

    while (queue.length > 0) {
      const cur = queue.shift();
      if (visited.has(cur)) continue;
      visited.add(cur);
      instPids.push(cur);
      assignedPids.add(cur);
      const zp = zaloByPid.get(cur);
      if (zp && !zp.isMain && zp.userDataDirArg && !childUserDataDir) {
        childUserDataDir = zp.userDataDirArg;
      }
      const children = childrenMap.get(cur) || [];
      for (const c of children) {
        if (!visited.has(c)) queue.push(c);
      }
    }

    const explicitArg = mp.userDataDirArg || null;
    const effectiveDataDir = explicitArg || childUserDataDir || defaultDataDir;
    instances.push({
      appPath: mp.exePath,
      primaryPid: mp.pid,
      pids: instPids.sort((a, b) => a - b),
      userDataDirArg: explicitArg,
      dataDir: normWinPath(effectiveDataDir),
      proxyServerArg: mp.proxyServerArg || null,
    });
  }

  // Gán helper mồ côi nếu khớp duy nhất 1 instance theo (exePath/parentFolder, dataDir)
  for (const zp of zaloRows) {
    if (assignedPids.has(zp.pid)) continue;
    const zpDir = zp.userDataDirArg ? normWinPath(zp.userDataDirArg) : null;
    const zpFolder = zp.exePath ? path.win32.dirname(zp.exePath).toLowerCase() : "";
    const matches = instances.filter((inst) => {
      const instFolder = path.win32.dirname(inst.appPath).toLowerCase();
      const sameApp = sameWinPath(inst.appPath, zp.exePath) || (zpFolder && zpFolder === instFolder);
      return sameApp && (!zpDir || sameWinPath(inst.dataDir, zpDir));
    });
    if (matches.length === 1) {
      if (!matches[0].pids.includes(zp.pid)) {
        matches[0].pids.push(zp.pid);
        matches[0].pids.sort((a, b) => a - b);
      }
      assignedPids.add(zp.pid);
    }
  }

  return { zaloRows, instances };
}

async function queryWindowsProcesses(defaultDataDir) {
  const psScript =
    "Get-CimInstance Win32_Process | Where-Object { $_.Name -like '*Zalo*' -or $_.ExecutablePath -like '*Zalo*' } | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress";
  const res = await runPowerShell(psScript, 10000);
  if (res.ok && res.stdout) {
    try {
      const parsed = JSON.parse(res.stdout);
      return parseWindowsProcesses(parsed, defaultDataDir);
    } catch {
      // fallback wmic bên dưới
    }
  }

  // Fallback WMIC cho máy cũ
  const wmicRows = await new Promise((resolve) => {
    execFile(
      "wmic",
      ["process", "where", "name like '%Zalo%'", "get", "CommandLine,ExecutablePath,Name,ParentProcessId,ProcessId", "/format:csv"],
      { timeout: 8000, windowsHide: true },
      (err, stdout) => {
        if (err || !stdout) {
          resolve([]);
          return;
        }
        const lines = stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        if (lines.length < 2) {
          resolve([]);
          return;
        }
        const headers = lines[0].split(",").map((h) => h.trim());
        const out = [];
        for (let i = 1; i < lines.length; i++) {
          const cols = lines[i].split(",");
          if (cols.length < headers.length) continue;
          const obj = {};
          headers.forEach((h, idx) => {
            obj[h] = cols[idx];
          });
          out.push(obj);
        }
        resolve(out);
      }
    );
  });
  return parseWindowsProcesses(wmicRows, defaultDataDir);
}

async function readWindowsExeVersions(exePaths) {
  const out = new Map();
  if (!exePaths || exePaths.length === 0) return out;

  const escaped = exePaths.map((p) => `'${String(p).replace(/'/g, "''")}'`).join(",");
  const script = `@(${escaped}) | ForEach-Object { if (Test-Path -LiteralPath $_) { $v = (Get-Item -LiteralPath $_).VersionInfo; [PSCustomObject]@{ Path=$_; ProductVersion=$v.ProductVersion; FileVersion=$v.FileVersion; ProductName=$v.ProductName } } } | ConvertTo-Json -Compress`;
  const res = await runPowerShell(script, 8000);
  if (res.ok && res.stdout) {
    try {
      const parsed = JSON.parse(res.stdout);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of list) {
        if (!item || !item.Path) continue;
        const key = normWinPath(item.Path).toLowerCase();
        out.set(key, {
          appName: item.ProductName || "Zalo",
          version: item.ProductVersion || item.FileVersion || parseVersionFromExePath(item.Path),
          buildVersion: item.FileVersion || item.ProductVersion || null,
        });
      }
    } catch {
      // fallback bằng tên thư mục
    }
  }
  return out;
}

function detectShZlastUid(dataDir) {
  const lbDirs = [
    path.join(dataDir, "Partitions", "zalo", "Local Storage", "leveldb"),
    path.join(dataDir, "Local Storage", "leveldb"),
  ];
  for (const lbDir of lbDirs) {
    let entries = [];
    try {
      entries = fs.readdirSync(lbDir, { withFileTypes: true })
        .filter((e) => e.isFile() && (e.name.endsWith(".log") || e.name.endsWith(".ldb")))
        .map((e) => {
          const fp = path.join(lbDir, e.name);
          const st = fs.statSync(fp);
          return { fp, name: e.name, isLog: e.name.endsWith(".log"), mtimeMs: st.mtimeMs };
        });
    } catch {
      continue;
    }
    entries.sort((a, b) => {
      if (a.isLog !== b.isLog) return a.isLog ? -1 : 1;
      if (a.mtimeMs !== b.mtimeMs) return b.mtimeMs - a.mtimeMs;
      return a.name.localeCompare(b.name);
    });
    for (const ent of entries) {
      let buf;
      try {
        buf = fs.readFileSync(ent.fp);
      } catch {
        continue;
      }
      const needle = Buffer.from("sh_zlast_uid", "ascii");
      let lastIdx = -1;
      let idx = buf.indexOf(needle);
      while (idx >= 0) {
        lastIdx = idx;
        idx = buf.indexOf(needle, idx + needle.length);
      }
      if (lastIdx >= 0) {
        const chunk = buf.subarray(lastIdx, Math.min(buf.length, lastIdx + 96)).toString("latin1");
        const m = chunk.match(/(\d{10,20})/);
        if (m) return m[1];
      }
    }
  }
  return null;
}

function readDisplayNameFromJsonMeta(dataDir, uid) {
  const candidates = [
    path.join(dataDir, "config.json"),
    path.join(dataDir, "Preferences"),
    path.join(dataDir, "Database", "_production", uid, "meta.json"),
  ];
  for (const fp of candidates) {
    try {
      const st = fs.statSync(fp);
      if (!st.isFile() || st.size > 512 * 1024) continue;
      const obj = JSON.parse(fs.readFileSync(fp, "utf8"));
      if (obj && typeof obj === "object") {
        const val = obj.displayName || obj.zName || obj.userName || obj.accountName;
        if (typeof val === "string" && val.trim()) return val.trim();
      }
    } catch {
      // bỏ qua
    }
  }
  return null;
}

function detectAccountsInDataDir(dataDir) {
  if (!dataDir || !fs.existsSync(dataDir)) return [];
  const activeUid = detectShZlastUid(dataDir);
  let uids = [];
  const prodDir = path.join(dataDir, "Database", "_production");
  try {
    uids = fs.readdirSync(prodDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && /^\d{6,}$/.test(e.name))
      .map((e) => e.name)
      .sort();
  } catch {
    // bỏ qua
  }
  if (activeUid && !uids.includes(activeUid)) {
    uids.push(activeUid);
  }
  if (uids.length === 0) return [];
  if (activeUid && uids.includes(activeUid)) {
    uids = [activeUid, ...uids.filter((u) => u !== activeUid)];
  }
  return uids.map((uid) => ({
    uid,
    displayName: readDisplayNameFromJsonMeta(dataDir, uid),
    isActive: activeUid ? uid === activeUid : uids.length === 1,
  }));
}

async function scanMachine() {
  const defaultDataDir = resolveDefaultDataDir();
  const { zaloRows, instances } = await queryWindowsProcesses(defaultDataDir);
  const runningExePaths = instances.map((i) => i.appPath).filter(Boolean);
  const discoveredExes = discoverInstalledWindowsApps(runningExePaths);
  const versionMap = await readWindowsExeVersions(discoveredExes);

  const appsByNorm = new Map();
  for (const exe of discoveredExes) {
    const key = normWinPath(exe).toLowerCase();
    const vInfo = versionMap.get(key) || {};
    const insts = instances.filter((i) => sameWinPath(i.appPath, exe));
    const allPids = Array.from(new Set(insts.flatMap((i) => i.pids))).sort((a, b) => a - b);
    appsByNorm.set(key, {
      appName: vInfo.appName || "Zalo",
      appPath: exe,
      bundleId: "com.vng.zalo",
      version: vInfo.version || parseVersionFromExePath(exe),
      buildVersion: vInfo.buildVersion || null,
      isRunning: insts.length > 0,
      pids: allPids,
    });
  }

  const appsList = Array.from(appsByNorm.values()).sort((a, b) => {
    if (a.isRunning !== b.isRunning) return a.isRunning ? -1 : 1;
    return a.appPath.localeCompare(b.appPath);
  });

  const accounts = [];
  const covered = new Set();
  const ddCache = new Map();
  const getUidInfos = (dd) => {
    const k = normWinPath(dd).toLowerCase();
    if (!ddCache.has(k)) ddCache.set(k, detectAccountsInDataDir(dd));
    return ddCache.get(k);
  };

  const pushAccountEntries = (appMeta, ddStr, userDataDirArg, isRunning, pids, primaryPid) => {
    const uidInfos = getUidInfos(ddStr);
    if (uidInfos.length === 0) {
      accounts.push({
        accountId: makeAccountId(appMeta.appPath, userDataDirArg, ddStr, null),
        uid: null,
        displayName: null,
        appName: appMeta.appName,
        appPath: appMeta.appPath,
        bundleId: appMeta.bundleId,
        version: appMeta.version,
        buildVersion: appMeta.buildVersion,
        dataDir: ddStr,
        userDataDirArg: userDataDirArg || null,
        isRunning,
        isActive: false,
        pids,
        primaryPid,
        status: isRunning ? "running" : "logged_out",
      });
      return;
    }

    for (const info of uidInfos) {
      const accRunning = isRunning && info.isActive;
      accounts.push({
        accountId: makeAccountId(appMeta.appPath, userDataDirArg, ddStr, info.uid),
        uid: info.uid,
        displayName: info.displayName,
        appName: appMeta.appName,
        appPath: appMeta.appPath,
        bundleId: appMeta.bundleId,
        version: appMeta.version,
        buildVersion: appMeta.buildVersion,
        dataDir: ddStr,
        userDataDirArg: userDataDirArg || null,
        isRunning: accRunning,
        isActive: info.isActive,
        pids: isRunning ? pids : [],
        primaryPid: isRunning ? primaryPid : null,
        status: accRunning ? "running" : "installed",
      });
    }
  };

  for (const inst of instances) {
    const key = normWinPath(inst.appPath).toLowerCase();
    const meta = appsByNorm.get(key);
    if (!meta) continue;
    covered.add(`${key}|${normWinPath(inst.dataDir).toLowerCase()}`);
    pushAccountEntries(meta, inst.dataDir, inst.userDataDirArg, true, inst.pids, inst.primaryPid);
  }

  for (const appMeta of appsList) {
    const key = normWinPath(appMeta.appPath).toLowerCase();
    const covKey = `${key}|${normWinPath(defaultDataDir).toLowerCase()}`;
    if (covered.has(covKey)) continue;
    covered.add(covKey);
    pushAccountEntries(appMeta, defaultDataDir, null, false, [], null);
  }

  return {
    ok: true,
    data: {
      platform: "win32",
      scannedAt: new Date().toISOString(),
      hasZalo: appsList.length > 0,
      runningProcessCount: zaloRows.length,
      apps: appsList,
      accounts,
    },
    error: null,
  };
}

function findTargetPidsFromList(zaloRows, instances, appPath, userDataDirArg, seedPids = [], proxyPort = null, unrelatedPids = null) {
  const matched = new Set();
  const targetUdaNorm = userDataDirArg ? normWinPath(userDataDirArg).toLowerCase() : null;

  if (proxyPort !== null && proxyPort !== undefined) {
    const expectedProxy = `127.0.0.1:${proxyPort}`;
    for (const zp of zaloRows) {
      if (sameWinPath(zp.exePath, appPath) && zp.proxyServerArg === expectedProxy) {
        for (const inst of instances) {
          if (inst.pids.includes(zp.pid)) {
            for (const p of inst.pids) matched.add(p);
          }
        }
        matched.add(zp.pid);
      }
    }
  }

  for (const inst of instances) {
    if (!sameWinPath(inst.appPath, appPath)) continue;
    const instUdaNorm = inst.userDataDirArg ? normWinPath(inst.userDataDirArg).toLowerCase() : null;
    if (instUdaNorm === targetUdaNorm) {
      for (const p of inst.pids) matched.add(p);
    }
  }

  const zaloByPid = new Map(zaloRows.map((z) => [z.pid, z]));
  const defaultDdNorm = normWinPath(resolveDefaultDataDir()).toLowerCase();
  for (const spid of seedPids) {
    const zp = zaloByPid.get(Number(spid));
    if (!zp || !sameWinPath(zp.exePath, appPath)) continue;
    const zpUda = zp.userDataDirArg ? normWinPath(zp.userDataDirArg).toLowerCase() : null;
    if (targetUdaNorm !== null) {
      if (zpUda === targetUdaNorm) matched.add(zp.pid);
    } else if (zpUda === null || zpUda === defaultDdNorm) {
      matched.add(zp.pid);
    }
  }

  if (unrelatedPids) {
    for (const u of unrelatedPids) matched.delete(u);
  }
  return Array.from(matched).sort((a, b) => a - b);
}

async function killSpecificWinPids(pids, defaultDataDir) {
  if (!pids || pids.length === 0) return true;
  for (const p of pids) {
    await runTaskkill(p);
  }
  const pidSet = new Set(pids);
  const deadline = Date.now() + 7000;
  while (Date.now() < deadline) {
    const { zaloRows } = await queryWindowsProcesses(defaultDataDir);
    const alive = zaloRows.some((r) => pidSet.has(r.pid));
    if (!alive) return true;
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

function launchWindowsZalo(appPath, userDataDirArg, proxyPort = null) {
  const args = [];
  if (proxyPort !== null && proxyPort !== undefined) {
    args.push(
      `--proxy-server=127.0.0.1:${proxyPort}`,
      "--ignore-certificate-errors",
      "--disable-quic"
    );
  }
  if (userDataDirArg) {
    args.push(`--user-data-dir=${userDataDirArg}`);
  }
  const child = spawn(appPath, args, {
    detached: true,
    stdio: "ignore",
    windowsHide: false,
  });
  child.unref();
}

function createWinKeySearchSession(req, { emitStatus, emitLog, emitDone }) {
  const accountId = String(req.accountId || "").trim();
  const appPath = normWinPath(req.appPath || "");
  const userDataDirArg = req.userDataDirArg ? normWinPath(req.userDataDirArg) : null;
  const seedPids = Array.isArray(req.pids) ? req.pids.map(Number).filter((n) => Number.isInteger(n) && n > 0) : [];
  const timeoutSecRaw = Number(req.timeoutSec);
  const timeoutSec = Number.isFinite(timeoutSecRaw) && timeoutSecRaw > 0
    ? Math.min(Math.max(Math.round(timeoutSecRaw), 10), 600)
    : 90;

  let cancelled = false;
  let wakeResolve = null;
  const wake = () => {
    if (wakeResolve) {
      const r = wakeResolve;
      wakeResolve = null;
      r();
    }
  };
  const sleepInterruptible = (ms) =>
    new Promise((resolve) => {
      if (cancelled) {
        resolve();
        return;
      }
      const t = setTimeout(() => {
        if (wakeResolve) wakeResolve = null;
        resolve();
      }, ms);
      wakeResolve = () => {
        clearTimeout(t);
        resolve();
      };
    });

  const promise = (async () => {
    if (!accountId || !appPath) {
      const errObj = makeError("INVALID_REQUEST", "Thiếu accountId hoặc appPath để tìm kiếm khóa mã hóa.");
      emitDone({ accountId, found: false, cancelled: false, dkey: null, source: null, port: null, error: errObj });
      return { ok: false, data: null, error: errObj };
    }
    if (!fs.existsSync(appPath)) {
      const errObj = makeError("APP_NOT_FOUND", "Không tìm thấy file Zalo.exe đã chọn.", appPath);
      emitDone({ accountId, found: false, cancelled: false, dkey: null, source: null, port: null, error: errObj });
      return { ok: false, data: null, error: errObj };
    }

    const defaultDataDir = resolveDefaultDataDir();
    const { zaloRows: rowsBefore, instances: instsBefore } = await queryWindowsProcesses(defaultDataDir);
    const targetPidsBefore = findTargetPidsFromList(rowsBefore, instsBefore, appPath, userDataDirArg, seedPids);
    const unrelatedPids = new Set(rowsBefore.map((r) => r.pid).filter((p) => !targetPidsBefore.includes(p)));
    const wasRunningBefore = targetPidsBefore.length > 0;

    let proxy = null;
    let boundPort = null;
    let launchedProxyZalo = false;
    let proxyRelaunchNeeded = false;
    let capturedInfo = null;
    let tlsHostsCount = 0;
    let lastHost = null;

    const sendStatus = (phase, progress, message, stageIndex, elapsedSec = undefined, remainingSec = undefined) => {
      emitStatus({
        accountId,
        phase,
        progress,
        message,
        stageIndex,
        totalStages: 4,
        tlsHostsCount,
        lastHost,
        elapsedSec,
        remainingSec,
        port: boundPort,
        timestamp: new Date().toISOString(),
      });
    };

    try {
      sendStatus("stopping", 10, "Đang đóng phiên bản Zalo được chọn (giữ nguyên các app khác)...", 1);
      if (targetPidsBefore.length > 0) {
        emitLog({
          accountId,
          level: "info",
          message: `Đóng ${targetPidsBefore.length} tiến trình của ${path.win32.basename(appPath)}: ${JSON.stringify(targetPidsBefore)}`,
          timestamp: new Date().toISOString(),
        });
        const okDead = await killSpecificWinPids(targetPidsBefore, defaultDataDir);
        if (!okDead) {
          const errObj = makeError("STOP_ZALO_FAILED", "Không thể đóng hoàn toàn tiến trình Zalo cũ.");
          emitDone({ accountId, found: false, cancelled: false, dkey: null, source: null, port: null, error: errObj });
          return { ok: false, data: null, error: errObj };
        }
        proxyRelaunchNeeded = true;
        await sleepInterruptible(350);
      }

      if (cancelled) {
        if (wasRunningBefore) {
          sendStatus("restoring", 95, "Đã hủy — đang mở lại Zalo ở chế độ thường...", 4);
          launchWindowsZalo(appPath, userDataDirArg, null);
        }
        const donePayload = { accountId, found: false, cancelled: true, dkey: null, capturedUid: null, source: null, port: null };
        emitDone(donePayload);
        return { ok: true, data: donePayload, error: null };
      }

      sendStatus("starting_proxy", 25, "Đang khởi tạo chứng chỉ và proxy MITM nội bộ...", 2);
      proxy = new ZaloMitmProxy({
        onDkey: (info) => {
          if (!capturedInfo && info && info.dkey) {
            capturedInfo = info;
            const uidNote = info.capturedUid ? ` (UID ${info.capturedUid})` : "";
            emitLog({
              accountId,
              level: "success",
              message: `Đã trích xuất dkey${uidNote} từ ${info.source}`,
              timestamp: new Date().toISOString(),
            });
            wake();
          }
        },
        onTlsHost: (host, count) => {
          lastHost = host;
          tlsHostsCount = count;
        },
        onLog: (level, message) => {
          emitLog({
            accountId,
            level,
            message,
            timestamp: new Date().toISOString(),
          });
        },
      });

      boundPort = await proxy.start(8888);
      if (boundPort !== 8888) {
        emitLog({
          accountId,
          level: "warn",
          message: `Cổng 8888 đang bận, đã tự chuyển sang cổng ${boundPort}.`,
          timestamp: new Date().toISOString(),
        });
      }
      emitLog({
        accountId,
        level: "info",
        message: `Proxy MITM lắng nghe tại 127.0.0.1:${boundPort}`,
        timestamp: new Date().toISOString(),
      });

      sendStatus(
        "launching_zalo",
        40,
        `Đang mở ${path.win32.basename(appPath)} qua proxy 127.0.0.1:${boundPort}...`,
        3,
        0,
        timeoutSec
      );
      launchWindowsZalo(appPath, userDataDirArg, boundPort);
      launchedProxyZalo = true;
      proxyRelaunchNeeded = true;

      sendStatus(
        "waiting",
        45,
        `Proxy 127.0.0.1:${boundPort} sẵn sàng — đang chờ Zalo gửi request API (tối đa ${timeoutSec}s)...`,
        3,
        0,
        timeoutSec
      );

      const startTs = Date.now();
      let lastTick = 0;
      let lastHosts = 0;
      while (!cancelled && !capturedInfo) {
        const elapsedMs = Date.now() - startTs;
        const elapsedSec = Math.floor(elapsedMs / 1000);
        if (elapsedSec >= timeoutSec) break;
        if (elapsedMs - lastTick >= 1000 || (tlsHostsCount !== lastHosts && elapsedMs - lastTick >= 300)) {
          lastTick = elapsedMs;
          lastHosts = tlsHostsCount;
          const remainingSec = Math.max(0, timeoutSec - elapsedSec);
          const progress = Math.min(92, 45 + Math.floor((elapsedSec / timeoutSec) * 47));
          sendStatus(
            "waiting",
            progress,
            `Đang chờ bắt khóa từ ${path.win32.basename(appPath)} (còn ${remainingSec}s)...`,
            3,
            elapsedSec,
            remainingSec
          );
        }
        await sleepInterruptible(250);
      }
    } finally {
      if (proxy) {
        await proxy.stop();
      }
      if (launchedProxyZalo || proxyRelaunchNeeded) {
        sendStatus("restoring", 95, "Đang tắt proxy và đưa Zalo trở lại chế độ thường...", 4);
      }
      if (launchedProxyZalo) {
        let { zaloRows: rowsNow, instances: instsNow } = await queryWindowsProcesses(defaultDataDir);
        let proxyPids = findTargetPidsFromList(rowsNow, instsNow, appPath, userDataDirArg, [], boundPort, unrelatedPids);
        if (proxyPids.length === 0) {
          await new Promise((r) => setTimeout(r, 600));
          ({ zaloRows: rowsNow, instances: instsNow } = await queryWindowsProcesses(defaultDataDir));
          proxyPids = findTargetPidsFromList(rowsNow, instsNow, appPath, userDataDirArg, [], boundPort, unrelatedPids);
        }
        if (proxyPids.length > 0) {
          emitLog({
            accountId,
            level: "info",
            message: `Đóng tiến trình proxy-mode: ${JSON.stringify(proxyPids)}`,
            timestamp: new Date().toISOString(),
          });
          await killSpecificWinPids(proxyPids, defaultDataDir);
          await new Promise((r) => setTimeout(r, 350));
        }
      }
      if (launchedProxyZalo || (wasRunningBefore && proxyRelaunchNeeded)) {
        launchWindowsZalo(appPath, userDataDirArg, null);
        emitLog({
          accountId,
          level: "info",
          message: `Đã mở lại ${path.win32.basename(appPath)} ở chế độ thường.`,
          timestamp: new Date().toISOString(),
        });
      }
    }

    const found = Boolean(capturedInfo && capturedInfo.dkey);
    const wasCancelled = cancelled && !found;
    const finalPhase = found ? "done" : wasCancelled ? "cancelled" : "timeout";
    const finalMsg = found
      ? "Đã tìm thấy khóa mã hóa (dkey) và khôi phục Zalo bình thường."
      : wasCancelled
        ? "Đã hủy tìm kiếm khóa và khôi phục Zalo bình thường."
        : "Hết thời gian chờ nhưng chưa bắt được khóa mã hóa.";

    sendStatus(finalPhase, 100, finalMsg, 4);
    const doneData = {
      accountId,
      found,
      cancelled: wasCancelled,
      dkey: capturedInfo ? capturedInfo.dkey : null,
      capturedUid: capturedInfo ? capturedInfo.capturedUid || null : null,
      source: capturedInfo ? capturedInfo.source || null : null,
      port: boundPort,
    };
    emitDone(doneData);
    return { ok: true, data: doneData, error: null };
  })();

  return {
    promise,
    cancel: () => {
      cancelled = true;
      wake();
    },
  };
}

module.exports = {
  extractFlagValue,
  parseWindowsProcesses,
  discoverInstalledWindowsApps,
  detectAccountsInDataDir,
  findTargetPidsFromList,
  scanMachine,
  createWinKeySearchSession,
};
