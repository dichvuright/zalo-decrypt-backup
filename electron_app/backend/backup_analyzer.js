"use strict";

const { execFile } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const fsp = require("fs/promises");
const os = require("os");
const path = require("path");
const { makeError, expandHome } = require("./crypto_decrypt");

const IMAGE_EXTS = new Set([".jxl", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".heic"]);
const VIDEO_EXTS = new Set([".mp4", ".mov", ".m4v", ".avi", ".mkv", ".webm"]);
const AUDIO_EXTS = new Set([".mp3", ".m4a", ".aac", ".ogg", ".opus", ".wav", ".flac"]);
const DB_EXTS = new Set([".zdb", ".zb", ".db", ".sqlite", ".sqlite3"]);
const DOC_EXTS = new Set([
  ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
  ".txt", ".csv", ".json", ".md", ".rtf", ".zip", ".rar", ".7z", ".tar",
]);
const TEXT_PREVIEW_EXTS = new Set([
  ".txt", ".json", ".zdb", ".log", ".csv", ".md", ".xml", ".html",
  ".htm", ".js", ".ts", ".py", ".ini", ".conf", ".yaml", ".yml", ".tsv",
]);

const MAX_PREVIEW_IMAGE_BYTES = 8 * 1024 * 1024;
const MAX_PREVIEW_TEXT_BYTES = 256 * 1024;

function categorizeExt(ext) {
  const e = String(ext || "").toLowerCase();
  if (IMAGE_EXTS.has(e)) return "image";
  if (VIDEO_EXTS.has(e)) return "video";
  if (AUDIO_EXTS.has(e)) return "audio";
  if (DB_EXTS.has(e)) return "database";
  if (DOC_EXTS.has(e)) return "document";
  return "other";
}

function xorCipherLine(text, dkey) {
  if (!dkey) throw new Error("Thiếu dkey để giải mã file .zb");
  const keyCodes = Array.from(dkey).map((c) => c.charCodeAt(0));
  const klen = keyCodes.length;
  let out = "";
  for (let i = 0; i < text.length; i++) {
    out += String.fromCharCode(text.charCodeAt(i) ^ keyCodes[i % klen]);
  }
  return out;
}

function decodeBackupDbLines(dbPath, dkey) {
  const isLegacyZb = dbPath.toLowerCase().endsWith(".zb");
  if (isLegacyZb && !(dkey && String(dkey).trim())) {
    return { rows: [], needsDkey: true };
  }
  let raw;
  try {
    raw = fs.readFileSync(dbPath, "utf8");
  } catch {
    return { rows: [], needsDkey: isLegacyZb };
  }
  const lines = raw.split("\n");
  const rows = [];
  let needsDkey = false;
  const cleanKey = dkey ? String(dkey).trim() : "";

  for (const rawLine of lines) {
    const line = isLegacyZb ? rawLine : rawLine.replace(/\r$/, "");
    if (!line) continue;
    try {
      const plain = isLegacyZb ? xorCipherLine(line, cleanKey) : line;
      const obj = JSON.parse(plain);
      if (obj && typeof obj === "object") {
        rows.push(obj);
      }
    } catch {
      if (isLegacyZb) {
        needsDkey = true;
      }
    }
  }
  return { rows, needsDkey };
}

function inferConvIdFromPath(relPath, name) {
  const parts = relPath.split(/[\\\/]/);
  for (let i = 0; i < parts.length - 1; i++) {
    if (parts[i] === "resource" || parts[i] === "file" || parts[i] === "fileNoise") {
      if (/^g?\d{8,}$/.test(parts[i + 1])) return parts[i + 1];
    }
  }
  const stemParts = path.parse(name).name.split("_");
  if (stemParts.length >= 4 && /^g?\d{8,}$/.test(stemParts[2])) {
    return stemParts[2];
  }
  return null;
}

function parseTimestampMs(raw) {
  for (const key of ["sendDttm", "localDttm", "serverTime", "originTs", "ts", "staredDttm"]) {
    const val = raw[key];
    if (val === null || val === undefined || val === "") continue;
    let num = Number(val);
    if (!Number.isFinite(num) || num <= 0) continue;
    num = Math.trunc(num);
    if (num < 10_000_000_000) num *= 1000;
    return num;
  }
  return null;
}

function mapTypeLabel(msgType, originMsgType) {
  const omt = String(originMsgType || "").trim().toLowerCase();
  if (omt) {
    if (omt === "webchat") return "Tin nhắn văn bản";
    if (omt === "chat.photo") return "Hình ảnh";
    if (omt === "chat.sticker") return "Sticker";
    if (omt === "chat.voice") return "Tin nhắn thoại";
    if (omt.startsWith("chat.video")) return "Video";
    if (omt === "chat.recommended") return "Thẻ / Liên kết";
    if (omt === "share.file" || omt === "chat.file") return "Tệp đính kèm";
    if (omt === "chat.list.action") return "Tin tức / Danh sách";
    if (omt.includes("ecard")) return "Thiệp / E-card";
    if (omt.includes("location")) return "Vị trí";
    if (omt.includes("doodle")) return "Hình vẽ";
    if (omt.includes("group") || omt.includes("event")) return "Sự kiện nhóm";
    if (omt.includes("call")) return "Cuộc gọi";
    if (omt.includes("card")) return "Danh thiếp";
  }
  const mt = msgType !== null && msgType !== undefined ? Number(msgType) : null;
  const mapping = {
    1: "Tin nhắn văn bản",
    2: "Hình ảnh",
    3: "Tin nhắn thoại",
    4: "Sticker",
    6: "Thẻ / Liên kết",
    18: "Video",
    19: "Tệp đính kèm",
    21: "Tin tức / Danh sách",
  };
  if (mt !== null && mapping[mt]) return mapping[mt];
  if (originMsgType) return String(originMsgType);
  if (mt !== null && Number.isFinite(mt)) return `Loại #${mt}`;
  return "Khác";
}

function safeJsonLoads(s) {
  if (typeof s !== "string") return null;
  const st = s.trim();
  if (!st || (!st.startsWith("{") && !st.startsWith("["))) return null;
  try {
    return JSON.parse(st);
  } catch {
    return null;
  }
}

function extractTextAndAttachments(raw, typeLabel) {
  const msgVal = raw.message;
  const attachments = [];
  const parts = [];
  const pushUnique = (str) => {
    const s = String(str || "").trim();
    if (s && !parts.includes(s)) parts.push(s);
  };

  if (typeof msgVal === "string") {
    pushUnique(msgVal);
  } else if (Array.isArray(msgVal)) {
    for (const elem of msgVal) {
      if (elem && typeof elem === "object") {
        const t = String(elem.title || elem.description || "").trim();
        if (t) pushUnique(t);
        if (elem.href) attachments.push({ name: t || null, href: elem.href });
      }
    }
  } else if (msgVal && typeof msgVal === "object") {
    const title = String(msgVal.title || "").trim();
    const desc = String(msgVal.description || "").trim();
    const href = String(msgVal.href || "").trim();
    const paramsObj = safeJsonLoads(msgVal.params);
    if (paramsObj && typeof paramsObj === "object") {
      const mediaTitle = String(paramsObj.mediaTitle || "").trim();
      const fileName = String(paramsObj.fileName || "").trim();
      const fileSize = paramsObj.fileSize;
      const pHref = String(paramsObj.href || "").trim();
      if (mediaTitle) pushUnique(mediaTitle);
      if (fileName) pushUnique(fileName);
      if (paramsObj.fileName || paramsObj.href || paramsObj.hd || paramsObj.normalUrl || paramsObj.thumb || paramsObj.checksum) {
        attachments.push({
          name: fileName || mediaTitle || title || null,
          size: /^\d+$/.test(String(fileSize || "")) ? Number(fileSize) : null,
          href: pHref || href || null,
          checksum: paramsObj.checksum || null,
          duration: paramsObj.duration ?? null,
        });
      }
    }
    if (title) pushUnique(title);
    if (desc) pushUnique(desc);
    if (href && attachments.length === 0) pushUnique(href);
    if (parts.length === 0 && msgVal.catId !== undefined && msgVal.id !== undefined) {
      pushUnique(`[Sticker #${msgVal.id}]`);
    }
  }

  for (const extraKey of ["msgText", "content", "actionText"]) {
    if (typeof raw[extraKey] === "string") pushUnique(raw[extraKey]);
  }
  if (Array.isArray(raw.attachments)) {
    for (const a of raw.attachments) {
      if (a && typeof a === "object") attachments.push(a);
    }
  }

  const fullText = parts.join("\n").trim();
  let summary;
  if (fullText) {
    const oneLine = fullText.replace(/\s+/g, " ").trim();
    summary = oneLine.length <= 160 ? oneLine : `${oneLine.slice(0, 157)}...`;
  } else {
    summary = `[${typeLabel}]`;
  }
  return { text: fullText, summary, attachments };
}

function resolveExtractedRoot(extractedDir) {
  const raw = expandHome(extractedDir);
  if (!raw) throw new Error("Vui lòng chọn thư mục backup đã giải mã.");
  const p = path.resolve(raw);
  const st = fs.statSync(p);
  if (!st.isDirectory()) throw new Error(`Đường dẫn không phải là thư mục: ${p}`);
  return p;
}

function collectFilesAndDbs(root) {
  const filesList = [];
  const convDbs = [];
  const msgDbs = [];
  const allDbs = [];

  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const ent of entries) {
      if (ent.name === ".DS_Store") continue;
      if (ent.isSymbolicLink()) continue;
      const fp = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(fp);
        continue;
      }
      if (!ent.isFile()) continue;
      let st;
      try {
        st = fs.statSync(fp);
      } catch {
        continue;
      }
      const rel = path.relative(root, fp);
      const ext = path.extname(ent.name).toLowerCase();
      const cat = categorizeExt(ext);
      const convId = inferConvIdFromPath(rel, ent.name);
      filesList.push({
        relPath: rel,
        absPath: fp,
        name: ent.name,
        ext: ext || "(none)",
        size: st.size,
        category: cat,
        convId,
        mtimeMs: Math.trunc(st.mtimeMs),
      });
      const low = ent.name.toLowerCase();
      if (ext === ".zdb" || ext === ".zb") {
        allDbs.push(fp);
        if (low.includes("_zconversation.")) convDbs.push(fp);
        else if (low.includes("_zmessage.")) msgDbs.push(fp);
      }
    }
  };
  walk(root);
  return { filesList, convDbs, msgDbs, allDbs };
}

function detectOwnerUid(root, convDbs, msgDbs) {
  for (const dbp of [...msgDbs, ...convDbs]) {
    const m = path.basename(dbp).match(/^(\d{6,})_z(?:message|conversation)\./i);
    if (m) return m[1];
  }
  const baseName = path.basename(root);
  if (/^\d{6,}$/.test(baseName)) return baseName;
  try {
    for (const ent of fs.readdirSync(root, { withFileTypes: true })) {
      if (ent.isDirectory() && /^\d{6,}$/.test(ent.name)) return ent.name;
    }
  } catch {
    // bỏ qua
  }
  return null;
}

function buildFileIndex(filesList) {
  const byMd5 = new Map();
  const byName = new Map();
  const byCliId = new Map();
  for (const f of filesList) {
    if (!byName.has(f.name)) byName.set(f.name, []);
    byName.get(f.name).push(f);
    const md5Match = f.name.match(/([0-9a-f]{32})\.[^.]+$/i);
    if (md5Match) {
      const k = md5Match[1].toLowerCase();
      if (!byMd5.has(k)) byMd5.set(k, []);
      byMd5.get(k).push(f);
    }
    const stemParts = path.parse(f.name).name.split("_");
    if (stemParts.length > 0 && /^\d{10,}$/.test(stemParts[0])) {
      if (!byCliId.has(stemParts[0])) byCliId.set(stemParts[0], []);
      byCliId.get(stemParts[0]).push(f);
    }
  }
  return { byMd5, byName, byCliId };
}

function matchFilesForMessage(raw, convId, byMd5, byName, byCliId) {
  const matched = [];
  const seen = new Set();
  const add = (f) => {
    if (!seen.has(f.relPath)) {
      seen.add(f.relPath);
      matched.push({ relPath: f.relPath, name: f.name, category: f.category, size: f.size });
    }
  };

  if (typeof raw.localPath === "string" && raw.localPath.trim()) {
    const base = path.basename(raw.localPath.trim());
    for (const f of byName.get(base) || []) add(f);
  }
  const cliId = String(raw.cliMsgId || "").trim();
  if (cliId && byCliId.has(cliId)) {
    for (const f of byCliId.get(cliId)) {
      if (!f.convId || f.convId === convId) add(f);
    }
  }
  const blob = JSON.stringify(raw.message || "");
  const tokens = blob.match(/[0-9a-f]{32}/gi) || [];
  for (const tok of new Set(tokens)) {
    for (const f of byMd5.get(tok.toLowerCase()) || []) add(f);
  }
  return matched;
}

function loadBackupDataset(extractedDir, dkey = null) {
  const root = resolveExtractedRoot(extractedDir);
  const { filesList, convDbs, msgDbs, allDbs } = collectFilesAndDbs(root);
  const ownerUid = detectOwnerUid(root, convDbs, msgDbs);

  let needsDkeyForZb = false;
  const convRawList = [];
  const msgRawList = [];
  const dbFiles = [];

  for (const dbp of allDbs) {
    const rel = path.relative(root, dbp);
    const size = fs.statSync(dbp).size;
    const { rows, needsDkey } = decodeBackupDbLines(dbp, dkey);
    if (needsDkey) needsDkeyForZb = true;
    const low = path.basename(dbp).toLowerCase();
    let kind = "other";
    if (low.includes("_zconversation.")) {
      kind = "conversation";
      convRawList.push(...rows);
    } else if (low.includes("_zmessage.")) {
      kind = "message";
      msgRawList.push(...rows);
    }
    dbFiles.push({ relPath: rel, name: path.basename(dbp), size, rows: rows.length, kind });
  }

  const nameMap = new Map();
  for (const m of msgRawList) {
    const uid = String(m.fromUid || "").trim();
    const dn = String(m.dName || "").trim();
    if (uid && dn && !nameMap.has(uid)) nameMap.set(uid, dn);
  }

  const knownConvIds = new Set(convRawList.map((c) => String(c.userId || "").trim()).filter(Boolean));
  const { byMd5, byName, byCliId } = buildFileIndex(filesList);

  const normalizedMessages = msgRawList.map((raw, idx) => {
    const fromUid = String(raw.fromUid || "").trim();
    const toUid = String(raw.toUid || "").trim();
    let convId;
    if (toUid.startsWith("g")) convId = toUid;
    else if (ownerUid && fromUid === ownerUid && toUid) convId = toUid;
    else if (ownerUid && toUid === ownerUid && fromUid) convId = fromUid;
    else if (toUid && knownConvIds.has(toUid)) convId = toUid;
    else if (fromUid && knownConvIds.has(fromUid)) convId = fromUid;
    else convId = toUid || fromUid || "unknown";

    const isSelf = Boolean(ownerUid && fromUid === ownerUid);
    const rawDname = String(raw.dName || "").trim();
    const displayName = rawDname || nameMap.get(fromUid) || (isSelf ? "Bạn" : null);
    const msgType = raw.msgType ?? null;
    const originMsgType = raw.originMsgType ?? null;
    const typeLabel = mapTypeLabel(msgType, originMsgType);
    const timestampMs = parseTimestampMs(raw);
    const { text, summary, attachments } = extractTextAndAttachments(raw, typeLabel);
    const matchedFiles = matchFilesForMessage(raw, convId, byMd5, byName, byCliId);

    return {
      rowIndex: idx,
      msgId: String(raw.msgId || ""),
      cliMsgId: String(raw.cliMsgId || ""),
      convId,
      fromUid,
      toUid,
      dName: displayName,
      isSelf,
      msgType,
      originMsgType,
      typeLabel,
      timestampMs,
      text,
      summary,
      quote: raw.quote ?? null,
      mentions: Array.isArray(raw.mentions) ? raw.mentions : [],
      hasReact: Boolean(raw.hasReact),
      localPath: raw.localPath ?? null,
      attachments,
      matchedFiles,
      raw,
    };
  });

  return {
    root,
    ownerUid,
    needsDkeyForZb,
    files: filesList,
    dbFiles,
    convRaw: convRawList,
    messages: normalizedMessages,
    nameMap,
  };
}

function formatDateLocal(ms) {
  const dt = new Date(ms);
  const y = dt.getFullYear();
  const m = String(dt.getMonth() + 1).padStart(2, "0");
  const d = String(dt.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function formatIsoLocal(ms) {
  const dt = new Date(ms);
  const hh = String(dt.getHours()).padStart(2, "0");
  const mm = String(dt.getMinutes()).padStart(2, "0");
  const ss = String(dt.getSeconds()).padStart(2, "0");
  return `${formatDateLocal(ms)} ${hh}:${mm}:${ss}`;
}

async function analyzeBackupDir({ extractedDir, dkey = null }) {
  try {
    const ds = loadBackupDataset(extractedDir, dkey);
    const filesList = ds.files;
    const messages = ds.messages;
    const totalBytes = filesList.reduce((acc, f) => acc + f.size, 0);
    const imageCount = filesList.filter((f) => f.category === "image").length;
    const mediaFileCount = filesList.filter((f) => ["image", "video", "audio"].includes(f.category)).length;
    const documentCount = filesList.filter((f) => f.category === "document").length;
    const otherFileCount = filesList.length - mediaFileCount - documentCount;

    const extBuckets = new Map();
    const mediaByConv = new Map();
    for (const f of filesList) {
      const k = `${f.category}|${f.ext}`;
      if (!extBuckets.has(k)) {
        extBuckets.set(k, { category: f.category, ext: f.ext, count: 0, totalBytes: 0 });
      }
      const b = extBuckets.get(k);
      b.count += 1;
      b.totalBytes += f.size;
      if (f.convId && ["image", "video", "audio", "document"].includes(f.category)) {
        mediaByConv.set(f.convId, (mediaByConv.get(f.convId) || 0) + 1);
      }
    }
    const fileStats = Array.from(extBuckets.values()).sort(
      (a, b) => b.count - a.count || b.totalBytes - a.totalBytes || a.ext.localeCompare(b.ext)
    );

    const totalMessages = messages.length;
    const typeCounts = new Map();
    const senderCounts = new Map();
    const senderNames = new Map();
    const dayCounts = new Map();
    const hourCounts = new Map();
    const msgsByConv = new Map();
    let minTs = null;
    let maxTs = null;

    for (const m of messages) {
      if (!msgsByConv.has(m.convId)) msgsByConv.set(m.convId, []);
      msgsByConv.get(m.convId).push(m);

      const mtKey = `${m.msgType ?? ""}|${m.originMsgType ?? ""}|${m.typeLabel}`;
      if (!typeCounts.has(mtKey)) {
        typeCounts.set(mtKey, { msgType: m.msgType, originMsgType: m.originMsgType, label: m.typeLabel, count: 0 });
      }
      typeCounts.get(mtKey).count += 1;

      const fUid = m.fromUid || "unknown";
      senderCounts.set(fUid, (senderCounts.get(fUid) || 0) + 1);
      if (m.dName && !senderNames.has(fUid)) senderNames.set(fUid, m.dName);

      if (m.timestampMs !== null) {
        if (minTs === null || m.timestampMs < minTs) minTs = m.timestampMs;
        if (maxTs === null || m.timestampMs > maxTs) maxTs = m.timestampMs;
        const dt = new Date(m.timestampMs);
        const dayStr = formatDateLocal(m.timestampMs);
        dayCounts.set(dayStr, (dayCounts.get(dayStr) || 0) + 1);
        const hr = dt.getHours();
        hourCounts.set(hr, (hourCounts.get(hr) || 0) + 1);
      }
    }

    const msgTypeBreakdown = Array.from(typeCounts.values())
      .sort((a, b) => b.count - a.count)
      .map((item) => ({
        ...item,
        percent: totalMessages ? Math.round((item.count / totalMessages) * 1000) / 10 : 0,
      }));

    const topSenders = Array.from(senderCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 25)
      .map(([uid, count]) => ({
        uid,
        displayName: senderNames.get(uid) || ds.nameMap.get(uid) || (ds.ownerUid && uid === ds.ownerUid ? "Bạn" : null),
        isSelf: Boolean(ds.ownerUid && uid === ds.ownerUid),
        count,
        percent: totalMessages ? Math.round((count / totalMessages) * 1000) / 10 : 0,
      }));

    let sortedDays = Array.from(dayCounts.entries()).sort((a, b) => a[0].localeCompare(b[0]));
    if (sortedDays.length > 90) sortedDays = sortedDays.slice(-90);
    const timelineByDay = sortedDays.map(([date, count]) => ({ date, count }));
    const activityByHour = Array.from({ length: 24 }, (_, h) => ({ hour: h, count: hourCounts.get(h) || 0 }));

    const convMetaById = new Map();
    for (const c of ds.convRaw) {
      const cid = String(c.userId || "").trim();
      if (cid) convMetaById.set(cid, c);
    }

    const allConvIds = new Set([...convMetaById.keys(), ...msgsByConv.keys()]);
    const conversations = [];
    for (const cid of allConvIds) {
      const cRaw = convMetaById.get(cid) || {};
      const cMsgs = msgsByConv.get(cid) || [];
      const isGroup = "isGroup" in cRaw ? Boolean(cRaw.isGroup) : cid.startsWith("g");
      const pinned = Number(cRaw.pinned || 0);
      const timestamps = cMsgs.map((m) => m.timestampMs).filter((t) => t !== null);
      if (timestamps.length === 0 && cRaw.infoCheckSearch && cRaw.infoCheckSearch.lastMessageTime) {
        const lm = Number(cRaw.infoCheckSearch.lastMessageTime);
        if (Number.isFinite(lm)) timestamps.push(lm);
      }
      const firstMessageMs = timestamps.length ? Math.min(...timestamps) : null;
      const lastMessageMs = timestamps.length ? Math.max(...timestamps) : null;

      let lastMsg = null;
      for (const m of cMsgs) {
        if (
          !lastMsg ||
          (m.timestampMs || 0) > (lastMsg.timestampMs || 0) ||
          ((m.timestampMs || 0) === (lastMsg.timestampMs || 0) && m.rowIndex > lastMsg.rowIndex)
        ) {
          lastMsg = m;
        }
      }

      const partCounts = new Map();
      const partNames = new Map();
      for (const m of cMsgs) {
        const u = m.fromUid || "unknown";
        partCounts.set(u, (partCounts.get(u) || 0) + 1);
        if (m.dName && !partNames.has(u)) partNames.set(u, m.dName);
      }
      const participants = Array.from(partCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 12)
        .map(([u, cnt]) => ({
          uid: u,
          displayName: partNames.get(u) || ds.nameMap.get(u) || (ds.ownerUid && u === ds.ownerUid ? "Bạn" : null),
          count: cnt,
        }));

      const title = isGroup
        ? (ds.nameMap.get(cid) || `Nhóm ${cid}`)
        : (ds.nameMap.get(cid) || partNames.get(cid) || cid);

      conversations.push({
        convId: cid,
        title,
        isGroup,
        pinned,
        label: cRaw.label ?? null,
        numMsgDeclared: typeof cRaw.numMsg === "number" ? cRaw.numMsg : null,
        parsedMsgCount: cMsgs.length,
        mediaCount: mediaByConv.get(cid) || 0,
        firstMessageMs,
        lastMessageMs,
        lastSenderName: lastMsg ? (lastMsg.dName || lastMsg.fromUid) : null,
        lastPreview: lastMsg ? lastMsg.summary : null,
        participants,
      });
    }

    conversations.sort((a, b) => {
      const pDiff = (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0);
      if (pDiff !== 0) return pDiff;
      const tDiff = (b.lastMessageMs || 0) - (a.lastMessageMs || 0);
      if (tDiff !== 0) return tDiff;
      const cDiff = b.parsedMsgCount - a.parsedMsgCount;
      if (cDiff !== 0) return cDiff;
      return a.convId.localeCompare(b.convId);
    });

    const groupConversations = conversations.filter((c) => c.isGroup).length;
    const directConversations = conversations.length - groupConversations;
    const pinnedConversations = conversations.filter((c) => c.pinned).length;

    return {
      ok: true,
      data: {
        extractedDir: ds.root,
        ownerUid: ds.ownerUid,
        summary: {
          totalConversations: conversations.length,
          groupConversations,
          directConversations,
          pinnedConversations,
          totalMessages,
          totalFiles: filesList.length,
          totalBytes,
          mediaFileCount,
          imageCount,
          documentCount,
          otherFileCount,
          dateRange: { startMs: minTs, endMs: maxTs },
          needsDkeyForZb: ds.needsDkeyForZb,
        },
        msgTypeBreakdown,
        topSenders,
        timelineByDay,
        activityByHour,
        fileStats,
        conversations,
        dbFiles: ds.dbFiles,
        files: filesList,
      },
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: makeError("ANALYZER_ERROR", err.message || "Phân tích thư mục thất bại."),
    };
  }
}

function filterMessages(ds, req) {
  const convFilter = String(req.convId || "").trim() || null;
  const basePool = ds.messages.filter((m) => !convFilter || m.convId === convFilter);

  const mtCounter = new Map();
  const senderCounter = new Map();
  const senderNames = new Map();
  for (const m of basePool) {
    const k = `${m.msgType ?? ""}|${m.originMsgType ?? ""}|${m.typeLabel}`;
    if (!mtCounter.has(k)) {
      mtCounter.set(k, { msgType: m.msgType, originMsgType: m.originMsgType, label: m.typeLabel, count: 0 });
    }
    mtCounter.get(k).count += 1;
    const u = m.fromUid || "unknown";
    senderCounter.set(u, (senderCounter.get(u) || 0) + 1);
    if (m.dName && !senderNames.has(u)) senderNames.set(u, m.dName);
  }

  const availableMsgTypes = Array.from(mtCounter.values()).sort((a, b) => b.count - a.count);
  const availableSenders = Array.from(senderCounter.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([uid, count]) => ({
      uid,
      displayName: senderNames.get(uid) || ds.nameMap.get(uid) || (ds.ownerUid && uid === ds.ownerUid ? "Bạn" : null),
      isSelf: Boolean(ds.ownerUid && uid === ds.ownerUid),
      count,
    }));

  const searchQ = String(req.search || "").trim().toLowerCase();
  const mtFilterStr = req.msgType !== undefined && req.msgType !== null && req.msgType !== "" ? String(req.msgType).trim() : null;
  const omtFilter = String(req.originMsgType || "").trim() || null;
  const uidFilter = String(req.fromUid || "").trim() || null;
  const dateFromMs = req.dateFromMs !== undefined && req.dateFromMs !== null ? Number(req.dateFromMs) : null;
  const dateToMs = req.dateToMs !== undefined && req.dateToMs !== null ? Number(req.dateToMs) : null;

  const filtered = basePool.filter((m) => {
    if (mtFilterStr !== null && String(m.msgType) !== mtFilterStr) return false;
    if (omtFilter !== null && String(m.originMsgType || "") !== omtFilter) return false;
    if (uidFilter !== null && m.fromUid !== uidFilter) return false;
    if (dateFromMs !== null && (m.timestampMs === null || m.timestampMs < dateFromMs)) return false;
    if (dateToMs !== null && (m.timestampMs === null || m.timestampMs > dateToMs)) return false;
    if (searchQ) {
      const hay = [
        m.text,
        m.summary,
        m.dName,
        m.fromUid,
        m.convId,
        m.msgId,
        m.typeLabel,
        m.attachments && m.attachments.length ? JSON.stringify(m.attachments) : "",
      ].join(" ").toLowerCase();
      if (!hay.includes(searchQ)) return false;
    }
    return true;
  });

  const reverse = String(req.sortDir || "desc").trim().toLowerCase() !== "asc";
  filtered.sort((a, b) => {
    const tDiff = (a.timestampMs || 0) - (b.timestampMs || 0);
    const cmp = tDiff !== 0 ? tDiff : a.rowIndex - b.rowIndex;
    return reverse ? -cmp : cmp;
  });

  return { filtered, availableMsgTypes, availableSenders };
}

async function queryBackupMessages(req = {}) {
  try {
    const ds = loadBackupDataset(req.extractedDir, req.dkey || null);
    const { filtered, availableMsgTypes, availableSenders } = filterMessages(ds, req);
    const offset = Math.max(0, Number(req.offset || 0) || 0);
    const limit = Math.max(1, Math.min(Number(req.limit || 50) || 50, 500));
    const items = filtered.slice(offset, offset + limit);
    return {
      ok: true,
      data: {
        total: filtered.length,
        offset,
        limit,
        items,
        availableMsgTypes,
        availableSenders,
      },
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: makeError("QUERY_ERROR", err.message || "Truy vấn tin nhắn thất bại."),
    };
  }
}

function getMimeType(ext) {
  const map = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".svg": "image/svg+xml",
  };
  return map[ext] || "application/octet-stream";
}

function convertJxlViaSips(srcPath, st) {
  return new Promise((resolve, reject) => {
    const cacheDir = path.join(os.tmpdir(), "zkc_jxl_cache");
    fs.mkdirSync(cacheDir, { recursive: true });
    const digest = crypto
      .createHash("sha1")
      .update(`${srcPath}|${st.size}|${Math.trunc(st.mtimeMs)}`, "utf8")
      .digest("hex");
    const outPng = path.join(cacheDir, `${digest}.png`);
    if (fs.existsSync(outPng) && fs.statSync(outPng).size > 0) {
      resolve(outPng);
      return;
    }
    const tmpOut = path.join(cacheDir, `${digest}.${process.pid}.tmp.png`);
    execFile("sips", ["-s", "format", "png", srcPath, "--out", tmpOut], { timeout: 20000 }, (err, _so, stderr) => {
      if (err || !fs.existsSync(tmpOut)) {
        try {
          fs.unlinkSync(tmpOut);
        } catch {
          // bỏ qua
        }
        reject(new Error((stderr || err?.message || "sips failed").trim()));
        return;
      }
      if (fs.statSync(tmpOut).size > 6 * 1024 * 1024) {
        execFile("sips", ["-Z", "1600", tmpOut, "--out", tmpOut], { timeout: 20000 }, () => {
          fs.renameSync(tmpOut, outPng);
          resolve(outPng);
        });
      } else {
        fs.renameSync(tmpOut, outPng);
        resolve(outPng);
      }
    });
  });
}

async function previewExtractedFile({ extractedDir, filePath }) {
  try {
    const root = resolveExtractedRoot(extractedDir);
    const rawTarget = String(filePath || "").trim();
    if (!rawTarget) {
      return { ok: false, data: null, error: makeError("INVALID_INPUT", "Thiếu đường dẫn tệp cần xem trước.") };
    }
    const expanded = expandHome(rawTarget);
    const target = path.isAbsolute(expanded) ? path.resolve(expanded) : path.resolve(root, expanded);
    const rel = path.relative(root, target);
    if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) {
      return { ok: false, data: null, error: makeError("PATH_TRAVERSAL", `Từ chối truy cập ngoài thư mục giải mã: ${rawTarget}`) };
    }
    let st;
    try {
      st = await fsp.stat(target);
    } catch {
      return { ok: false, data: null, error: makeError("NOT_FOUND", `Không tìm thấy tệp: ${target}`) };
    }
    if (!st.isFile()) {
      return { ok: false, data: null, error: makeError("INVALID_INPUT", `Đường dẫn không phải là tệp: ${target}`) };
    }

    const ext = path.extname(target).toLowerCase();
    const name = path.basename(target);

    if (ext === ".jxl") {
      if (process.platform === "darwin") {
        const pngPath = await convertJxlViaSips(target, st);
        const pngBytes = await fsp.readFile(pngPath);
        if (pngBytes.length > MAX_PREVIEW_IMAGE_BYTES) {
          return { ok: false, data: null, error: makeError("FILE_TOO_LARGE", "Ảnh sau chuyển đổi vượt giới hạn 8MB.") };
        }
        return {
          ok: true,
          data: {
            kind: "image",
            name,
            relPath: rel,
            size: st.size,
            mimeType: "image/png",
            convertedFrom: "jxl",
            dataUrl: `data:image/png;base64,${pngBytes.toString("base64")}`,
          },
          error: null,
        };
      }
      return {
        ok: true,
        data: {
          kind: "unsupported",
          name,
          relPath: rel,
          size: st.size,
          ext: ".jxl",
          message: "Windows chưa hỗ trợ xem trước trực tiếp ảnh .jxl — bấm Mở trong Explorer để xem bằng ứng dụng ảnh.",
        },
        error: null,
      };
    }

    if (IMAGE_EXTS.has(ext) && ext !== ".heic") {
      if (st.size > MAX_PREVIEW_IMAGE_BYTES) {
        return { ok: false, data: null, error: makeError("FILE_TOO_LARGE", "Tệp ảnh vượt giới hạn 8MB để xem trước nội tuyến.") };
      }
      const mimeType = getMimeType(ext);
      const buf = await fsp.readFile(target);
      return {
        ok: true,
        data: {
          kind: "image",
          name,
          relPath: rel,
          size: st.size,
          mimeType,
          dataUrl: `data:${mimeType};base64,${buf.toString("base64")}`,
        },
        error: null,
      };
    }

    const fh = await fsp.open(target, "r");
    let head;
    try {
      const readLen = Math.min(st.size, MAX_PREVIEW_TEXT_BYTES);
      head = Buffer.allocUnsafe(readLen);
      let got = 0;
      while (got < readLen) {
        const { bytesRead } = await fh.read(head, got, readLen - got, got);
        if (bytesRead === 0) break;
        got += bytesRead;
      }
      head = head.subarray(0, got);
    } finally {
      await fh.close();
    }

    const sampleForNul = head.subarray(0, Math.min(head.length, 4096));
    const hasNul = sampleForNul.includes(0);
    if (TEXT_PREVIEW_EXTS.has(ext) || !hasNul) {
      const text = head.toString("utf8");
      return {
        ok: true,
        data: {
          kind: "text",
          name,
          relPath: rel,
          size: st.size,
          text,
          lineCount: text ? text.split("\n").length : 0,
          truncated: st.size > MAX_PREVIEW_TEXT_BYTES,
        },
        error: null,
      };
    }

    const sample = head.subarray(0, Math.min(head.length, 512));
    const hexLines = [];
    for (let off = 0; off < sample.length; off += 16) {
      const chunk = sample.subarray(off, off + 16);
      const hexPart = Array.from(chunk).map((b) => b.toString(16).padStart(2, "0")).join(" ");
      const asciiPart = Array.from(chunk).map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
      hexLines.push(`${off.toString(16).padStart(8, "0")}  ${hexPart.padEnd(47, " ")}  |${asciiPart}|`);
    }
    return {
      ok: true,
      data: {
        kind: "binary",
        name,
        relPath: rel,
        size: st.size,
        hexPreview: hexLines.join("\n"),
      },
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: makeError("PREVIEW_ERROR", err.message || "Không thể xem trước tệp."),
    };
  }
}

function csvEscape(val) {
  const s = String(val ?? "");
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

async function exportBackupData(req = {}) {
  try {
    const fmt = String(req.format || req.fmt || "json").trim().toLowerCase();
    if (!["json", "csv", "txt"].includes(fmt)) {
      return { ok: false, canceled: false, data: null, error: makeError("INVALID_FORMAT", `Định dạng không hợp lệ: ${fmt}`) };
    }
    const outPathRaw = expandHome(req.outPath || "");
    if (!outPathRaw) {
      return { ok: false, canceled: false, data: null, error: makeError("INVALID_PATH", "Thiếu đường dẫn file xuất.") };
    }
    const ds = loadBackupDataset(req.extractedDir, req.dkey || null);
    const { filtered } = filterMessages(ds, { ...req, sortDir: req.sortDir || "asc" });
    const outPath = path.resolve(outPathRaw);
    await fsp.mkdir(path.dirname(outPath), { recursive: true });

    if (fmt === "json") {
      const payload = {
        extractedDir: ds.root,
        ownerUid: ds.ownerUid,
        exportedCount: filtered.length,
        messages: filtered.map(({ raw: _raw, ...rest }) => rest),
      };
      await fsp.writeFile(outPath, JSON.stringify(payload, null, 2), "utf8");
    } else if (fmt === "csv") {
      const rows = [
        ["timestampIso", "timestampMs", "convId", "msgId", "fromUid", "senderName", "typeLabel", "originMsgType", "text", "matchedFiles"]
          .map(csvEscape)
          .join(","),
      ];
      for (const m of filtered) {
        const iso = m.timestampMs ? formatIsoLocal(m.timestampMs) : "";
        const filesStr = m.matchedFiles.map((f) => f.relPath).join("; ");
        rows.push(
          [
            iso,
            m.timestampMs ?? "",
            m.convId,
            m.msgId,
            m.fromUid,
            m.dName || m.fromUid,
            m.typeLabel,
            m.originMsgType || "",
            m.text || m.summary,
            filesStr,
          ]
            .map(csvEscape)
            .join(",")
        );
      }
      await fsp.writeFile(outPath, `\uFEFF${rows.join("\r\n")}\r\n`, "utf8");
    } else {
      const lines = filtered.map((m) => {
        const iso = m.timestampMs ? formatIsoLocal(m.timestampMs) : "----";
        const sender = m.dName || m.fromUid || "Unknown";
        const content = m.text || m.summary;
        return `[${iso}] [${m.convId}] ${sender} (${m.typeLabel}): ${content}`;
      });
      await fsp.writeFile(outPath, lines.length ? `${lines.join("\n")}\n` : "", "utf8");
    }

    return {
      ok: true,
      canceled: false,
      data: {
        outPath,
        count: filtered.length,
        format: fmt,
      },
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      canceled: false,
      data: null,
      error: makeError("EXPORT_ERROR", err.message || "Xuất dữ liệu thất bại."),
    };
  }
}

module.exports = {
  xorCipherLine,
  decodeBackupDbLines,
  analyzeBackupDir,
  queryBackupMessages,
  previewExtractedFile,
  exportBackupData,
};
