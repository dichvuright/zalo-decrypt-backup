"use strict";

const crypto = require("crypto");
const fs = require("fs");
const fsp = require("fs/promises");
const os = require("os");
const path = require("path");
const { pipeline } = require("stream/promises");

const ZCID_STATIC_KEY = Buffer.from("3FC4F0D2AB50057BCE0D90D9187A22B1", "utf8");
const ZPW_ENK_CANDIDATES = [
  Buffer.from("VwEpimQt31H9cWVw", "base64"),
  Buffer.from("WwEpimQv31H9cWVw", "base64"),
];

function makeError(code, message, detail) {
  const err = {
    code: String(code || "UNKNOWN_ERROR"),
    message: String(message || "Đã xảy ra lỗi."),
  };
  if (detail !== undefined && detail !== null && String(detail).trim() !== "") {
    err.detail = String(detail);
  }
  return err;
}

function expandHome(rawPath) {
  const s = String(rawPath || "").trim();
  if (!s) return "";
  if (s === "~") return os.homedir();
  if (s.startsWith("~/") || s.startsWith("~\\")) {
    return path.join(os.homedir(), s.slice(2));
  }
  return s;
}

function deriveBackupV2KeyIv(dkey) {
  const clean = String(dkey || "");
  if (clean.length < 13) {
    throw new Error(`dkey phải dài ít nhất 13 ký tự để tạo IV V2 (nhận ${clean.length} ký tự)`);
  }
  const key = crypto.createHash("sha256").update(clean, "utf8").digest();
  const iv = Buffer.from("zie" + clean.slice(0, 13), "utf8");
  if (iv.length !== 16) {
    throw new Error(`IV V2 phải đúng 16 bytes UTF-8 (nhận ${iv.length} bytes)`);
  }
  return { key, iv };
}

function evpBytesToKeyMd5(dataBuf, keyLen = 32, ivLen = 16) {
  const chunks = [];
  let total = 0;
  let prev = Buffer.alloc(0);
  while (total < keyLen + ivLen) {
    prev = crypto.createHash("md5").update(Buffer.concat([prev, dataBuf])).digest();
    chunks.push(prev);
    total += prev.length;
  }
  const derived = Buffer.concat(chunks);
  return {
    key: derived.subarray(0, keyLen),
    iv: derived.subarray(keyLen, keyLen + ivLen),
  };
}

function deriveBackupV1KeyIv(dkey) {
  const seed = crypto.createHash("sha256").update(String(dkey || ""), "utf8").digest();
  return evpBytesToKeyMd5(seed, 32, 16);
}

function deriveLoginEnk(zcid, zcidExt) {
  const n = crypto.createHash("md5").update(String(zcidExt || ""), "utf8").digest("hex").toUpperCase();
  const nEven = [];
  for (let i = 0; i < n.length; i += 2) nEven.push(n[i]);
  const zEven = [];
  const zOdd = [];
  const zStr = String(zcid || "");
  for (let i = 0; i < zStr.length; i++) {
    if (i % 2 === 0) zEven.push(zStr[i]);
    else zOdd.push(zStr[i]);
  }
  const enk = nEven.slice(0, 8).join("") + zEven.slice(0, 12).join("") + zOdd.reverse().slice(0, 12).join("");
  if (enk.length !== 32) {
    throw new Error(`Không tạo đủ khóa enk 32 bytes (nhận ${enk.length} bytes)`);
  }
  return enk;
}

function decryptAesCbcBuffer(keyBuf, encBuf) {
  const algMap = { 16: "aes-128-cbc", 24: "aes-192-cbc", 32: "aes-256-cbc" };
  const alg = algMap[keyBuf.length];
  if (!alg) {
    throw new Error(`Độ dài khóa AES không hợp lệ: ${keyBuf.length}`);
  }
  const decipher = crypto.createDecipheriv(alg, keyBuf, Buffer.alloc(16, 0));
  return Buffer.concat([decipher.update(encBuf), decipher.final()]);
}

function parseTarNumber(buf) {
  if (!buf || buf.length === 0) return 0;
  // Hỗ trợ base-256 GNU/tar cho file/giá trị lớn
  if ((buf[0] & 0x80) !== 0) {
    let val = buf[0] & 0x7f;
    for (let i = 1; i < buf.length; i++) {
      val = val * 256 + buf[i];
    }
    return val;
  }
  const str = buf.toString("ascii").replace(/\0.*$/, "").trim();
  if (!str) return 0;
  const parsed = parseInt(str, 8);
  return Number.isFinite(parsed) ? parsed : 0;
}

function readTarString(buf) {
  const nul = buf.indexOf(0);
  const slice = nul >= 0 ? buf.subarray(0, nul) : buf;
  return slice.toString("utf8");
}

function parsePaxRecords(dataBuf) {
  const out = {};
  let idx = 0;
  while (idx < dataBuf.length) {
    const sp = dataBuf.indexOf(0x20, idx);
    if (sp < 0) break;
    const len = parseInt(dataBuf.subarray(idx, sp).toString("ascii"), 10);
    if (!Number.isFinite(len) || len <= 0 || idx + len > dataBuf.length) break;
    const rec = dataBuf.subarray(sp + 1, idx + len).toString("utf8").replace(/\n$/, "");
    const eq = rec.indexOf("=");
    if (eq > 0) {
      out[rec.slice(0, eq)] = rec.slice(eq + 1);
    }
    idx += len;
  }
  return out;
}

function isInsideBase(baseDir, targetPath) {
  const rel = path.relative(baseDir, targetPath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

async function readExact(fh, length, position) {
  const buf = Buffer.allocUnsafe(length);
  let totalRead = 0;
  while (totalRead < length) {
    const { bytesRead } = await fh.read(buf, totalRead, length - totalRead, position + totalRead);
    if (bytesRead === 0) break;
    totalRead += bytesRead;
  }
  return totalRead === length ? buf : buf.subarray(0, totalRead);
}

async function safeExtractTar(tarPath, outDir) {
  const base = path.resolve(outDir);
  await fsp.mkdir(base, { recursive: true });

  const fh = await fsp.open(tarPath, "r");
  let extractedFiles = 0;
  let offset = 0;
  let globalPax = {};
  let nextPax = null;
  let nextGnuLongName = null;
  let nextGnuLongLink = null;

  try {
    const st = await fh.stat();
    const totalSize = st.size;

    while (offset + 512 <= totalSize) {
      const hdr = await readExact(fh, 512, offset);
      offset += 512;
      if (hdr.length < 512) break;
      // Block toàn 0 báo hiệu kết thúc TAR
      if (hdr.every((b) => b === 0)) {
        break;
      }

      const rawName = readTarString(hdr.subarray(0, 100));
      const sizeVal = parseTarNumber(hdr.subarray(124, 136));
      const typeFlag = String.fromCharCode(hdr[156] || 0);
      const rawLinkName = readTarString(hdr.subarray(157, 257));
      const magic = hdr.subarray(257, 263).toString("ascii");
      const prefix = magic.startsWith("ustar") ? readTarString(hdr.subarray(345, 500)) : "";

      const dataBlocksBytes = Math.ceil(sizeVal / 512) * 512;

      if (typeFlag === "L" || typeFlag === "K") {
        const metaBuf = await readExact(fh, sizeVal, offset);
        offset += dataBlocksBytes;
        const text = readTarString(metaBuf);
        if (typeFlag === "L") nextGnuLongName = text;
        else nextGnuLongLink = text;
        continue;
      }

      if (typeFlag === "x" || typeFlag === "g") {
        const metaBuf = await readExact(fh, sizeVal, offset);
        offset += dataBlocksBytes;
        const recs = parsePaxRecords(metaBuf);
        if (typeFlag === "g") globalPax = { ...globalPax, ...recs };
        else nextPax = { ...(nextPax || {}), ...recs };
        continue;
      }

      const pax = { ...globalPax, ...(nextPax || {}) };
      nextPax = null;

      let entryName = nextGnuLongName || pax.path || (prefix ? `${prefix}/${rawName}` : rawName);
      let linkName = nextGnuLongLink || pax.linkpath || rawLinkName;
      nextGnuLongName = null;
      nextGnuLongLink = null;

      const entrySize = pax.size !== undefined ? Number(pax.size) : sizeVal;
      const paddedSize = Math.ceil(entrySize / 512) * 512;

      // Chuẩn hóa đường dẫn nội bộ TAR (luôn dùng /)
      entryName = entryName.replace(/\\/g, "/").replace(/^\/+/, "");
      if (!entryName || entryName === ".") {
        offset += paddedSize;
        continue;
      }

      const segments = entryName.split("/").filter(Boolean);
      if (segments.some((seg) => seg === "..")) {
        throw new Error(`Phát hiện đường dẫn không an toàn trong TAR: ${entryName}`);
      }

      const target = path.resolve(base, ...segments);
      if (!isInsideBase(base, target)) {
        throw new Error(`Phát hiện đường dẫn thoát thư mục đích trong TAR: ${entryName}`);
      }

      if (typeFlag === "2" || typeFlag === "1") {
        const resolvedLink = path.resolve(path.dirname(target), linkName);
        if (!isInsideBase(base, resolvedLink)) {
          throw new Error(`Phát hiện symlink thoát thư mục đích: ${entryName} -> ${linkName}`);
        }
        await fsp.mkdir(path.dirname(target), { recursive: true });
        try {
          await fsp.unlink(target);
        } catch {
          // bỏ qua
        }
        if (typeFlag === "2") {
          await fsp.symlink(linkName, target);
        } else {
          await fsp.link(resolvedLink, target);
        }
        offset += paddedSize;
        continue;
      }

      if (typeFlag === "5" || entryName.endsWith("/")) {
        await fsp.mkdir(target, { recursive: true });
        offset += paddedSize;
        continue;
      }

      if (typeFlag === "0" || typeFlag === "\0" || typeFlag === "") {
        await fsp.mkdir(path.dirname(target), { recursive: true });
        const outFh = await fsp.open(target, "w");
        try {
          let remaining = entrySize;
          let pos = offset;
          const chunkBuf = Buffer.allocUnsafe(Math.min(65536, Math.max(1, remaining)));
          while (remaining > 0) {
            const toRead = Math.min(chunkBuf.length, remaining);
            const { bytesRead } = await fh.read(chunkBuf, 0, toRead, pos);
            if (bytesRead === 0) break;
            await outFh.write(chunkBuf, 0, bytesRead);
            remaining -= bytesRead;
            pos += bytesRead;
          }
        } finally {
          await outFh.close();
        }
        extractedFiles += 1;
        offset += paddedSize;
        continue;
      }

      offset += paddedSize;
    }
  } finally {
    await fh.close();
  }

  return extractedFiles;
}

async function decryptBackup({ accountId, backupPath, dkey, outDir, version = "auto" }) {
  const expandedBackup = expandHome(backupPath);
  if (!expandedBackup) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_PATH", "Vui lòng nhập đường dẫn file backup."),
    };
  }
  const resolvedBackup = path.resolve(expandedBackup);
  let st;
  try {
    st = await fsp.stat(resolvedBackup);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return {
        ok: false,
        data: null,
        error: makeError("FILE_NOT_FOUND", "Không tìm thấy file backup tại đường dẫn đã nhập.", resolvedBackup),
      };
    }
    return {
      ok: false,
      data: null,
      error: makeError("STAT_FAILED", "Không thể truy cập file backup.", err.message || String(err)),
    };
  }
  if (!st.isFile()) {
    return {
      ok: false,
      data: null,
      error: makeError("NOT_A_FILE", "Đường dẫn không phải là file hợp lệ.", resolvedBackup),
    };
  }
  if (st.size <= 0) {
    return {
      ok: false,
      data: null,
      error: makeError("EMPTY_FILE", "File backup rỗng (0 bytes).", resolvedBackup),
    };
  }

  const cleanDkey = String(dkey || "").trim();
  if (!cleanDkey) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_DKEY", "Vui lòng nhập khóa mã hóa (dkey) để giải mã."),
    };
  }

  const verInput = String(version || "auto").trim().toLowerCase();
  if (!["auto", "v1", "v2"].includes(verInput)) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_VERSION", `Phiên bản backup không hợp lệ: ${version}`),
    };
  }
  const resolvedVer = verInput === "auto"
    ? (resolvedBackup.toLowerCase().endsWith(".zl.zip") ? "v2" : "v1")
    : verInput;

  let key;
  let iv;
  try {
    ({ key, iv } = resolvedVer === "v2" ? deriveBackupV2KeyIv(cleanDkey) : deriveBackupV1KeyIv(cleanDkey));
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: makeError("INVALID_DKEY", err.message || "Khóa dkey không hợp lệ."),
    };
  }

  let resolvedOut;
  if (outDir && String(outDir).trim()) {
    resolvedOut = path.resolve(expandHome(outDir));
  } else {
    const baseName = path.basename(resolvedBackup).replace(/\.zl\.zip$|\.zip$/i, "");
    resolvedOut = path.join(path.dirname(resolvedBackup), `${baseName}_extracted`);
  }

  await fsp.mkdir(resolvedOut, { recursive: true });
  const tmpTar = path.join(
    os.tmpdir(),
    `zalo_backup_${process.pid}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}.tar`
  );

  try {
    try {
      await pipeline(
        fs.createReadStream(resolvedBackup),
        crypto.createDecipheriv("aes-256-cbc", key, iv),
        fs.createWriteStream(tmpTar)
      );
    } catch (err) {
      return {
        ok: false,
        data: null,
        error: makeError(
          "DECRYPT_WRONG_KEY_OR_VERSION",
          "Giải mã backup thất bại — vui lòng kiểm tra lại khóa dkey hoặc phiên bản backup (V1/V2).",
          err.message || String(err)
        ),
      };
    }

    const tarStat = await fsp.stat(tmpTar);
    const tarFh = await fsp.open(tmpTar, "r");
    let header;
    try {
      header = await readExact(tarFh, 512, 0);
    } finally {
      await tarFh.close();
    }
    if (header.length < 263 || header.subarray(257, 262).toString("ascii") !== "ustar") {
      return {
        ok: false,
        data: null,
        error: makeError(
          "DECRYPT_WRONG_KEY_OR_VERSION",
          "Giải mã AES xong nhưng không thấy chữ ký TAR (ustar) — nhiều khả năng sai dkey hoặc sai version."
        ),
      };
    }

    const extractedFiles = await safeExtractTar(tmpTar, resolvedOut);
    return {
      ok: true,
      data: {
        accountId: accountId || null,
        version: resolvedVer,
        tarSize: tarStat.size,
        outDir: resolvedOut,
        extractedFiles,
      },
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: makeError("DECRYPT_FAILED", "Giải nén file backup thất bại.", err.message || String(err)),
    };
  } finally {
    try {
      await fsp.unlink(tmpTar);
    } catch {
      // bỏ qua
    }
  }
}

module.exports = {
  ZCID_STATIC_KEY,
  ZPW_ENK_CANDIDATES,
  makeError,
  expandHome,
  deriveBackupV2KeyIv,
  deriveBackupV1KeyIv,
  evpBytesToKeyMd5,
  deriveLoginEnk,
  decryptAesCbcBuffer,
  safeExtractTar,
  decryptBackup,
};
