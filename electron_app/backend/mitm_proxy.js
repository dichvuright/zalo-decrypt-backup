"use strict";

const crypto = require("crypto");
const net = require("net");
const tls = require("tls");
const zlib = require("zlib");
const forge = require("node-forge");
const { ZPW_ENK_CANDIDATES, deriveLoginEnk, decryptAesCbcBuffer } = require("./crypto_decrypt");

function randomPositiveSerialHex() {
  const bytes = crypto.randomBytes(16);
  bytes[0] = bytes[0] & 0x7f;
  if (bytes[0] === 0) bytes[0] = 1;
  return bytes.toString("hex");
}

function generateRsa2048Pair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return {
    publicKey: forge.pki.publicKeyFromPem(publicKey),
    privateKey: forge.pki.privateKeyFromPem(privateKey),
    privateKeyPem: privateKey,
  };
}

class CertFactory {
  constructor() {
    this.caKeys = generateRsa2048Pair();
    this.leafKeys = generateRsa2048Pair();
    this.caCert = this._createCaCert();
    this.caCertPem = forge.pki.certificateToPem(this.caCert);
    this.caKeyPem = this.caKeys.privateKeyPem;
    this.leafKeyPem = this.leafKeys.privateKeyPem;
    this._cache = new Map();
    this._inFlight = new Map();
  }

  _createCaCert() {
    const cert = forge.pki.createCertificate();
    cert.publicKey = this.caKeys.publicKey;
    cert.serialNumber = randomPositiveSerialHex();
    const now = new Date();
    cert.validity.notBefore = new Date(now.getTime() - 86400000);
    cert.validity.notAfter = new Date(now.getTime() + 3650 * 86400000);
    const attrs = [
      { name: "organizationName", value: "ZaloKeyCapture" },
      { name: "commonName", value: "Zalo Key Capture CA" },
    ];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([
      { name: "basicConstraints", critical: true, cA: true },
      { name: "keyUsage", critical: true, keyCertSign: true, cRLSign: true },
    ]);
    cert.sign(this.caKeys.privateKey, forge.md.sha256.create());
    return cert;
  }

  async leaf(hostname) {
    const host = hostname || "localhost";
    if (this._cache.has(host)) {
      return this._cache.get(host);
    }
    if (this._inFlight.has(host)) {
      return this._inFlight.get(host);
    }
    const p = Promise.resolve().then(() => {
      if (this._cache.has(host)) return this._cache.get(host);
      const cert = forge.pki.createCertificate();
      cert.publicKey = this.leafKeys.publicKey;
      cert.serialNumber = randomPositiveSerialHex();
      const now = new Date();
      cert.validity.notBefore = new Date(now.getTime() - 86400000);
      cert.validity.notAfter = new Date(now.getTime() + 825 * 86400000);
      cert.setSubject([{ name: "commonName", value: host }]);
      cert.setIssuer(this.caCert.subject.attributes);

      const altNames = net.isIP(host)
        ? [{ type: 7, ip: host }]
        : [
            { type: 2, value: host },
            { type: 2, value: `*.${host}` },
            ...(host !== "localhost" ? [{ type: 2, value: "localhost" }] : []),
          ];

      cert.setExtensions([
        { name: "basicConstraints", critical: true, cA: false },
        { name: "keyUsage", digitalSignature: true, keyEncipherment: true },
        { name: "extKeyUsage", serverAuth: true },
        { name: "subjectAltName", altNames },
      ]);
      cert.sign(this.caKeys.privateKey, forge.md.sha256.create());

      const pair = {
        certPem: forge.pki.certificateToPem(cert),
        keyPem: this.leafKeyPem,
      };
      this._cache.set(host, pair);
      return pair;
    }).finally(() => {
      this._inFlight.delete(host);
    });
    this._inFlight.set(host, p);
    return p;
  }
}

function findDkeyInJson(node) {
  const stack = [node];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (Array.isArray(cur)) {
      for (const item of cur) stack.push(item);
    } else if (cur && typeof cur === "object") {
      for (const [k, v] of Object.entries(cur)) {
        if (k.toLowerCase() === "dkey" && (typeof v === "string" || typeof v === "number")) {
          return String(v);
        }
        if (v && typeof v === "object") stack.push(v);
      }
    }
  }
  return null;
}

function findUidInJson(node) {
  const stack = [node];
  const keys = new Set(["uid", "userid", "zpw_uid", "uin"]);
  while (stack.length > 0) {
    const cur = stack.pop();
    if (Array.isArray(cur)) {
      for (const item of cur) stack.push(item);
    } else if (cur && typeof cur === "object") {
      for (const [k, v] of Object.entries(cur)) {
        if (keys.has(k.toLowerCase()) && (typeof v === "string" || typeof v === "number")) {
          const s = String(v).trim();
          if (/^\d{6,}$/.test(s)) return s;
        }
      }
      for (const v of Object.values(cur)) {
        if (v && typeof v === "object") stack.push(v);
      }
    }
  }
  return null;
}

function decompressBodyIfNeeded(bodyBuf) {
  if (!bodyBuf || bodyBuf.length === 0) return bodyBuf;
  if (bodyBuf.length >= 2 && bodyBuf[0] === 0x1f && bodyBuf[1] === 0x8b) {
    return zlib.gunzipSync(bodyBuf);
  }
  const trimmed = bodyBuf.subarray(0, Math.min(bodyBuf.length, 16)).toString("utf8").trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return bodyBuf;
  }
  for (const fn of [zlib.inflateSync, zlib.inflateRawSync, zlib.gunzipSync]) {
    try {
      return fn(bodyBuf);
    } catch {
      // thử tiếp
    }
  }
  return bodyBuf;
}

function tryExtractDkeyInfo(host, pathQuery, bodyBuf) {
  if (!bodyBuf || bodyBuf.length === 0 || !pathQuery) return null;
  let zcid = "";
  let zcidExt = "";
  try {
    const u = new URL(pathQuery.startsWith("http") ? pathQuery : `http://localhost${pathQuery.startsWith("/") ? "" : "/"}${pathQuery}`);
    zcid = u.searchParams.get("zcid") || "";
    zcidExt = u.searchParams.get("zcid_ext") || "";
  } catch {
    // bỏ qua lỗi URL parse
  }

  let plainBuf;
  try {
    plainBuf = decompressBodyIfNeeded(bodyBuf);
  } catch {
    return null;
  }

  let resp;
  try {
    resp = JSON.parse(plainBuf.toString("utf8"));
  } catch {
    return null;
  }

  const source = `${host}${pathQuery.slice(0, 120)}`;
  const directDkey = findDkeyInJson(resp);
  if (directDkey) {
    return {
      dkey: directDkey,
      capturedUid: findUidInJson(resp),
      source,
    };
  }

  const candidates = [];
  if (resp && typeof resp === "object" && !Array.isArray(resp)) {
    if (typeof resp.data === "string") candidates.push(resp.data);
    else if (resp.data && typeof resp.data === "object" && typeof resp.data.data === "string") {
      candidates.push(resp.data.data);
    }
  }
  if (candidates.length === 0) return null;

  const keys = [];
  if (zcid && zcidExt) {
    try {
      keys.push(Buffer.from(deriveLoginEnk(zcid, zcidExt), "utf8"));
    } catch {
      // bỏ qua
    }
  }
  keys.push(...ZPW_ENK_CANDIDATES);

  for (const enc of candidates) {
    let encBuf;
    try {
      encBuf = Buffer.from(decodeURIComponent(enc), "base64");
    } catch {
      try {
        encBuf = Buffer.from(enc, "base64");
      } catch {
        continue;
      }
    }
    for (const k of keys) {
      if (!k || (k.length !== 16 && k.length !== 24 && k.length !== 32)) continue;
      try {
        const dec = decryptAesCbcBuffer(k, encBuf);
        const payload = JSON.parse(dec.toString("utf8"));
        const dkey = findDkeyInJson(payload);
        if (dkey) {
          return {
            dkey,
            capturedUid: findUidInJson(payload),
            source,
          };
        }
      } catch {
        // thử khóa tiếp theo
      }
    }
  }
  return null;
}

class SocketReader {
  constructor(sock) {
    this.sock = sock;
    this.buf = Buffer.alloc(0);
    this.ended = false;
    this.error = null;
    this._waiters = [];

    this._onData = (chunk) => {
      this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
      this._notify();
    };
    this._onEnd = () => {
      this.ended = true;
      this._notify();
    };
    this._onError = (err) => {
      this.error = err;
      this.ended = true;
      this._notify();
    };
    sock.on("data", this._onData);
    sock.on("end", this._onEnd);
    sock.on("close", this._onEnd);
    sock.on("error", this._onError);
  }

  detach() {
    this.sock.off("data", this._onData);
    this.sock.off("end", this._onEnd);
    this.sock.off("close", this._onEnd);
    this.sock.off("error", this._onError);
    const left = this.buf;
    this.buf = Buffer.alloc(0);
    return left;
  }

  _notify() {
    const waiters = this._waiters.splice(0, this._waiters.length);
    for (const w of waiters) w();
  }

  _waitData() {
    if (this.ended) return Promise.resolve();
    return new Promise((resolve) => {
      this._waiters.push(resolve);
    });
  }

  async readUntil(marker) {
    const markerBuf = Buffer.isBuffer(marker) ? marker : Buffer.from(marker);
    while (true) {
      const idx = this.buf.indexOf(markerBuf);
      if (idx >= 0) {
        const end = idx + markerBuf.length;
        const out = this.buf.subarray(0, end);
        this.buf = this.buf.subarray(end);
        return out;
      }
      if (this.ended) {
        return null;
      }
      await this._waitData();
    }
  }

  async readLine() {
    while (true) {
      const idx = this.buf.indexOf(0x0a);
      if (idx >= 0) {
        const out = this.buf.subarray(0, idx + 1);
        this.buf = this.buf.subarray(idx + 1);
        return out;
      }
      if (this.ended) {
        if (this.buf.length > 0) {
          const out = this.buf;
          this.buf = Buffer.alloc(0);
          return out;
        }
        return null;
      }
      await this._waitData();
    }
  }

  async readExact(n) {
    if (n <= 0) return Buffer.alloc(0);
    while (this.buf.length < n) {
      if (this.ended) {
        const out = this.buf;
        this.buf = Buffer.alloc(0);
        return out;
      }
      await this._waitData();
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  async readAll() {
    while (!this.ended) {
      await this._waitData();
    }
    const out = this.buf;
    this.buf = Buffer.alloc(0);
    return out;
  }
}

async function readHttpHead(reader) {
  let raw = await reader.readUntil("\r\n\r\n");
  let sepLen = 4;
  if (!raw) {
    // Thử \n\n nếu client gửi LF
    if (reader.buf.length === 0) return null;
    raw = await reader.readUntil("\n\n");
    sepLen = 2;
    if (!raw) return null;
  }
  const headWithoutTerminator = raw.subarray(0, raw.length - sepLen);
  const text = headWithoutTerminator.toString("latin1");
  const lines = text.split(/\r?\n/);
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(":");
    if (colon > 0) {
      headers[lines[i].slice(0, colon).trim().toLowerCase()] = lines[i].slice(colon + 1).trim();
    }
  }
  return { rawHead: headWithoutTerminator, lines, headers };
}

async function readHttpBody(reader, headers, isResponse = false) {
  const te = (headers["transfer-encoding"] || "").toLowerCase();
  if (te.includes("chunked")) {
    const chunks = [];
    while (true) {
      const sizeLineBuf = await reader.readLine();
      if (!sizeLineBuf) break;
      const sizeHex = sizeLineBuf.toString("latin1").split(";")[0].trim();
      if (!sizeHex) continue;
      const size = parseInt(sizeHex, 16);
      if (!Number.isFinite(size)) break;
      if (size === 0) {
        // Đọc hết trailing headers cho tới dòng trống
        while (true) {
          const trail = await reader.readLine();
          if (!trail || trail.toString("latin1") === "\r\n" || trail.toString("latin1") === "\n") break;
        }
        break;
      }
      const chunkData = await reader.readExact(size);
      chunks.push(chunkData);
      await reader.readLine(); // CRLF sau chunk
    }
    return Buffer.concat(chunks);
  }
  if (headers["content-length"] !== undefined) {
    const len = parseInt(headers["content-length"], 10);
    if (Number.isFinite(len) && len > 0) {
      return reader.readExact(len);
    }
    return Buffer.alloc(0);
  }
  if (isResponse && (headers["connection"] || "").toLowerCase() === "close") {
    return reader.readAll();
  }
  return Buffer.alloc(0);
}

function rebuildRequestBytes(lines, headers, bodyBuf, method) {
  const reqLine = lines[0];
  const filtered = [];
  for (let i = 1; i < lines.length; i++) {
    const l = lines[i];
    if (!l) continue;
    const low = l.toLowerCase();
    if (
      low.startsWith("content-length:") ||
      low.startsWith("transfer-encoding:") ||
      low.startsWith("accept-encoding:")
    ) {
      continue;
    }
    filtered.push(l);
  }
  filtered.push("Accept-Encoding: gzip");
  if (
    bodyBuf.length > 0 ||
    method === "POST" ||
    method === "PUT" ||
    method === "PATCH" ||
    headers["content-length"] !== undefined ||
    headers["transfer-encoding"] !== undefined
  ) {
    filtered.push(`Content-Length: ${bodyBuf.length}`);
  }
  return Buffer.concat([
    Buffer.from(`${reqLine}\r\n${filtered.join("\r\n")}\r\n\r\n`, "latin1"),
    bodyBuf,
  ]);
}

function rebuildResponseBytes(lines, bodyBuf, hasBody) {
  const statusLine = lines[0];
  const filtered = [];
  for (let i = 1; i < lines.length; i++) {
    const l = lines[i];
    if (!l) continue;
    const low = l.toLowerCase();
    if (low.startsWith("transfer-encoding:") || low.startsWith("content-length:")) {
      continue;
    }
    filtered.push(l);
  }
  if (hasBody) {
    filtered.push(`Content-Length: ${bodyBuf.length}`);
  }
  const headStr = filtered.length > 0
    ? `${statusLine}\r\n${filtered.join("\r\n")}\r\n\r\n`
    : `${statusLine}\r\n\r\n`;
  return hasBody ? Buffer.concat([Buffer.from(headStr, "latin1"), bodyBuf]) : Buffer.from(headStr, "latin1");
}

function connectUpstreamTls(hostname, port) {
  const attempt = (rejectUnauthorized) =>
    new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          host: hostname,
          port,
          servername: net.isIP(hostname) ? undefined : hostname,
          rejectUnauthorized,
          timeout: 15000,
        },
        () => resolve(sock)
      );
      sock.once("error", (err) => {
        try {
          sock.destroy();
        } catch {
          // bỏ qua
        }
        reject(err);
      });
      sock.once("timeout", () => {
        try {
          sock.destroy();
        } catch {
          // bỏ qua
        }
        reject(new Error("Upstream TLS timeout"));
      });
    });

  return attempt(true).catch(() => attempt(false));
}

function relayBidirectional(clientSock, clientLeftover, upSock, upLeftover) {
  if (upLeftover && upLeftover.length > 0) {
    clientSock.write(upLeftover);
  }
  if (clientLeftover && clientLeftover.length > 0) {
    upSock.write(clientLeftover);
  }
  clientSock.pipe(upSock);
  upSock.pipe(clientSock);
  const cleanup = () => {
    try {
      clientSock.destroy();
    } catch {
      // bỏ qua
    }
    try {
      upSock.destroy();
    } catch {
      // bỏ qua
    }
  };
  clientSock.once("error", cleanup);
  upSock.once("error", cleanup);
  clientSock.once("close", cleanup);
  upSock.once("close", cleanup);
}

class ZaloMitmProxy {
  constructor({ onDkey, onTlsHost, onLog } = {}) {
    this.certs = new CertFactory();
    this.onDkey = onDkey || (() => {});
    this.onTlsHost = onTlsHost || (() => {});
    this.onLog = onLog || (() => {});
    this.server = null;
    this.port = null;
    this._sockets = new Set();
    this._seenHosts = new Set();
  }

  _record(host, target, bodyBuf) {
    try {
      const info = tryExtractDkeyInfo(host, target, bodyBuf);
      if (info && info.dkey) {
        this.onDkey(info);
      }
    } catch {
      // bỏ qua lỗi parse không liên quan
    }
  }

  async _handleSocket(rawSocket) {
    this._sockets.add(rawSocket);
    rawSocket.once("close", () => this._sockets.delete(rawSocket));
    const reader = new SocketReader(rawSocket);

    try {
      const head = await readHttpHead(reader);
      if (!head) {
        rawSocket.destroy();
        return;
      }
      const firstParts = head.lines[0].split(" ");
      const method = (firstParts[0] || "").toUpperCase();
      const target = firstParts[1] || "";
      const host = head.headers["host"] || target;

      if (method === "CONNECT") {
        await this._handleConnect(rawSocket, reader, host);
      } else {
        const reqBody = await readHttpBody(reader, head.headers, false);
        this._record(host, target, reqBody);
        const [hn, portStr] = host.split(":");
        const port = portStr ? parseInt(portStr, 10) : 80;
        const up = net.createConnection({ host: hn, port, timeout: 15000 });
        await new Promise((res, rej) => {
          up.once("connect", res);
          up.once("error", rej);
        });
        up.write(rebuildRequestBytes(head.lines, head.headers, reqBody, method));
        const upReader = new SocketReader(up);
        const respHead = await readHttpHead(upReader);
        if (respHead) {
          const statusCode = parseInt((respHead.lines[0].split(" ")[1] || "200"), 10);
          const hasBody = !(method === "HEAD" || statusCode === 204 || statusCode === 304 || (statusCode >= 100 && statusCode < 200));
          const respBody = hasBody ? await readHttpBody(upReader, respHead.headers, true) : Buffer.alloc(0);
          if (hasBody) this._record(host, target, respBody);
          rawSocket.write(rebuildResponseBytes(respHead.lines, respBody, hasBody));
        }
        up.destroy();
        rawSocket.end();
      }
    } catch {
      try {
        rawSocket.destroy();
      } catch {
        // bỏ qua
      }
    }
  }

  async _handleConnect(rawSocket, preReader, host) {
    const colonIdx = host.lastIndexOf(":");
    let hostname = host;
    let port = 443;
    if (colonIdx > 0 && !host.endsWith("]")) {
      hostname = host.slice(0, colonIdx);
      const p = parseInt(host.slice(colonIdx + 1), 10);
      if (Number.isFinite(p) && p > 0) port = p;
    }

    preReader.detach();

    let certPair;
    try {
      certPair = await this.certs.leaf(hostname);
    } catch (err) {
      this.onLog("error", `Không sinh được cert cho ${hostname}: ${err.message}`);
      rawSocket.destroy();
      return;
    }

    if (rawSocket.destroyed) return;
    rawSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");

    const tlsSock = new tls.TLSSocket(rawSocket, {
      isServer: true,
      secureContext: tls.createSecureContext({
        key: certPair.keyPem,
        cert: certPair.certPem,
      }),
    });
    this._sockets.add(tlsSock);
    tlsSock.once("close", () => this._sockets.delete(tlsSock));
    const reader = new SocketReader(tlsSock);

    const handshakeOk = await new Promise((resolve) => {
      tlsSock.once("secure", () => resolve(true));
      tlsSock.once("error", () => resolve(false));
      tlsSock.once("close", () => resolve(false));
    });

    if (!handshakeOk || tlsSock.destroyed) {
      if (!tlsSock.destroyed) tlsSock.destroy();
      return;
    }
    if (!this._seenHosts.has(hostname)) {
      this._seenHosts.add(hostname);
      this.onLog("info", `TLS kết nối qua proxy: ${hostname}`);
    }
    this.onTlsHost(hostname, this._seenHosts.size);
    let handedOffToRelay = false;
    try {
      while (!tlsSock.destroyed) {
        const reqHead = await readHttpHead(reader);
        if (!reqHead) break;
        const reqParts = reqHead.lines[0].split(" ");
        const method = (reqParts[0] || "GET").toUpperCase();
        const target = reqParts[1] || "/";
        const reqBody = await readHttpBody(reader, reqHead.headers, false);

        this._record(hostname, target, reqBody);

        let upSock;
        try {
          upSock = await connectUpstreamTls(hostname, port);
        } catch {
          continue;
        }

        const upReader = new SocketReader(upSock);
        upSock.write(rebuildRequestBytes(reqHead.lines, reqHead.headers, reqBody, method));
        const respHead = await readHttpHead(upReader);
        if (!respHead) {
          upSock.destroy();
          continue;
        }

        const statusCode = parseInt((respHead.lines[0].split(" ")[1] || "200"), 10);
        if (statusCode === 101) {
          handedOffToRelay = true;
          this._sockets.add(upSock);
          upSock.once("close", () => this._sockets.delete(upSock));
          tlsSock.write(Buffer.concat([respHead.rawHead, Buffer.from("\r\n\r\n")]));
          const clientLeftover = reader.detach();
          const upLeftover = upReader.detach();
          relayBidirectional(tlsSock, clientLeftover, upSock, upLeftover);
          return;
        }

        const hasBody = !(method === "HEAD" || statusCode === 204 || statusCode === 304 || (statusCode >= 100 && statusCode < 200));
        const respBody = hasBody ? await readHttpBody(upReader, respHead.headers, true) : Buffer.alloc(0);
        if (hasBody) {
          this._record(hostname, target, respBody);
        }
        tlsSock.write(rebuildResponseBytes(respHead.lines, respBody, hasBody));
        upSock.destroy();

        if (
          (reqHead.headers["connection"] || "").toLowerCase() === "close" ||
          (respHead.headers["connection"] || "").toLowerCase() === "close"
        ) {
          break;
        }
      }
    } catch {
      // đóng kết nối sạch
    } finally {
      if (!handedOffToRelay && !tlsSock.destroyed) tlsSock.destroy();
    }
  }

  async start(preferredPort = 8888) {
    const tryBind = (port) =>
      new Promise((resolve, reject) => {
        const srv = net.createServer((sock) => {
          this._handleSocket(sock);
        });
        srv.once("error", (err) => {
          try {
            srv.close();
          } catch {
            // bỏ qua
          }
          reject(err);
        });
        srv.listen(port, "127.0.0.1", () => {
          this.server = srv;
          this.port = srv.address().port;
          resolve(this.port);
        });
      });

    try {
      return await tryBind(preferredPort);
    } catch {
      return await tryBind(0);
    }
  }

  async stop() {
    for (const sock of this._sockets) {
      try {
        sock.destroy();
      } catch {
        // bỏ qua
      }
    }
    this._sockets.clear();
    if (this.server) {
      await new Promise((resolve) => {
        this.server.close(() => resolve());
      });
      this.server = null;
    }
  }
}

module.exports = {
  CertFactory,
  ZaloMitmProxy,
  tryExtractDkeyInfo,
  decompressBodyIfNeeded,
  rebuildRequestBytes,
  rebuildResponseBytes,
};
