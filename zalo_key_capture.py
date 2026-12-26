#!/usr/bin/env python3
"""
Zalo Key Capture App
====================
Chạy lên là thành proxy MITM bắt request Zalo, tự giải mã response để lấy
`dkey` (UIN), rồi dùng dkey đó giải luôn file backup nếu được truyền vào.

Luồng bắt key (khớp logic Zalo PC trong app.asar):
  - Lấy `zcid`, `zcid_ext` từ query string của request /api/...
  - enk = even(md5(zcid_ext).upper())[:8] + even(zcid)[:12] + reverse(odd(zcid))[:12]
  - Giải field `data` (Base64, AES-256-CBC, IV=0) của response -> JSON
  - Dò field `dkey` (hoặc `UIN`) trong JSON -> tìm được key thật

Cách dùng (Zalo PC phải đi qua proxy này — macOS: System Settings > Network >
Proxies > Web Proxy/Secure Proxy = 127.0.0.1:8888, hoặc chạy app với
`--proxy-server` khi khởi động Electron):

  # Bắt key rồi giải backup luôn
  python3 zalo_key_capture.py backup_zalo_25_12_2026.zl.zip

  # Chỉ bắt key (không giải backup)
  python3 zalo_key_capture.py

  # Đã có dkey, chỉ cần giải backup
  python3 zalo_key_capture.py backup.zl.zip --dkey 1234567890123

  # Đổi port mặc định
  python3 zalo_key_capture.py --port 9000 backup.zl.zip
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib
from pathlib import Path
from socketserver import ThreadingTCPServer, BaseRequestHandler

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Nạp logic giải mã có sẵn từ zalo_decrypt.py
# ---------------------------------------------------------------------------

def _load_decrypt_module():
    spec = importlib.util.spec_from_file_location("zalo_decrypt", HERE / "zalo_decrypt.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ZD = _load_decrypt_module()
ZPW_ENK_CANDIDATES = [
    None,  # suy ra từ zcid/zcid_ext
    ZD.base64.b64decode("VwEpimQt31H9cWVw"),   # zpw_enk mặc định
    ZD.base64.b64decode("WwEpimQv31H9cWVw"),   # zpw_enk legacy
]

DKEY_FOUND: threading.Event = threading.Event()
CAPTURED: dict = {}
LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Sinh chứng chỉ CA + lá bằng openssl (không cần thư viện ngoài)
# ---------------------------------------------------------------------------

class CertFactory:
    def __init__(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="zalo_cap_"))
        self.ca_key = self.tmpdir / "ca.key"
        self.ca_cert = self.tmpdir / "ca.crt"
        self.ca_serial = self.tmpdir / "ca.srl"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
             "-keyout", str(self.ca_key), "-out", str(self.ca_cert),
             "-subj", "/O=ZaloKeyCapture/CN=Zalo Key Capture CA",
             "-addext", "basicConstraints=critical,CA:TRUE"],
            check=True, capture_output=True)
        self._cache: dict[str, Path] = {}
        self._lock = threading.Lock()

    def leaf(self, hostname: str) -> tuple[Path, Path]:
        # Vài client (http.client, một số proxy lib) gửi CONNECT không kèm Host
        # -> fallback sang localhost để cert vẫn sinh được.
        if not hostname:
            hostname = "localhost"
        with self._lock:
            if hostname in self._cache:
                c = self._cache[hostname]
                return c, c.with_suffix(".key")
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", hostname)
            key = self.tmpdir / f"{safe_name}.key"
            cert = self.tmpdir / f"{safe_name}.crt"
            csr = self.tmpdir / f"{safe_name}.{threading.get_ident()}.csr"
            tmp_cert = self.tmpdir / f"{safe_name}.{threading.get_ident()}.crt"
            subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "req", "-new", "-nodes", "-subj", f"/CN={hostname}",
                            "-key", str(key), "-out", str(csr)],
                           check=True, capture_output=True)
            try:
                ipaddress.ip_address(hostname)
                san = f"IP:{hostname}"
            except ValueError:
                extra = ",DNS:localhost" if hostname != "localhost" else ""
                san = f"DNS:{hostname},DNS:*.{hostname}{extra}"
            ext_conf = self.tmpdir / f"{safe_name}.ext"
            ext_conf.write_text(f"[ext]\nsubjectAltName={san}\n")
            serial_args = ["-CAserial", str(self.ca_serial)]
            if not self.ca_serial.exists():
                serial_args.append("-CAcreateserial")
            subprocess.run(
                ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(self.ca_cert),
                 "-CAkey", str(self.ca_key), *serial_args, "-days", "825",
                 "-out", str(tmp_cert), "-extfile", str(ext_conf), "-extensions", "ext"],
                check=True, capture_output=True)
            tmp_cert.replace(cert)
            csr.unlink(missing_ok=True)
            self._cache[hostname] = cert
            return cert, key


# ---------------------------------------------------------------------------
# Đọc / ghi HTTP thô
# ---------------------------------------------------------------------------

def read_http_head(rfile) -> tuple[bytes, dict]:
    """Chỉ đọc phần header, trả về (khởi đầu, headers). Thân do read_body đảm nhận."""
    line = rfile.readline()
    if not line:
        raise ConnectionError("socket closed")
    head = [line]
    while True:
        l = rfile.readline()
        if not l or l in (b"\r\n", b"\n"):
            break
        head.append(l)
    raw = b"".join(head)
    headers = {}
    for h in head[1:]:
        if b":" in h:
            k, v = h.split(b":", 1)
            headers[k.decode().strip().lower()] = v.decode().strip()
    return raw, headers


def read_body(rfile, headers: dict, is_response: bool = False) -> bytes:
    body = b""
    if headers.get("transfer-encoding", "").lower() == "chunked":
        while True:
            size_line = rfile.readline().strip()
            if not size_line:
                break
            size = int(size_line.split(b";")[0], 16)
            if size == 0:
                rfile.readline()  # CRLF cuối
                break
            body += rfile.read(size)
            rfile.readline()
    elif "content-length" in headers:
        body = rfile.read(int(headers["content-length"]))
    elif is_response and headers.get("connection", "").lower() == "close":
        # HTTP/1.0 response không Content-Length: đọc tới khi server đóng
        body = rfile.read()
    # Request không Content-Length/Chunked => không có body (kể cả khi client
    # gửi Connection: close — không được đọc tới EOF vì sẽ treo keep-alive)
    return body


# ---------------------------------------------------------------------------
# Phân tích & giải mã request Zalo
# ---------------------------------------------------------------------------

def _find_dkey_in_json(node) -> str | None:
    """Dò đệ quy field dkey (chuỗi/số) trong JSON đã giải mã."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k.lower() == "dkey" and (isinstance(v, str) or isinstance(v, int)):
                    return str(v)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _find_uid_in_json(node) -> str | None:
    """Dò đệ quy field uid/userId/uin trong JSON đã giải mã."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for key_name in ("uid", "userId", "userid", "zpw_uid", "uin"):
                for k, v in cur.items():
                    if k.lower() == key_name.lower() and isinstance(v, (str, int)):
                        s = str(v).strip()
                        if s.isdigit() and len(s) >= 6:
                            return s
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _decompress_body_if_needed(body: bytes) -> bytes:
    """Hỗ trợ giải nén gzip hoặc zlib/deflate trước khi parse JSON."""
    if not body:
        return body
    if body[:2] == b"\x1f\x8b":
        return gzip.decompress(body)
    stripped = body.lstrip()
    if stripped.startswith((b"{", b"[")):
        return body
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS, 16 + zlib.MAX_WBITS):
        try:
            return zlib.decompress(body, wbits)
        except zlib.error:
            continue
    return body


def try_extract_dkey_info(host: str, path_query: str, body: bytes) -> dict | None:
    if not body or not path_query:
        return None
    qs = urllib.parse.parse_qs(urllib.parse.urlparse("http" + path_query).query)
    zcid = qs.get("zcid", [""])[0]
    zcid_ext = qs.get("zcid_ext", [""])[0]
    try:
        body = _decompress_body_if_needed(body)
    except OSError:
        return None
    try:
        resp = json.loads(body.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None
    source = f"{host}{path_query[:120]}"
    # 1) JSON thô (plaintext) — ví dụ getKickoutInfo trả {data:{dkey,...}}
    dkey = _find_dkey_in_json(resp)
    if dkey:
        return {
            "dkey": dkey,
            "capturedUid": _find_uid_in_json(resp),
            "source": source,
        }
    # 2) Field `data` mã hoá AES — có 2 dạng:
    #    - getLoginInfo: {"data": "<b64 mã hoá>"}            (chuỗi trực tiếp)
    #    - API khác:     {"data": {"data": "<b64 mã hoá>"}}  (lồng nhau)
    candidates = []
    data = resp.get("data") if isinstance(resp, dict) else None
    if isinstance(data, str):
        candidates.append(data)
    elif isinstance(data, dict):
        inner = data.get("data")
        if isinstance(inner, str):
            candidates.append(inner)
    if not candidates:
        return None
    keys = list(ZPW_ENK_CANDIDATES)
    if zcid and zcid_ext:
        try:
            keys[0] = ZD.derive_login_enk(zcid, zcid_ext).encode()
        except ValueError:
            pass
    import base64 as _b64
    for enc in candidates:
        for key in keys:
            if not key:
                continue
            try:
                raw = ZD._run_openssl_aes_cbc("decrypt", key, bytes(16),
                                              data=_b64.b64decode(urllib.parse.unquote(enc)))
                payload = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                continue
            dkey = _find_dkey_in_json(payload)
            if dkey:
                return {
                    "dkey": dkey,
                    "capturedUid": _find_uid_in_json(payload),
                    "source": source,
                }
    return None


def try_extract_dkey(host: str, path_query: str, body: bytes) -> str | None:
    info = try_extract_dkey_info(host, path_query, body)
    return info["dkey"] if info else None


_UPSTREAM_CTX_CACHE: list[ssl.SSLContext] = []


def _upstream_tls_contexts() -> list[ssl.SSLContext]:
    """
    Danh sách context TLS thử lần lượt khi bắt tay lên server thật.
    Trên macOS, Python không có CA bundle mặc định -> ưu tiên /etc/ssl/cert.pem,
    cuối cùng là context không verify (proxy MITM cục bộ).
    """
    if _UPSTREAM_CTX_CACHE:
        return _UPSTREAM_CTX_CACHE
    ctxs = []
    try:
        ctxs.append(ssl.create_default_context(cafile="/etc/ssl/cert.pem"))
    except (OSError, ssl.SSLError):
        pass
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctxs.append(ctx)
    _UPSTREAM_CTX_CACHE.extend(ctxs)
    return ctxs


# ---------------------------------------------------------------------------
# Proxy handler
# ---------------------------------------------------------------------------

def _parse_status_code(resp_raw: bytes) -> int:
    first_line = resp_raw.split(b"\r\n", 1)[0]
    parts = first_line.split(b" ", 2)
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return 200


def _rebuild_request_bytes(raw: bytes, hdrs: dict, full_body: bytes, method: bytes) -> bytes:
    req_line, _, rest_hdrs = raw.partition(b"\r\n")
    hdr_lines = [
        l for l in rest_hdrs.split(b"\r\n")
        if l
        and not l.lower().startswith(b"content-length:")
        and not l.lower().startswith(b"transfer-encoding:")
        and not l.lower().startswith(b"accept-encoding:")
    ]
    # Ép Accept-Encoding: gzip để server không nén br/zstd
    hdr_lines.append(b"Accept-Encoding: gzip")
    if full_body or method in (b"POST", b"PUT", b"PATCH") or "content-length" in hdrs or "transfer-encoding" in hdrs:
        hdr_lines.append(b"Content-Length: " + str(len(full_body)).encode())
    return req_line + b"\r\n" + b"\r\n".join(hdr_lines) + b"\r\n\r\n" + full_body


def _rebuild_response_bytes(resp_raw: bytes, resp_body: bytes, has_body: bool) -> bytes:
    status_line, _, rest_hdrs = resp_raw.partition(b"\r\n")
    hdr_lines = [
        l for l in rest_hdrs.split(b"\r\n")
        if l
        and not l.lower().startswith(b"transfer-encoding:")
        and not l.lower().startswith(b"content-length:")
    ]
    if has_body:
        hdr_lines.append(b"Content-Length: " + str(len(resp_body)).encode())
    head = status_line + (b"\r\n" + b"\r\n".join(hdr_lines) if hdr_lines else b"") + b"\r\n\r\n"
    return head + (resp_body if has_body else b"")


def _relay_websocket(rf, tls_sock, urf, uptls_sock) -> None:
    """Chuyển tiếp 2 chiều an toàn sau 101 Switching Protocols."""
    stop = threading.Event()

    def _pipe(src_file, dst_sock) -> None:
        try:
            while not stop.is_set():
                chunk = src_file.read1(65536)
                if not chunk:
                    break
                dst_sock.sendall(chunk)
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            stop.set()
            try:
                dst_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=_pipe, args=(rf, uptls_sock), daemon=True)
    t2 = threading.Thread(target=_pipe, args=(urf, tls_sock), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()


class ZaloProxyHandler(BaseRequestHandler):
    certs: CertFactory = None

    def _record(self, host: str, path_query: str, body: bytes) -> None:
        try:
            info = try_extract_dkey_info(host, path_query, body)
        except Exception:
            info = None
        if info and info.get("dkey"):
            dkey = info["dkey"]
            with LOCK:
                CAPTURED["dkey"] = dkey
                CAPTURED["source"] = info.get("source") or f"{host}{path_query[:80]}"
                if info.get("capturedUid"):
                    CAPTURED["capturedUid"] = info["capturedUid"]
            if not DKEY_FOUND.is_set():
                DKEY_FOUND.set()
                print(f"\n[+] BẮT ĐƯỢC dkey (UIN): {dkey}")
                if info.get("capturedUid"):
                    print(f"    capturedUid: {info['capturedUid']}")
                print(f"    từ request: {CAPTURED['source']}")
                print(f"    đã lưu vào: {HERE / 'captured_dkey.json'}")
                (HERE / "captured_dkey.json").write_text(json.dumps(CAPTURED, indent=2))

    def handle(self) -> None:
        rf = self.request.makefile("rb")
        try:
            raw, headers = read_http_head(rf)
        except (ConnectionError, ValueError):
            return
        parts = raw.split(b" ")
        method = parts[0]
        target = parts[1].decode() if len(parts) > 1 else ""
        host = headers.get("host", "")

        if method == b"CONNECT":
            self._handle_connect(host or target, rf)
        else:
            # HTTP thường: forward thẳng (ép Accept-Encoding: gzip)
            req_body = read_body(rf, headers)
            self._record(host, target, req_body)
            try:
                hn, _, ps = host.partition(":")
                up = socket.create_connection((hn, int(ps) if ps else 80), timeout=15)
                up.sendall(_rebuild_request_bytes(raw, headers, req_body, method))
                urf = up.makefile("rb")
                resp_raw, resp_headers = read_http_head(urf)
                status_code = _parse_status_code(resp_raw)
                has_body = not (method == b"HEAD" or status_code in (204, 304) or (100 <= status_code < 200))
                resp_body = read_body(urf, resp_headers, is_response=True) if has_body else b""
                if has_body:
                    self._record(host, target, resp_body)
                self.request.sendall(_rebuild_response_bytes(resp_raw, resp_body, has_body))
                up.close()
            except OSError:
                pass

    def _handle_connect(self, host: str, rf) -> None:
        hostname, _, port_s = host.partition(":")
        port = int(port_s) if port_s else 443
        wf_head = self.request.makefile("wb")
        wf_head.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        wf_head.flush()
        try:
            cert, key = ZaloProxyHandler.certs.leaf(hostname)
        except subprocess.CalledProcessError as e:
            err = (e.stderr or b"").decode("utf-8", "replace").strip()
            print(f"[!] Không sinh được cert cho {hostname}: {err}")
            return
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        try:
            tls = ctx.wrap_socket(self.request, server_side=True)
        except ssl.SSLError as e:
            print(f"[dbg] server TLS handshake failed: {e}", flush=True)
            return
        print(f"[dbg] server TLS ok for {hostname}", flush=True)
        rf = tls.makefile("rb")
        uptls = None
        try:
            while True:
                raw, hdrs = read_http_head(rf)
                if not raw:
                    break
                first_line = raw.splitlines()[0]
                print(f"[dbg] got request from client: {first_line}", flush=True)
                req_parts = first_line.split(b" ")
                method = req_parts[0] if req_parts else b"GET"
                target = req_parts[1].decode(errors="replace") if len(req_parts) > 1 else ""
                full_body = read_body(rf, hdrs)
                # Thử trích dkey từ request (query/header) lẫn trước khi forward
                self._record(hostname, target, full_body)
                # Forward lên server thật — thử lần lượt các CA context,
                # lỗi verify thì hạ cấp sang context không verify
                uptls = None
                for up_ctx in _upstream_tls_contexts():
                    up = socket.create_connection((hostname, port), timeout=15)
                    try:
                        uptls = up_ctx.wrap_socket(up, server_hostname=hostname)
                        break
                    except (ssl.SSLError, OSError):
                        try:
                            up.close()
                        except OSError:
                            pass
                if uptls is None:
                    continue
                fwd_bytes = _rebuild_request_bytes(raw, hdrs, full_body, method)
                uptls.sendall(fwd_bytes)
                print(f"[dbg] forwarded request ({len(fwd_bytes)} bytes)", flush=True)
                urf = uptls.makefile("rb")
                resp_raw, resp_hdrs = read_http_head(urf)
                status_code = _parse_status_code(resp_raw)
                print(f"[dbg] got upstream resp: {resp_raw.splitlines()[0] if resp_raw else b'?'}", flush=True)

                if status_code == 101:
                    tls.sendall(resp_raw + b"\r\n")
                    _relay_websocket(rf, tls, urf, uptls)
                    break

                has_body = not (method == b"HEAD" or status_code in (204, 304) or (100 <= status_code < 200))
                resp_body = read_body(urf, resp_hdrs, is_response=True) if has_body else b""
                if has_body:
                    # Thử trích dkey ở mọi host (try_extract tự lọc theo cấu trúc payload)
                    self._record(hostname, target, resp_body)
                tls.sendall(_rebuild_response_bytes(resp_raw, resp_body, has_body))
                print("[dbg] recorded, loop next", flush=True)
                uptls.close()
                uptls = None
                if (
                    hdrs.get("connection", "").lower() == "close"
                    or resp_hdrs.get("connection", "").lower() == "close"
                ):
                    break
        except (ConnectionError, ssl.SSLError, OSError) as e:
            print(f"[dbg] connect loop ended: {type(e).__name__}: {e}", flush=True)
        finally:
            if uptls is not None:
                try:
                    uptls.close()
                except OSError:
                    pass
            try:
                tls.close()
            except OSError:
                pass


class QuietServer(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ---------------------------------------------------------------------------
# Đọc tài khoản Zalo đang đăng nhập trên máy (không cần proxy)
# ---------------------------------------------------------------------------

ZALO_DATA_DIR = Path.home() / "Library" / "Application Support" / "ZaloData"


def detect_logged_in_uin() -> str | None:
    """
    Xác định UID tài khoản đang đăng nhập từ dữ liệu Zalo PC trên máy:
      - Thư mục Database/_production/<uid>/
      - leveldb Local Storage có key sh_zlast_uid
    Ưu tiên giá trị sh_zlast_uid, fallback sang tên thư mục số.
    """
    if not ZALO_DATA_DIR.is_dir():
        return None
    # 1) sh_zlast_uid trong leveldb
    lb_dir = ZALO_DATA_DIR / "Partitions" / "zalo" / "Local Storage" / "leveldb"
    if lb_dir.is_dir():
        for f in sorted(lb_dir.iterdir()):
            if f.suffix not in (".ldb", ".log"):
                continue
            try:
                data = f.read_bytes()
            except OSError:
                continue
            idx = data.find(b"sh_zlast_uid")
            if idx >= 0:
                m = re.search(rb"\d{10,20}", data[idx:idx + 64])
                if m:
                    return m.group(0).decode()
    # 2) Thư mục uid trong Database/_production
    prod = ZALO_DATA_DIR / "Database" / "_production"
    if prod.is_dir():
        uids = sorted(p.name for p in prod.iterdir() if p.is_dir() and p.name.isdigit())
        if uids:
            return uids[-1]
    return None


# ---------------------------------------------------------------------------
# Giải backup bằng dkey bắt được
# ---------------------------------------------------------------------------

def decrypt_backup_with(backup: Path, dkey: str) -> None:
    print(f"[*] Giải mã backup {backup.name} với dkey={dkey} ...")
    res = ZD.decrypt_backup_file(backup, dkey, backup.parent / (backup.name.split(".zl")[0] + "_extracted"))
    print(json.dumps(res, indent=2, ensure_ascii=False))


def main() -> int:
    ap = argparse.ArgumentParser(description="Proxy bắt dkey (UIN) của Zalo và giải mã file backup.")
    ap.add_argument("backup", nargs="?", type=Path, default=None, help="File backup cần giải sau khi bắt được key (tùy chọn)")
    ap.add_argument("--port", type=int, default=8888, help="Cổng proxy (mặc định 8888)")
    ap.add_argument("--host", default="127.0.0.1", help="Địa chỉ bind (mặc định 127.0.0.1)")
    ap.add_argument("--dkey", default=None, help="Có sẵn dkey thì giải backup ngay, không cần bắt")
    args = ap.parse_args()

    if args.dkey and args.backup:
        decrypt_backup_with(args.backup, args.dkey)
        return 0
    if args.dkey and not args.backup:
        print(f"dkey: {args.dkey}")
        return 0

    ZaloProxyHandler.certs = CertFactory()
    server = QuietServer((args.host, args.port), ZaloProxyHandler)
    ca_crt = ZaloProxyHandler.certs.ca_cert
    print(f"[*] Zalo Key Capture proxy đang chạy tại {args.host}:{args.port}")
    print(f"[*] CA cert (nếu cần tin cậy TLS): {ca_crt}")
    print("[*] Đang chờ request Zalo... (Ctrl+C để dừng)")
    if args.backup:
        print(f"[*] Bắt được key xong sẽ giải luôn: {args.backup}")

    stop = threading.Event()

    def waiter() -> None:
        if args.backup:
            DKEY_FOUND.wait()
            with LOCK:
                dkey = CAPTURED.get("dkey")
            if dkey:
                print()
                decrypt_backup_with(args.backup, dkey)
                stop.set()
                threading.Thread(target=server.shutdown).start()

    if args.backup:
        threading.Thread(target=waiter, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dừng proxy.")
    finally:
        server.server_close()
    return 0 if not args.backup or DKEY_FOUND.is_set() else 2


if __name__ == "__main__":
    raise SystemExit(main())