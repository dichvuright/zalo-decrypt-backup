#!/usr/bin/env python3
"""E2E test: fake Zalo API server (HTTPS) + proxy MITM + auto giải backup."""
import base64, json, ssl, subprocess, sys, tarfile, tempfile, threading, time, io, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zalo_key_capture as ZC
import zalo_decrypt as ZD

PORT_API, PORT_PROXY = 9443, 9876
DKEY = "9876543210987"

# --- 1. Tạo payload API giả (AES mã hóa bằng enk từ zcid/zcid_ext) ---
ZCID, ZCID_EXT = "AABBCCDDEEFF001122334455", "864213"
enk = ZD.derive_login_enk(ZCID, ZCID_EXT).encode()
inner = {"error": 0, "message": "OK", "data": {"dkey": DKEY, "user": {"name": "test"}}}
enc = ZD._run_openssl_aes_cbc("encrypt", enk, bytes(16), data=json.dumps(inner).encode())
B64 = base64.b64encode(enc).decode()

class FakeAPI(BaseHTTPRequestHandler):
    def do_GET(self):
        if "/api/login/getLoginInfo" in self.path:
            body = json.dumps({"error_code": 0, "data": {"data": B64}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)
    def log_message(self, *a): pass

# --- 2. Tạo file backup .zl.zip giả (TAR -> AES-256-CBC V2) ---
tmp = Path(tempfile.mkdtemp(prefix="e2e_"))
src = tmp / "fake_db.zdb"; src.write_text('{"msg":"hello from backup"}\n')
tar_p = tmp / "t.tar"
with tarfile.open(tar_p, "w") as tf: tf.add(src, arcname="fake_db.zdb")
bk = tmp / "backup_test.zl.zip"
key, iv = ZD.derive_backup_v2_key_iv(DKEY)
ZD._run_openssl_aes_cbc("encrypt", key, iv, in_path=tar_p, out_path=bk)

# --- 3. Chạy fake API (HTTPS thật) + proxy ---
api = HTTPServer(("127.0.0.1", PORT_API), FakeAPI)
# Bọc socket của fake API bằng TLS (dùng cert tự ký cho 127.0.0.1)
srv_cf = ZC.CertFactory()
srv_cert, srv_key = srv_cf.leaf("127.0.0.1")
srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
srv_ctx.load_cert_chain(str(srv_cert), str(srv_key))
api.socket = srv_ctx.wrap_socket(api.socket, server_side=True)
threading.Thread(target=api.serve_forever, daemon=True).start()

ZC.ZaloProxyHandler.certs = ZC.CertFactory()
ZC.QuietServer.allow_reuse_address = True
proxy = ZC.QuietServer(("127.0.0.1", PORT_PROXY), ZC.ZaloProxyHandler)
threading.Thread(target=proxy.serve_forever, daemon=True).start()
time.sleep(0.5)

# --- 4. Gọi API qua proxy (fake API dùng cert tự ký nên cần BYPASS VERIFY) ---
# Ta sửa logic forward của handler để không verify certUpstream trong test này:
import socket as _s
orig_wrap = ssl.SSLContext.wrap_socket
def _lenient(ctx, sock, **kw):
    if kw.get("server_side"): return orig_wrap(ctx, sock, **kw)
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    return orig_wrap(ctx, sock, **kw)
ssl.SSLContext.wrap_socket = _lenient

import urllib.request
proxy_h = {"https": f"http://127.0.0.1:{PORT_PROXY}"}
op = urllib.request.build_opener(urllib.request.ProxyHandler(proxy_h))
# urllib cần lách verify: dùng HTTPSConnection qua proxy CONNECT thủ công
import http.client
print("[E2E] tạo conn qua proxy...", flush=True)
conn = http.client.HTTPSConnection("127.0.0.1", PORT_PROXY)
conn.set_tunnel(f"127.0.0.1:{PORT_API}")
conn.request("GET", "/api/login/getLoginInfo?zcid=%s&zcid_ext=%s" % (ZCID, ZCID_EXT))
print("[E2E] đã gửi request, chờ response...", flush=True)
resp = conn.getresponse()
raw_resp = resp.read()
print("[E2E] Response status:", resp.status, "| len:", len(raw_resp), flush=True)

# --- 5. Kiểm tra bắt được dkey ---
time.sleep(0.5)
with ZC.LOCK:
    got = ZC.CAPTURED.get("dkey")
print("[E2E] dkey bắt được:", got)

# --- 6. Kiểm tra giải backup ---
out = tmp / "extracted"
res = ZD.decrypt_backup_file(bk, got or DKEY, out)
print("[E2E] Backup result:", json.dumps(res, ensure_ascii=False))
content = (out / "fake_db.zdb").read_text()
print("[E2E] Nội dung file sau giải:", content.strip())

ok = got == DKEY and "hello from backup" in content
print("\n[E2E]", "PASS ✅" if ok else "FAIL ❌")
ssl.SSLContext.wrap_socket = orig_wrap
sys.exit(0 if ok else 1)