#!/usr/bin/env python3
"""Debug: raw client qua proxy, in từng bước để thấy chính xác byte nhận được."""
import json, socket, ssl, sys, threading, base64, time
import time as _time
from pathlib import Path
_p = print
def print(*a, **k):
    _p(f'[{_time.time():.2f}]', *a, **k)
sys.path.insert(0, str(Path(__file__).resolve().parent))
import zalo_key_capture as ZC
import zalo_decrypt as ZD
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT_API, PORT_PROXY = 9444, 9877
ZCID, ZCID_EXT = "AABBCCDDEEFF001122334455", "864213"
enk = ZD.derive_login_enk(ZCID, ZCID_EXT).encode()
inner = {"error": 0, "data": {"dkey": "12345"}}
enc = ZD._run_openssl_aes_cbc("encrypt", enk, bytes(16), data=json.dumps(inner).encode())
B64 = base64.b64encode(enc).decode()

class FakeAPI(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = json.dumps({"error_code": 0, "data": {"data": B64}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

api = HTTPServer(("127.0.0.1", PORT_API), FakeAPI)
cf = ZC.CertFactory()
sc, sk = cf.leaf("127.0.0.1")
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sctx.load_cert_chain(str(sc), str(sk))
api.socket = sctx.wrap_socket(api.socket, server_side=True)
threading.Thread(target=api.serve_forever, daemon=True).start()

ZC.ZaloProxyHandler.certs = ZC.CertFactory()
proxy = ZC.QuietServer(("127.0.0.1", PORT_PROXY), ZC.ZaloProxyHandler)
threading.Thread(target=proxy.serve_forever, daemon=True).start()
time.sleep(0.5)

# Relax verify cho client phía test + cho proxy forward (giống test_e2e)
import http.client
_orig_wrap = ssl.SSLContext.wrap_socket
def _lenient(ctx, sock, **kw):
    if kw.get("server_side"):
        return _orig_wrap(ctx, sock, **kw)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return _orig_wrap(ctx, sock, **kw)
ssl.SSLContext.wrap_socket = _lenient
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
conn = http.client.HTTPSConnection("127.0.0.1", PORT_PROXY, context=ctx)
conn.set_tunnel("127.0.0.1", PORT_API)
conn.connect()
print("[dbg] tunnel + TLS client ok, sock =", type(conn.sock))
conn.sock.settimeout(5)
conn.request("GET", f"/api/login/getLoginInfo?zcid={ZCID}&zcid_ext={ZCID_EXT}")
print("[dbg] request sent, getresponse...", flush=True)
try:
    resp = conn.getresponse()
    print("[dbg] status:", resp.status, "body:", resp.read()[:120])
except Exception as e:
    print("[dbg] getresponse error:", type(e).__name__, e)
    import select
    r, _, _ = select.select([conn.sock], [], [], 2)
    print("[dbg] readable?", bool(r))
    conn.sock.settimeout(2)
    try:
        data = conn.sock.recv(4096)
        print("[dbg] RAW AFTER TIMEOUT:", data[:300])
    except Exception as e2:
        print("[dbg] raw recv after timeout:", type(e2).__name__, e2)
print("[E2E-DBG] done")
sys.stdout.flush()