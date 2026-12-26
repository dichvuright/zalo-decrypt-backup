#!/usr/bin/env python3
"""Client thuần raw socket: tunnel + TLS + request thủ công, recv thô."""
import json, socket, ssl, sys, threading, base64, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import zalo_key_capture as ZC
import zalo_decrypt as ZD
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT_API, PORT_PROXY = 9445, 9878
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

# patch lenient cho proxy forward lên upstream tự ký
_orig_wrap = ssl.SSLContext.wrap_socket
def _lenient(ctx, sock, **kw):
    if kw.get("server_side"):
        return _orig_wrap(ctx, sock, **kw)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return _orig_wrap(ctx, sock, **kw)
ssl.SSLContext.wrap_socket = _lenient

ZC.ZaloProxyHandler.certs = ZC.CertFactory()
proxy = ZC.QuietServer(("127.0.0.1", PORT_PROXY), ZC.ZaloProxyHandler)
threading.Thread(target=proxy.serve_forever, daemon=True).start()
time.sleep(0.5)

s = socket.create_connection(("127.0.0.1", PORT_PROXY), timeout=10)
s.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (PORT_API, PORT_API))
buf = b""
while b"\r\n\r\n" not in buf:
    buf += s.recv(4096)
print("[raw] tunnel resp:", buf.splitlines()[0])

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(s, server_hostname="127.0.0.1")
print("[raw] TLS handshake ok")

req = (f"GET /api/login/getLoginInfo?zcid={ZCID}&zcid_ext={ZCID_EXT} HTTP/1.1\r\n"
       f"Host: 127.0.0.1:{PORT_API}\r\nConnection: close\r\n\r\n").encode()
t.sendall(req)
print("[raw] request sent", flush=True)
t.settimeout(5)
data = b""
try:
    while True:
        chunk = t.recv(4096)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    print("[raw] recv timeout, got", len(data), "bytes")
print("[raw] RECEIVED:", data[:400])
sys.stdout.flush()