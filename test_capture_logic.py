#!/usr/bin/env python3
"""Tự kiểm tra cert factory + logic giải mã dkey trong zalo_key_capture.py"""
import base64, json, sys, urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zalo_key_capture as ZC
import zalo_decrypt as ZD

# 1. Test Cert
print("[1] Test CertFactory (Sinh CA + Leaf)...")
cf = ZC.CertFactory()
c_dns, k_dns = cf.leaf("api.zalo.me")
c_ip, k_ip = cf.leaf("103.130.234.1")  # IP giả lập
print(f"    - DNS Cert OK: {c_dns.exists()}")
print(f"    - IP  Cert OK: {c_ip.exists()}")

# 2. Test giải mã dkey
print("[2] Test giải mã Payload API...")
zcid = "aabbccddeeff00112233445566778899"
zcid_ext = "123456789"
enk = ZD.derive_login_enk(zcid, zcid_ext).encode()

# Tạo JSON có chứa dkey
payload = {"code": 200, "data": {"user_info": {"dkey": "1234567890123"}}}
b64 = base64.b64encode(
    ZD._run_openssl_aes_cbc("encrypt", enk, bytes(16), data=json.dumps(payload).encode())
).decode()

# Giả lập response
mock_resp = json.dumps({"data": {"data": b64}}).encode()
mock_path = f"/api/login/getLoginInfo?zcid={zcid}&zcid_ext={zcid_ext}"

dkey = ZC.try_extract_dkey("api.zalo.me", mock_path, mock_resp)
print(f"    - Kết quả trích xuất: {dkey}")

if dkey == "1234567890123":
    print("\n[SUCCESS] Tất cả logic hoạt động chính xác!")
    sys.exit(0)
else:
    print("\n[FAIL] Không trích xuất đúng dkey.")
    sys.exit(1)