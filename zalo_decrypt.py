#!/usr/bin/env python3
"""
Bộ công cụ & tham chiếu logic giải mã định dạng dữ liệu của Zalo Desktop / Web.
Không phụ thuộc thư viện ngoài (chỉ dùng Python 3 stdlib + `openssl` có sẵn trên macOS/Linux).

Bao gồm 4 thuật toán đối chiếu từ mã nguồn Zalo PC (app.asar) và zca-js:
  1. backup     : Giải mã file sao lưu `.zl.zip` (V2) và `.zip` (V1) thành TAR và giải nén.
  2. zb         : Giải mã file database backup bản cũ `.zb` (V0 - XOR theo từng dòng) hoặc đọc `.zdb` (V4 - NDJSON thuần).
  3. login-resp : Giải mã `data` / `params` / `zcid` của API `/api/login/getLoginInfo`.
  4. api-data   : Giải mã payload API sau đăng nhập bằng `zpw_enk` (Base64 AES-CBC, IV = 0).

Lưu ý: Công cụ yêu cầu người dùng tự truyền khóa hợp lệ (`--key` / `--dkey` / `--zcid` + `--zcid-ext`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
from pathlib import Path
from typing import Iterable, Tuple

ZCID_STATIC_KEY = b"3FC4F0D2AB50057BCE0D90D9187A22B1"
ZERO_IV_HEX = "00" * 16


# =============================================================================
# 1. Logic mã hóa / giải mã file backup Zalo PC (.zl.zip V2 & .zip V1)
#    Nguồn đối chiếu: main-dist/compact-app-preload.js -> class z
# =============================================================================

def derive_backup_v2_key_iv(dkey: str) -> Tuple[bytes, bytes]:
    """
    Zalo Backup V2 (.zl.zip):
      key = SHA256(utf8(dkey))                     -> 32 bytes (AES-256)
      iv  = utf8("zie" + dkey[:13])                -> 16 bytes
    """
    if len(dkey) < 13:
        raise ValueError(f"dkey phải dài ít nhất 13 ký tự để tạo IV V2 (nhận {len(dkey)} ký tự)")
    key = hashlib.sha256(dkey.encode("utf-8")).digest()
    iv = ("zie" + dkey[:13]).encode("utf-8")
    if len(iv) != 16:
        raise ValueError(f"IV V2 phải đúng 16 bytes UTF-8 (nhận {len(iv)} bytes)")
    return key, iv


def evp_bytes_to_key_md5(data: bytes, key_len: int = 32, iv_len: int = 16) -> Tuple[bytes, bytes]:
    """
    OpenSSL EVP_BytesToKey không salt dùng MD5 lặp (khớp z.evpBytesToKey).
    """
    derived = bytearray()
    prev = b""
    while len(derived) < key_len + iv_len:
        prev = hashlib.md5(prev + data).digest()
        derived.extend(prev)
    return bytes(derived[:key_len]), bytes(derived[key_len : key_len + iv_len])


def derive_backup_v1_key_iv(dkey: str) -> Tuple[bytes, bytes]:
    """
    Zalo Backup V1 (.zip):
      seed    = SHA256(utf8(dkey))                 -> 32 bytes
      key, iv = EVP_BytesToKey_MD5(seed, 32, 16)   -> 32 bytes key, 16 bytes IV
    """
    seed = hashlib.sha256(dkey.encode("utf-8")).digest()
    return evp_bytes_to_key_md5(seed, 32, 16)


def _run_openssl_aes_cbc(
    mode: str,
    key: bytes,
    iv: bytes,
    *,
    in_path: Path | None = None,
    out_path: Path | None = None,
    data: bytes | None = None,
) -> bytes:
    cipher = {16: "-aes-128-cbc", 24: "-aes-192-cbc", 32: "-aes-256-cbc"}.get(len(key))
    if not cipher:
        raise ValueError(f"Độ dài khóa AES không hợp lệ: {len(key)} bytes")
    if len(iv) != 16:
        raise ValueError(f"Độ dài IV AES-CBC phải là 16 bytes (nhận {len(iv)} bytes)")

    cmd = ["openssl", "enc", "-d" if mode == "decrypt" else "-e", cipher, "-K", key.hex(), "-iv", iv.hex()]
    if in_path is not None:
        cmd.extend(["-in", str(in_path)])
    if out_path is not None:
        cmd.extend(["-out", str(out_path)])

    proc = subprocess.run(cmd, input=data, capture_output=True)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"OpenSSL AES-CBC {mode} thất bại (có thể sai khóa/version): {err}")
    return proc.stdout


def _safe_extract_tar(tar_path: Path, out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir.resolve()
    count = 0
    with tarfile.open(tar_path, "r:*") as tf:
        members = tf.getmembers()
        for member in members:
            target = (base / member.name).resolve()
            if base != target and base not in target.parents:
                raise RuntimeError(f"Phát hiện đường dẫn không an toàn trong TAR: {member.name}")
            if member.issym() or member.islnk():
                link_target = (target.parent / member.linkname).resolve()
                if base != link_target and base not in link_target.parents:
                    raise RuntimeError(f"Phát hiện symlink thoát thư mục đích: {member.name} -> {member.linkname}")
        tf.extractall(path=base, members=members)
        count = sum(1 for m in members if m.isfile())
    return count


def decrypt_backup_file(
    input_path: Path,
    dkey: str,
    out_dir: Path,
    version: str = "auto",
    keep_tar: bool = False,
) -> dict:
    """
    Giải mã file backup Zalo PC (.zl.zip hoặc .zip) theo dạng stream (ít tốn RAM) và bung TAR.
    """
    if not input_path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file: {input_path}")

    resolved_ver = version
    if resolved_ver == "auto":
        resolved_ver = "v2" if input_path.name.endswith(".zl.zip") else "v1"

    if resolved_ver == "v2":
        key, iv = derive_backup_v2_key_iv(dkey)
    elif resolved_ver == "v1":
        key, iv = derive_backup_v1_key_iv(dkey)
    else:
        raise ValueError(f"Version không hợp lệ: {version} (chỉ nhận auto, v1, v2)")

    out_dir.mkdir(parents=True, exist_ok=True)
    if keep_tar:
        tar_path = out_dir.with_suffix(".tar")
    else:
        fd, tmp_name = tempfile.mkstemp(prefix="zalo_backup_", suffix=".tar", dir=str(out_dir.parent))
        os.close(fd)
        tar_path = Path(tmp_name)

    try:
        _run_openssl_aes_cbc("decrypt", key, iv, in_path=input_path, out_path=tar_path)
        with tar_path.open("rb") as tf:
            header = tf.read(512)
        if len(header) < 263 or header[257:262] != b"ustar":
            raise RuntimeError(
                "Giải mã AES xong nhưng không thấy chữ ký TAR (`ustar`) — nhiều khả năng sai dkey hoặc sai version."
            )
        extracted_files = _safe_extract_tar(tar_path, out_dir)
        return {
            "version": resolved_ver,
            "tar_size": tar_path.stat().st_size,
            "tar_path": str(tar_path) if keep_tar else None,
            "out_dir": str(out_dir),
            "extracted_files": extracted_files,
        }
    finally:
        if not keep_tar and tar_path.exists():
            tar_path.unlink()


# =============================================================================
# 2. Logic giải mã dòng dữ liệu database backup bản cũ .zb (V0) và đọc .zdb (V4)
#    Nguồn đối chiếu: pc-dist/compact-app-pc.*.js -> module GbHB & AY7h.decryptV2
# =============================================================================

def xor_cipher_line(text: str, dkey: str) -> str:
    """
    Khớp GbHB.decrypt(line, uin, false):
    XOR lặp từng ký tự (UTF-16 code unit) của `text` với `dkey`.
    """
    if not dkey:
        raise ValueError("Thiếu dkey để giải mã file .zb")
    key_codes = [ord(c) for c in dkey]
    klen = len(key_codes)
    return "".join(chr(ord(ch) ^ key_codes[i % klen]) for i, ch in enumerate(text))


def decode_backup_db_lines(db_path: Path, dkey: str | None = None) -> Iterable[dict]:
    """
    Đọc từng bản ghi JSON trong file `<uid>_z*.zdb` (V4: NDJSON thuần)
    hoặc `<uid>_z*.zb` (V0: mỗi dòng bị XOR bằng dkey).

    Lưu ý: Dùng `newline="\\n"` (khớp `.split("\\n")` của Node.js trong Zalo) để không
    cắt nhầm byte `\\r` (0x0D) sinh ra sau phép XOR trong file `.zb`.
    """
    is_legacy_zb = db_path.suffix.lower() == ".zb"
    with db_path.open("r", encoding="utf-8", newline="\n") as f:
        for raw_line in f:
            line = raw_line[:-1] if raw_line.endswith("\n") else raw_line
            if not is_legacy_zb:
                line = line.rstrip("\r")
            if not line:
                continue
            plain = xor_cipher_line(line, dkey or "") if is_legacy_zb else line
            yield json.loads(plain)


# =============================================================================
# 3. Logic giải mã API `/api/login/getLoginInfo` (ParamsEncryptor + decryptResp)
#    Nguồn đối chiếu: zca-js/src/utils.ts -> ParamsEncryptor & decryptResp
# =============================================================================

def derive_login_enk(zcid: str, zcid_ext: str) -> str:
    """
    Tạo khóa 32 ký tự `enk` từ `zcid` và `zcid_ext`:
      n   = MD5(zcid_ext).upper()
      enk = even(n)[:8] + even(zcid)[:12] + reversed(odd(zcid))[:12]
    """
    n = hashlib.md5(zcid_ext.encode("utf-8")).hexdigest().upper()
    n_even = [ch for i, ch in enumerate(n) if i % 2 == 0]
    z_even = [ch for i, ch in enumerate(zcid) if i % 2 == 0]
    z_odd = [ch for i, ch in enumerate(zcid) if i % 2 == 1]
    enk = "".join(n_even[:8]) + "".join(z_even[:12]) + "".join(list(reversed(z_odd))[:12])
    if len(enk) != 32:
        raise ValueError(f"Không tạo đủ khóa enk 32 bytes (nhận {len(enk)} bytes) — kiểm tra lại zcid/zcid_ext")
    return enk


def decrypt_zcid(zcid_hex: str) -> str:
    """Giải mã tham số `zcid` (hex) về chuỗi `<type>,<imei>,<firstLaunchTime>`."""
    raw = bytes.fromhex(zcid_hex.strip())
    plain = _run_openssl_aes_cbc("decrypt", ZCID_STATIC_KEY, bytes(16), data=raw)
    return plain.decode("utf-8")


def decrypt_login_payload(zcid: str, zcid_ext: str, b64_payload: str) -> str:
    """Giải mã trường `data` (response) hoặc `params` (request) của `/api/login/getLoginInfo`."""
    enk = derive_login_enk(zcid.strip(), zcid_ext.strip())
    raw = base64.b64decode(urllib.parse.unquote(b64_payload.strip()))
    plain = _run_openssl_aes_cbc("decrypt", enk.encode("utf-8"), bytes(16), data=raw)
    return plain.decode("utf-8")


# =============================================================================
# 4. Logic giải mã payload các API sau đăng nhập (dùng zpw_enk)
#    Nguồn đối chiếu: zca-js/src/utils.ts -> decodeAES
# =============================================================================

def decrypt_session_api_data(zpw_enk_b64: str, b64_payload: str) -> str:
    """Giải mã payload AES-CBC (IV = 0) với khóa Base64 `zpw_enk`."""
    key = base64.b64decode(zpw_enk_b64.strip())
    raw = base64.b64decode(urllib.parse.unquote(b64_payload.strip()))
    plain = _run_openssl_aes_cbc("decrypt", key, bytes(16), data=raw)
    return plain.decode("utf-8")


# =============================================================================
# CLI
# =============================================================================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Giải mã file backup Zalo (.zl.zip / .zip), file .zb/.zdb và payload API Zalo."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bu = sub.add_parser("backup", help="Giải mã & giải nén file backup Zalo (.zl.zip hoặc .zip)")
    p_bu.add_argument("input", type=Path, help="Đường dẫn tới file backup_zalo_*.zl.zip hoặc .zip")
    p_bu.add_argument("--key", "--dkey", dest="dkey", required=True, help="Chuỗi dkey (UIN) của tài khoản tạo backup")
    p_bu.add_argument("-o", "--out", type=Path, default=None, help="Thư mục giải nén đầu ra")
    p_bu.add_argument("--version", choices=["auto", "v1", "v2"], default="auto", help="Phiên bản mã hóa (mặc định: auto)")
    p_bu.add_argument("--keep-tar", action="store_true", help="Giữ lại file .tar sau khi giải nén")

    p_zb = sub.add_parser("zb", help="Đọc / giải mã file database backup .zb (V0) hoặc .zdb (V4) ra JSON")
    p_zb.add_argument("input", type=Path, help="Đường dẫn file .zb hoặc .zdb")
    p_zb.add_argument("--key", "--dkey", dest="dkey", default=None, help="Chuỗi dkey (chỉ bắt buộc với file .zb bản cũ)")
    p_zb.add_argument("-o", "--out", type=Path, default=None, help="Lưu mảng JSON ra file (mặc định in ra stdout)")

    p_lg = sub.add_parser("login-resp", help="Giải mã response `data` hoặc request `params` của /api/login/getLoginInfo")
    p_lg.add_argument("--zcid", required=True, help="Tham số zcid trên URL request")
    p_lg.add_argument("--zcid-ext", required=True, help="Tham số zcid_ext trên URL request")
    p_lg.add_argument("--data", default=None, help="Chuỗi Base64 (trường data hoặc params); bỏ trống để đọc từ stdin")
    p_lg.add_argument("--show-zcid", action="store_true", help="Giải mã và in luôn nội dung bên trong zcid")

    p_api = sub.add_parser("api-data", help="Giải mã payload API sau đăng nhập bằng zpw_enk")
    p_api.add_argument("--zpw-enk", required=True, help="Khóa phiên zpw_enk (Base64)")
    p_api.add_argument("--data", default=None, help="Chuỗi Base64 cần giải mã; bỏ trống để đọc từ stdin")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "backup":
        out_dir = args.out or args.input.parent / (args.input.name.replace(".zl.zip", "").replace(".zip", "") + "_extracted")
        res = decrypt_backup_file(args.input, args.dkey, out_dir, version=args.version, keep_tar=args.keep_tar)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "zb":
        records = list(decode_backup_db_lines(args.input, dkey=args.dkey))
        text = json.dumps(records, indent=2, ensure_ascii=False)
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"Đã ghi {len(records)} bản ghi vào {args.out}")
        else:
            print(text)
        return 0

    if args.cmd == "login-resp":
        if args.show_zcid:
            print("zcid decoded:", decrypt_zcid(args.zcid))
        payload = args.data if args.data is not None else sys.stdin.read().strip()
        if payload.startswith("{"):
            # Cho phép dán nguyên JSON { error_code, data: "..." }
            payload = json.loads(payload)["data"]
        plain = decrypt_login_payload(args.zcid, args.zcid_ext, payload)
        try:
            print(json.dumps(json.loads(plain), indent=2, ensure_ascii=False))
        except json.JSONDecodeError:
            print(plain)
        return 0

    if args.cmd == "api-data":
        payload = args.data if args.data is not None else sys.stdin.read().strip()
        if payload.startswith("{"):
            payload = json.loads(payload)["data"]
        plain = decrypt_session_api_data(args.zpw_enk, payload)
        try:
            print(json.dumps(json.loads(plain), indent=2, ensure_ascii=False))
        except json.JSONDecodeError:
            print(plain)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
