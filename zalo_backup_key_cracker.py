#!/usr/bin/env python3
"""
Zalo Backup Key Cracker
=======================
Chạy lên là tự động tìm `dkey` (UIN) để giải mã file backup Zalo (.zl.zip V2 / .zip V1).

Chiến lược bắt key (theo thứ tự ưu tiên):
  1. Quét localStorage (leveldb) của Zalo PC tìm các số UIN ứng viên.
  2. Quét các DB SQLite (Storage/Trust/SecureLocalstorage) + database theo thư mục
     tài khoản, gom mọi số 13..20 chữ số làm ứng viên, chấm điểm theo tần suất xuất
     hiện đa nguồn (UIN của mình thường lặp lại nhiều nơi, id bạn bè thì không).
  3. Nhận UIN truyền tay qua --dkey hoặc tương tác (paste khi chạy).

Mỗi ứng viên được thử giải mã AES-CBC theo đúng logic Zalo:
  V2 (.zl.zip): key = SHA256(dkey),               iv = "zie" + dkey[:13]
  V1 (.zip):    key, iv = EVP_BytesToKey_MD5(SHA256(dkey), 32, 16)
Giải mã xong kiểm tra chữ ký TAR `ustar` ở offset 257 -> đúng là key thật.

Cách chạy:
  python3 zalo_backup_key_cracker.py backup_zalo_25_12_2026.zl.zip
  python3 zalo_backup_key_cracker.py backup.zl.zip --dkey 1234567890123
  python3 zalo_backup_key_cracker.py backup.zl.zip --scan-only   # chỉ liệt kê ứng viên
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path
from typing import Iterable, Iterator

NUM_RE = re.compile(rb"[0-9]{13,20}")

# ---------------------------------------------------------------------------
# Định vị dữ liệu Zalo PC theo hệ điều hành
# ---------------------------------------------------------------------------

def zalo_data_dirs() -> list[Path]:
    home = Path.home()
    candidates = [
        home / "Library/Application Support/ZaloData",  # macOS
        home / "AppData/Roaming/ZaloData",               # Windows
        home / ".config/ZaloData",                       # Linux
    ]
    return [d for d in candidates if d.is_dir()]


def iter_local_files(root: Path) -> Iterator[Path]:
    """Trả về các file dữ liệu đáng quét (leveldb, sqlite, json, log)."""
    for sub in ("Local Storage", "Partitions", "Database", "Local State"):
        base = root / sub
        if not base.is_dir():
            continue
        for dirpath, _dirnames, filenames in os.walk(base):
            p = Path(dirpath)
            # Bỏ qua cache nặng ký không chứa account info
            if any(x in dirpath for x in ("Cache", "blob_storage", "Code Cache", "GPUCache")):
                continue
            for fn in filenames:
                if fn.endswith((".ldb", ".log", ".db", ".json", ".sqlite")):
                    yield Path(dirpath) / fn


# ---------------------------------------------------------------------------
# Trích số từ từng loại file
# ---------------------------------------------------------------------------

def nums_from_blob(blob: bytes) -> set[str]:
    return {m.group(0).decode() for m in NUM_RE.finditer(blob)}


def nums_from_sqlite(path: Path) -> set[str]:
    """Copy sang tmp rồi đọc (DB có thể đang bị app khóa)."""
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        shutil.copyfile(path, tmp)
        uri = f"file:{tmp}?mode=ro"
        con = sqlite3.connect(uri, uri=True)
        out: set[str] = set()
        try:
            tables = [r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            for t in tables:
                try:
                    cur = con.execute(f'SELECT * FROM "{t}"')
                    cols = [d[0] for d in cur.description]
                    for row in cur:
                        for v in row:
                            if isinstance(v, bytes):
                                out |= nums_from_blob(v)
                            elif isinstance(v, str):
                                out |= nums_from_blob(v.encode("utf-8", "ignore"))
                except sqlite3.Error:
                    continue
        finally:
            con.close()
        return out
    except (sqlite3.Error, OSError):
        return nums_from_blob(path.read_bytes())
    finally:
        if tmp:
            Path(tmp).unlink(missing_ok=True)


def collect_candidates(root: Path) -> Counter:
    """Đếm tần suất mỗi số xuất hiện ở bao nhiêu nguồn khác nhau."""
    counter: Counter = Counter()
    for f in iter_local_files(root):
        try:
            if f.suffix == ".db":
                nums = nums_from_sqlite(f)
            else:
                nums = nums_from_blob(f.read_bytes())
        except OSError:
            continue
        for n in nums:
            counter[n] += 1
    return counter


def name_hints(root: Path) -> list[str]:
    """Số xuất hiện ngay trong tên file/thư mục (vd thư mục database/<uid>)."""
    hints = set()
    for dirpath, _dirnames, filenames in os.walk(root):
        for token in Path(dirpath).name.replace("/", ".").replace("_", ".").split("."):
            if token.isdigit() and 13 <= len(token) <= 20:
                hints.add(token)
        for fn in filenames:
            for token in fn.replace("_", ".").split("."):
                if token.isdigit() and 13 <= len(token) <= 20:
                    hints.add(token)
    return sorted(hints)


# ---------------------------------------------------------------------------
# Giải mã & kiểm tra key (khớp logic Zalo PC/Web)
# ---------------------------------------------------------------------------

def derive_v2(dkey: str) -> tuple[bytes, bytes]:
    if len(dkey) < 13:
        raise ValueError("dkey < 13 ký tự")
    return hashlib.sha256(dkey.encode()).digest(), ("zie" + dkey[:13]).encode()


def evp_bytes_to_key(data: bytes, key_len: int = 32, iv_len: int = 16) -> tuple[bytes, bytes]:
    derived, prev = bytearray(), b""
    while len(derived) < key_len + iv_len:
        prev = hashlib.md5(prev + data).digest()
        derived.extend(prev)
    return bytes(derived[:key_len]), bytes(derived[key_len:key_len + iv_len])


def derive_v1(dkey: str) -> tuple[bytes, bytes]:
    seed = hashlib.sha256(dkey.encode()).digest()
    return evp_bytes_to_key(seed, 32, 16)


def try_key(input_path: Path, dkey: str, version: str, keep_path: Path | None) -> Path | None:
    """Trả về đường dẫn TAR giải mã đúng, hoặc None nếu key sai."""
    try:
        key, iv = derive_v2(dkey) if version == "v2" else derive_v1(dkey)
    except ValueError:
        return None
    out = keep_path or Path(tempfile.mkstemp(suffix=".tar")[1])
    cmd = ["openssl", "enc", "-d",
           {16: "-aes-128-cbc", 24: "-aes-192-cbc", 32: "-aes-256-cbc"}[len(key)],
           "-K", key.hex(), "-iv", iv.hex(),
           "-in", str(input_path), "-out", str(out)]
    proc = subprocess.run(cmd, capture_output=True)
    if proc.returncode != 0:
        out.unlink(missing_ok=True)
        return None
    try:
        with out.open("rb") as f:
            header = f.read(512)
        if len(header) >= 263 and header[257:262] == b"ustar":
            return out
    finally:
        if keep_path is None:
            out.unlink(missing_ok=True)
    out.unlink(missing_ok=True)
    return None


def crack(input_path: Path, version: str, extra_keys: Iterable[str] = ()) -> tuple[str | None, Path | None]:
    root_dirs = zalo_data_dirs()
    print(f"[*] Quét ứng viên UIN từ: {', '.join(str(d) for d in root_dirs) or '(không tìm thấy ZaloData)'}")

    candidates: list[str] = list(extra_keys)
    for root in root_dirs:
        candidates += name_hints(root)
        counter = collect_candidates(root)
        # Ưu tiên số xuất hiện ở nhiều nguồn (UIN của chính mình), rồi mới đến số hiếm
        ranked = [n for n, _ in counter.most_common()]
        candidates += ranked
    # Khử trùng, giữ thứ tự ưu tiên
    seen, ordered = set(), []
    for c in candidates:
        if c and c not in seen:
            seen.add(c)
            ordered.append(c)

    print(f"[*] Tổng ứng viên: {len(ordered)} — đang thử từng key...")
    tar_out = input_path.with_suffix(".tar")
    for i, key in enumerate(ordered, 1):
        if i % 25 == 0 or i == len(ordered):
            print(f"    thử {i}/{len(ordered)}...")
        tar = try_key(input_path, key, version, keep_path=tar_out if version == "v2" else None)
        if tar is not None:
            return key, tar
    return None, None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Tự động bắt dkey (UIN) và giải mã file backup Zalo.")
    ap.add_argument("input", type=Path, help="File backup (.zl.zip hoặc .zip)")
    ap.add_argument("--dkey", action="append", default=[], help="Ép thêm UIN thủ công (có thể lặp lại)")
    ap.add_argument("--version", choices=["auto", "v1", "v2"], default="auto")
    ap.add_argument("--scan-only", action="store_true", help="Chỉ liệt kê ứng viên, không giải mã")
    ap.add_argument("--keep-tar", action="store_true", help="Giữ lại file .tar sau khi giải mã")
    ap.add_argument("-o", "--out", type=Path, default=None, help="Thư mục bung TAR (mặc định: <input>_extracted)")
    args = ap.parse_args()

    if not args.input.is_file():
        print(f"[!] Không thấy file: {args.input}")
        return 1

    version = args.version
    if version == "auto":
        version = "v2" if args.input.name.endswith(".zl.zip") else "v1"
    print(f"[*] Chế độ: {version.upper()} (đuôi file: {args.input.name})")

    if args.scan_only:
        for root in zalo_data_dirs():
            print(f"== {root}")
            for n in name_hints(root):
                print(f"  [tên file/thư mục] {n}")
            for n, c in collect_candidates(root).most_common(50):
                print(f"  [x{c}] {n}")
        return 0

    key, tar = crack(args.input, version, extra_keys=args.dkey)
    if key is None:
        print("[!] Không tìm thấy key trong dữ liệu cục bộ.")
        print("    => Bắt UIN từ request: mở Zalo PC > Inspect Element > tab Network,")
        print("       tìm request getLoginInfo (hoặc bất kỳ request /api/...), lấy UIN,")
        print("       rồi chạy lại với:  --dkey <UIN>")
        return 2

    print(f"[+] FOUND KEY (dkey/UIN): {key}")

    # Giải mã lần cuối ra file tar cố định rồi bung
    final_tar = args.input.with_suffix(".tar")
    k, iv = derive_v2(key) if version == "v2" else derive_v1(key)
    subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-K", k.hex(), "-iv", iv.hex(),
                    "-in", str(args.input), "-out", str(final_tar)], check=True)

    out_dir = args.out or args.input.parent / (args.input.name.replace(".zl.zip", "").replace(".zip", "") + "_extracted")
    with tarfile.open(final_tar, "r:*") as tf:
        tf.extractall(path=str(out_dir), filter="data")
    n_files = sum(1 for m in tarfile.open(final_tar).getmembers() if m.isfile())
    print(f"[+] Đã bung {n_files} file vào: {out_dir}")
    if not args.keep_tar:
        final_tar.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())