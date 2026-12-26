#!/usr/bin/env python3
"""
Zalo Scanner & Orchestrator (Python 3 stdlib only).

Cung cấp các lệnh cho Electron IPC backend:
  - scan    : Quét app Zalo đã cài, tiến trình đang chạy, UID/displayName theo dataDir -> JSON.
  - capture : Đóng đúng instance Zalo mục tiêu, chạy proxy MITM (reusing zalo_key_capture.py),
              mở lại đúng appPath qua proxy, hỗ trợ hủy sạch và khôi phục chế độ thường -> JSONL.
  - inspect : Kiểm tra đường dẫn file backup thủ công -> JSON.
  - decrypt : Xác thực đầu vào và gọi zalo_decrypt.py giải mã backup (v1/v2/auto) -> JSON.
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

HERE = Path(__file__).resolve().parent
DEFAULT_ZALO_DATA_DIR = Path.home() / "Library" / "Application Support" / "ZaloData"
HELPER_EXE_NAMES = {"zalohelper", "zalocap", "zalocall", "zalo helper", "zalo helper (renderer)"}


# ---------------------------------------------------------------------------
# Helpers chung
# ---------------------------------------------------------------------------

def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def norm_path_str(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    expanded = os.path.expanduser(raw.strip())
    try:
        return str(Path(expanded).resolve())
    except OSError:
        return os.path.abspath(expanded)


def make_error(code: str, message: str, detail: Optional[str] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if detail:
        err["detail"] = detail
    return err


def make_account_id(app_path: str, user_data_dir_arg: Optional[str], data_dir: str, uid: Optional[str]) -> str:
    app_slug = re.sub(r"[^a-z0-9]+", "-", Path(app_path).stem.lower()).strip("-") or "zalo"
    uid_part = uid if uid else "guest"
    digest_src = f"{norm_path_str(app_path) or app_path}|{norm_path_str(user_data_dir_arg) or ''}|{norm_path_str(data_dir) or data_dir}|{uid or ''}"
    short_hash = hashlib.sha1(digest_src.encode("utf-8")).hexdigest()[:8]
    return f"{app_slug}-{uid_part}-{short_hash}"


# ---------------------------------------------------------------------------
# Đọc metadata .app và quét ứng dụng Zalo trên macOS
# ---------------------------------------------------------------------------

def read_app_metadata(app_path: Path) -> Optional[Dict[str, Any]]:
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return None
    info: Dict[str, Any] = {}
    try:
        info = plistlib.loads(plist_path.read_bytes())
    except Exception:
        # Fallback dùng PlistBuddy nếu Info.plist có định dạng đặc biệt
        try:
            res = subprocess.run(
                ["/usr/libexec/PlistBuddy", "-c", "Print", str(plist_path)],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if res.returncode == 0:
                for key in (
                    "CFBundleDisplayName",
                    "CFBundleName",
                    "CFBundleIdentifier",
                    "CFBundleShortVersionString",
                    "CFBundleVersion",
                    "CFBundleExecutable",
                ):
                    r2 = subprocess.run(
                        ["/usr/libexec/PlistBuddy", "-c", f"Print :{key}", str(plist_path)],
                        capture_output=True,
                        text=True,
                        timeout=1,
                    )
                    if r2.returncode == 0:
                        info[key] = r2.stdout.strip()
        except Exception:
            return None

    bundle_id = info.get("CFBundleIdentifier") or ""
    app_name = info.get("CFBundleDisplayName") or info.get("CFBundleName") or app_path.stem
    exe_name = info.get("CFBundleExecutable") or "Zalo"
    return {
        "appName": str(app_name),
        "appPath": str(app_path),
        "bundleId": str(bundle_id) if bundle_id else None,
        "version": str(info.get("CFBundleShortVersionString")) if info.get("CFBundleShortVersionString") else None,
        "buildVersion": str(info.get("CFBundleVersion")) if info.get("CFBundleVersion") else None,
        "executable": str(exe_name),
    }


def is_zalo_app_bundle(app_path: Path, meta: Optional[Dict[str, Any]]) -> bool:
    if not app_path.is_dir() or not meta:
        return False
    name_l = app_path.name.lower()
    if "zalohelper" in name_l or "zalo helper" in name_l:
        return False
    bundle_l = (meta.get("bundleId") or "").lower()
    app_name_l = (meta.get("appName") or "").lower()
    return (
        name_l.startswith("zalo")
        or bundle_l.startswith("com.vng.zalo")
        or "zalo" in bundle_l
        or app_name_l.startswith("zalo")
    )


def _scan_applications_root(root: Path, max_depth: int = 2) -> List[Path]:
    found: List[Path] = []
    if not root.is_dir():
        return found

    def _walk(cur: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for entry in entries:
            if not entry.is_dir():
                continue
            if entry.name.endswith(".app"):
                if entry.name.lower().startswith("zalo"):
                    found.append(entry)
                # Không bao giờ chui vào bên trong .app bundle
                continue
            if depth < max_depth:
                _walk(entry, depth + 1)

    _walk(root, 1)
    return found


# ---------------------------------------------------------------------------
# Phân tích tiến trình Zalo đang chạy từ `ps -axo pid,ppid,command`
# ---------------------------------------------------------------------------

@dataclass
class PsProcess:
    pid: int
    ppid: int
    command: str
    app_path: Optional[str] = None
    exe_name: Optional[str] = None
    is_main: bool = False
    user_data_dir_arg: Optional[str] = None
    proxy_server_arg: Optional[str] = None
    endpoint_arg: Optional[str] = None


def _extract_flag_value(args_str: str, flag: str) -> Optional[str]:
    if not args_str:
        return None
    # Hỗ trợ --flag="val with space", --flag='val', --flag=val with space (tới -- kế tiếp), --flag val
    patterns = [
        rf"{re.escape(flag)}=([\"'])(.*?)\1",
        rf"{re.escape(flag)}\s+([\"'])(.*?)\1",
        rf"{re.escape(flag)}=(.+?)(?=\s+--|\s*$)",
        rf"{re.escape(flag)}\s+(?!-)(.+?)(?=\s+--|\s*$)",
    ]
    for pat in patterns:
        m = re.search(pat, args_str)
        if m:
            val = m.group(m.lastindex or 1).strip().strip("\"'")
            if val:
                return val
    return None


def list_all_processes() -> List[PsProcess]:
    res = subprocess.run(
        ["ps", "-axo", "pid,ppid,command"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    if res.returncode != 0:
        return []
    rows: List[PsProcess] = []
    for raw_line in res.stdout.splitlines()[1:]:
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        cmd = parts[2]
        rows.append(PsProcess(pid=pid, ppid=ppid, command=cmd))
    return rows


def parse_zalo_processes(all_rows: List[PsProcess], known_app_paths: Optional[Set[str]] = None) -> List[PsProcess]:
    zalo_rows: List[PsProcess] = []
    main_re = re.compile(r"^(.+?\.app)/Contents/MacOS/([^/\s]+)(?:\s+(.*))?$")
    any_bundle_re = re.compile(r"^(.+?\.app)/Contents/(?:MacOS|Frameworks|ZaloHelper\.app)/")

    for proc in all_rows:
        m_bundle = any_bundle_re.match(proc.command)
        if not m_bundle:
            continue
        raw_app_path = m_bundle.group(1)
        norm_app = norm_path_str(raw_app_path) or raw_app_path
        app_name_l = Path(raw_app_path).name.lower()

        is_known = bool(known_app_paths and norm_app in known_app_paths)
        if not is_known and not app_name_l.startswith("zalo"):
            meta = read_app_metadata(Path(raw_app_path))
            if not is_zalo_app_bundle(Path(raw_app_path), meta):
                continue

        proc.app_path = norm_app
        m_main = main_re.match(proc.command)
        args_str = ""
        if m_main:
            proc.exe_name = m_main.group(2)
            args_str = m_main.group(3) or ""
            exe_l = proc.exe_name.lower()
            # Tiến trình chính: nằm ở Contents/MacOS/<exe>, không phải ZaloHelper và không có --type=
            if exe_l not in HELPER_EXE_NAMES and "--type=" not in args_str:
                proc.is_main = True
        else:
            args_str = proc.command[len(m_bundle.group(0)) :]

        proc.user_data_dir_arg = _extract_flag_value(args_str, "--user-data-dir")
        proc.proxy_server_arg = _extract_flag_value(args_str, "--proxy-server")
        proc.endpoint_arg = _extract_flag_value(args_str, "--endpoint")
        zalo_rows.append(proc)

    return zalo_rows


def _collect_descendants(root_pid: int, children_map: Dict[int, List[int]]) -> List[int]:
    visited: Set[int] = set()
    ordered: List[int] = []
    q: deque[int] = deque([root_pid])
    while q:
        cur = q.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        ordered.append(cur)
        for child in children_map.get(cur, []):
            if child not in visited:
                q.append(child)
    return ordered


def group_running_instances(
    all_rows: List[PsProcess],
    zalo_rows: List[PsProcess],
) -> List[Dict[str, Any]]:
    children_map: Dict[int, List[int]] = {}
    for row in all_rows:
        children_map.setdefault(row.ppid, []).append(row.pid)

    zalo_by_pid = {p.pid: p for p in zalo_rows}
    main_procs = [p for p in zalo_rows if p.is_main]

    instances: List[Dict[str, Any]] = []
    assigned_pids: Set[int] = set()

    for main_p in main_procs:
        descendant_pids = _collect_descendants(main_p.pid, children_map)
        # Chỉ giữ các PID thuộc Zalo (hoặc con trực tiếp của main Zalo)
        inst_pids: List[int] = []
        child_user_data_dir: Optional[str] = None
        for pid in descendant_pids:
            inst_pids.append(pid)
            assigned_pids.add(pid)
            zp = zalo_by_pid.get(pid)
            if zp and not zp.is_main and zp.user_data_dir_arg and not child_user_data_dir:
                child_user_data_dir = zp.user_data_dir_arg

        explicit_user_data_arg = main_p.user_data_dir_arg
        effective_data_dir = (
            norm_path_str(explicit_user_data_arg)
            or norm_path_str(child_user_data_dir)
            or str(DEFAULT_ZALO_DATA_DIR)
        )
        instances.append(
            {
                "appPath": main_p.app_path,
                "primaryPid": main_p.pid,
                "pids": sorted(set(inst_pids)),
                "userDataDirArg": explicit_user_data_arg,
                "dataDir": effective_data_dir,
                "proxyServerArg": main_p.proxy_server_arg,
            }
        )

    # Gán thêm helper mồ côi (ppid=1) nếu khớp duy nhất 1 instance theo (appPath, dataDir)
    for zp in zalo_rows:
        if zp.pid in assigned_pids:
            continue
        zp_data_dir = norm_path_str(zp.user_data_dir_arg)
        if not zp_data_dir and zp.endpoint_arg and "/helper/" in zp.endpoint_arg:
            zp_data_dir = norm_path_str(zp.endpoint_arg.split("/helper/", 1)[0])
        matches = [
            inst
            for inst in instances
            if inst["appPath"] == zp.app_path and (zp_data_dir is None or inst["dataDir"] == zp_data_dir)
        ]
        if len(matches) == 1:
            matches[0]["pids"] = sorted(set(matches[0]["pids"]) | {zp.pid})
            assigned_pids.add(zp.pid)

    return instances


# ---------------------------------------------------------------------------
# Đọc UID và displayName theo dataDir
# ---------------------------------------------------------------------------

def _detect_sh_zlast_uid(data_dir: Path) -> Optional[str]:
    leveldb_dirs = [
        data_dir / "Partitions" / "zalo" / "Local Storage" / "leveldb",
        data_dir / "Local Storage" / "leveldb",
    ]
    for lb_dir in leveldb_dirs:
        if not lb_dir.is_dir():
            continue
        try:
            files = [p for p in lb_dir.iterdir() if p.is_file() and p.suffix in (".log", ".ldb")]
        except OSError:
            continue
        # Ưu tiên .log mới nhất (WAL đang ghi), sau đó tới .ldb mới nhất
        files.sort(key=lambda p: (0 if p.suffix == ".log" else 1, -p.stat().st_mtime, p.name))
        for f in files:
            try:
                data = f.read_bytes()
            except OSError:
                continue
            # Tìm lần xuất hiện cuối cùng trong file (quan trọng với .log append-only)
            matches = list(re.finditer(rb"sh_zlast_uid", data))
            for m in reversed(matches):
                chunk = data[m.start() : m.start() + 96]
                uid_m = re.search(rb"(\d{10,20})", chunk)
                if uid_m:
                    return uid_m.group(1).decode("ascii")
    return None


def _read_display_name_from_storage_db(data_dir: Path, uid: str) -> Optional[str]:
    db_path = data_dir / "Database" / "_production" / "Storage.db"
    if not db_path.is_file():
        return None
    base_uri = db_path.resolve().as_uri()
    uris = [
        f"{base_uri}?mode=ro",
        f"{base_uri}?mode=ro&immutable=1",
    ]
    for uri in uris:
        conn = None
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=0.5)
            cur = conn.execute(
                'SELECT * FROM "info-cache" WHERE key IN (?, ?) LIMIT 1',
                (f"0_{uid}", uid),
            )
            row = cur.fetchone()
            if row:
                for col in reversed(row):
                    if not isinstance(col, str) or not col.lstrip().startswith("{"):
                        continue
                    try:
                        obj = json.loads(col)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, dict):
                        name = obj.get("zName") or obj.get("displayName") or obj.get("name")
                        if isinstance(name, str) and name.strip():
                            return name.strip()
            return None
        except (sqlite3.Error, OSError):
            continue
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
    return None


def _read_display_name_from_json_meta(data_dir: Path, uid: str) -> Optional[str]:
    candidates = [
        data_dir / "config.json",
        data_dir / "Preferences",
        data_dir / "Database" / "_production" / uid / "meta.json",
    ]
    for p in candidates:
        if not p.is_file():
            continue
        try:
            if p.stat().st_size > 512 * 1024:
                continue
            obj = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(obj, dict):
            for k in ("displayName", "zName", "userName", "accountName"):
                val = obj.get(k)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return None


def detect_accounts_in_datadir(data_dir: Path) -> List[Dict[str, Any]]:
    if not data_dir.is_dir():
        return []
    active_uid = _detect_sh_zlast_uid(data_dir)
    uids: List[str] = []
    prod_dir = data_dir / "Database" / "_production"
    if prod_dir.is_dir():
        try:
            for p in sorted(prod_dir.iterdir(), key=lambda x: x.name):
                if p.is_dir() and p.name.isdigit() and len(p.name) >= 6:
                    uids.append(p.name)
        except OSError:
            pass
    if active_uid and active_uid not in uids:
        uids.append(active_uid)

    if not uids:
        return []

    # Đưa active_uid lên đầu nếu có
    if active_uid and active_uid in uids:
        uids = [active_uid] + [u for u in uids if u != active_uid]

    out: List[Dict[str, Any]] = []
    for uid in uids:
        display_name = _read_display_name_from_storage_db(data_dir, uid) or _read_display_name_from_json_meta(data_dir, uid)
        out.append(
            {
                "uid": uid,
                "displayName": display_name,
                "isActive": (uid == active_uid) if active_uid else (len(uids) == 1),
            }
        )
    return out


# ---------------------------------------------------------------------------
# Lệnh `scan`
# ---------------------------------------------------------------------------

def scan_machine() -> Dict[str, Any]:
    all_rows = list_all_processes()
    prelim_zalo = parse_zalo_processes(all_rows)

    candidate_paths: List[Path] = []
    candidate_paths.extend(_scan_applications_root(Path("/Applications"), max_depth=2))
    candidate_paths.extend(_scan_applications_root(Path.home() / "Applications", max_depth=2))
    for zp in prelim_zalo:
        if zp.app_path:
            candidate_paths.append(Path(zp.app_path))

    apps_by_norm: Dict[str, Dict[str, Any]] = {}
    for p in candidate_paths:
        norm = norm_path_str(str(p)) or str(p)
        if norm in apps_by_norm:
            continue
        real_p = Path(norm)
        meta = read_app_metadata(real_p)
        if not is_zalo_app_bundle(real_p, meta):
            continue
        meta["appPath"] = norm
        apps_by_norm[norm] = meta

    known_paths = set(apps_by_norm.keys())
    zalo_rows = parse_zalo_processes(all_rows, known_app_paths=known_paths)
    running_instances = group_running_instances(all_rows, zalo_rows)

    # Sắp xếp app: /Applications/Zalo.app trước, sau đó chạy trước, rồi tên path
    running_by_app: Dict[str, List[Dict[str, Any]]] = {}
    for inst in running_instances:
        running_by_app.setdefault(inst["appPath"], []).append(inst)

    apps_list: List[Dict[str, Any]] = []
    for norm_app, meta in sorted(
        apps_by_norm.items(),
        key=lambda kv: (
            0 if kv[0] == "/Applications/Zalo.app" else 1,
            0 if kv[0] in running_by_app else 1,
            kv[0].lower(),
        ),
    ):
        insts = running_by_app.get(norm_app, [])
        all_app_pids = sorted({pid for i in insts for pid in i["pids"]})
        apps_list.append(
            {
                "appName": meta["appName"],
                "appPath": meta["appPath"],
                "bundleId": meta["bundleId"],
                "version": meta["version"],
                "buildVersion": meta["buildVersion"],
                "isRunning": bool(insts),
                "pids": all_app_pids,
            }
        )

    accounts: List[Dict[str, Any]] = []
    covered_app_datadir: Set[Tuple[str, str]] = set()
    datadir_cache: Dict[str, List[Dict[str, Any]]] = {}

    def _get_uid_infos(dd_str: str) -> List[Dict[str, Any]]:
        if dd_str not in datadir_cache:
            datadir_cache[dd_str] = detect_accounts_in_datadir(Path(dd_str))
        return datadir_cache[dd_str]

    def _append_account_entries(
        app_meta: Dict[str, Any],
        data_dir_str: str,
        user_data_dir_arg: Optional[str],
        is_running: bool,
        pids: List[int],
        primary_pid: Optional[int],
    ) -> None:
        uid_infos = _get_uid_infos(data_dir_str)
        if not uid_infos:
            accounts.append(
                {
                    "accountId": make_account_id(app_meta["appPath"], user_data_dir_arg, data_dir_str, None),
                    "uid": None,
                    "displayName": None,
                    "appName": app_meta["appName"],
                    "appPath": app_meta["appPath"],
                    "bundleId": app_meta["bundleId"],
                    "version": app_meta["version"],
                    "buildVersion": app_meta["buildVersion"],
                    "dataDir": data_dir_str,
                    "userDataDirArg": user_data_dir_arg,
                    "isRunning": is_running,
                    "isActive": False,
                    "pids": pids,
                    "primaryPid": primary_pid,
                    "status": "running" if is_running else "logged_out",
                }
            )
            return

        for info in uid_infos:
            uid = info["uid"]
            is_active = bool(info["isActive"])
            # Nếu app đang chạy và dataDir có nhiều UID cũ, tất cả UID trong profile đó chia sẻ PID instance
            acc_running = is_running and is_active
            status = "running" if acc_running else "installed"
            accounts.append(
                {
                    "accountId": make_account_id(app_meta["appPath"], user_data_dir_arg, data_dir_str, uid),
                    "uid": uid,
                    "displayName": info["displayName"],
                    "appName": app_meta["appName"],
                    "appPath": app_meta["appPath"],
                    "bundleId": app_meta["bundleId"],
                    "version": app_meta["version"],
                    "buildVersion": app_meta["buildVersion"],
                    "dataDir": data_dir_str,
                    "userDataDirArg": user_data_dir_arg,
                    "isRunning": acc_running,
                    "isActive": is_active,
                    "pids": pids if is_running else [],
                    "primaryPid": primary_pid if is_running else None,
                    "status": status,
                }
            )

    # 1) Các instance đang chạy
    for inst in running_instances:
        app_path = inst["appPath"]
        app_meta = apps_by_norm.get(app_path)
        if not app_meta:
            continue
        dd_str = inst["dataDir"]
        covered_app_datadir.add((app_path, dd_str))
        _append_account_entries(
            app_meta=app_meta,
            data_dir_str=dd_str,
            user_data_dir_arg=inst["userDataDirArg"],
            is_running=True,
            pids=inst["pids"],
            primary_pid=inst["primaryPid"],
        )

    # 2) Các app đã cài chưa có instance chạy ở dataDir mặc định
    default_dd_str = norm_path_str(str(DEFAULT_ZALO_DATA_DIR)) or str(DEFAULT_ZALO_DATA_DIR)
    for app_info in apps_list:
        app_path = app_info["appPath"]
        app_meta = apps_by_norm[app_path]
        if (app_path, default_dd_str) in covered_app_datadir:
            continue
        covered_app_datadir.add((app_path, default_dd_str))
        _append_account_entries(
            app_meta=app_meta,
            data_dir_str=default_dd_str,
            user_data_dir_arg=None,
            is_running=False,
            pids=[],
            primary_pid=None,
        )

    return {
        "platform": sys.platform,
        "scannedAt": utc_now_iso(),
        "hasZalo": len(apps_list) > 0,
        "runningProcessCount": len(zalo_rows),
        "apps": apps_list,
        "accounts": accounts,
    }


# ---------------------------------------------------------------------------
# Lệnh `capture`: MITM proxy theo đúng instance (hỗ trợ cancel & khôi phục)
# ---------------------------------------------------------------------------

class JsonlEmitter:
    def __init__(self, stream: io.TextIOBase) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    def emit(self, event: str, **payload: Any) -> None:
        obj = {"event": event, "timestamp": utc_now_iso(), **payload}
        line = json.dumps(obj, ensure_ascii=False)
        with self._lock:
            self._stream.write(line + "\n")
            self._stream.flush()


class StdoutLogForwarder(io.TextIOBase):
    """Chuyển hướng print() nội bộ từ zalo_key_capture.py sang log JSONL có kiểm soát."""

    def __init__(self, emitter: JsonlEmitter, account_id: str, on_tls_host=None) -> None:
        self._emitter = emitter
        self._account_id = account_id
        self._on_tls_host = on_tls_host
        self._buf = ""
        self._seen_hosts: Set[str] = set()
        self._lock = threading.Lock()

    def write(self, s: str) -> int:
        with self._lock:
            self._buf += s
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                self._handle_line(line.strip())
        return len(s)

    def flush(self) -> None:
        pass

    def _handle_line(self, line: str) -> None:
        if not line:
            return
        if line.startswith("[dbg] server TLS ok for "):
            host = line.removeprefix("[dbg] server TLS ok for ").strip()
            if host:
                if self._on_tls_host is not None:
                    self._on_tls_host(host)
                if host not in self._seen_hosts:
                    self._seen_hosts.add(host)
                    self._emitter.emit("log", accountId=self._account_id, level="info", message=f"TLS kết nối qua proxy: {host}")
            return
        if line.startswith("[dbg]"):
            # Bỏ bớt log debug chi tiết tránh làm nhiễu UI
            return
        level = "error" if line.startswith("[!]") else "info"
        self._emitter.emit("log", accountId=self._account_id, level=level, message=line)


def _is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # Kiểm tra trạng thái zombie (Z) bằng ps
    res = subprocess.run(["ps", "-p", str(pid), "-o", "stat="], capture_output=True, text=True, timeout=2)
    if res.returncode != 0:
        return False
    stat = res.stdout.strip()
    return bool(stat) and not stat.startswith("Z")


def _find_target_instance_pids(
    target_app_path: str,
    target_user_data_dir_arg: Optional[str],
    seed_pids: List[int],
    proxy_port: Optional[int] = None,
    unrelated_pids: Optional[Set[int]] = None,
) -> List[int]:
    """
    Chỉ thu thập PID thuộc đúng (appPath, userDataDirArg) hoặc đúng proxy_port.
    Tuyệt đối không động tới các Zalo app/profile khác!
    """
    all_rows = list_all_processes()
    norm_target_app = norm_path_str(target_app_path) or target_app_path
    zalo_rows = parse_zalo_processes(all_rows, known_app_paths={norm_target_app})
    instances = group_running_instances(all_rows, zalo_rows)

    norm_target_uda = norm_path_str(target_user_data_dir_arg) if target_user_data_dir_arg else None
    matched: Set[int] = set()

    if proxy_port is not None:
        expected_proxy = f"127.0.0.1:{proxy_port}"
        for zp in zalo_rows:
            if zp.app_path == norm_target_app and zp.proxy_server_arg == expected_proxy:
                # Thu thập cả cây con của process đang dùng proxy này
                for inst in instances:
                    if zp.pid in inst["pids"]:
                        matched.update(inst["pids"])
                matched.add(zp.pid)

    for inst in instances:
        if inst["appPath"] != norm_target_app:
            continue
        inst_uda = norm_path_str(inst["userDataDirArg"]) if inst["userDataDirArg"] else None
        if inst_uda == norm_target_uda:
            matched.update(inst["pids"])

    # Bổ sung seed_pids chỉ khi PID đó còn sống và đúng là tiến trình của target_app_path + profile mục tiêu
    zalo_by_pid = {zp.pid: zp for zp in zalo_rows}
    default_dd_norm = norm_path_str(str(DEFAULT_ZALO_DATA_DIR))
    for spid in seed_pids:
        zp = zalo_by_pid.get(spid)
        if not zp or zp.app_path != norm_target_app:
            continue
        zp_uda = norm_path_str(zp.user_data_dir_arg) if zp.user_data_dir_arg else None
        if norm_target_uda is not None:
            if zp_uda == norm_target_uda:
                matched.add(spid)
        else:
            if zp_uda is None or zp_uda == default_dd_norm:
                matched.add(spid)

    if unrelated_pids:
        matched -= unrelated_pids
    return sorted(matched)


def _kill_specific_pids(
    pids: List[int],
    cancel_event: Optional[threading.Event] = None,
    grace_sec: float = 3.0,
    hard_sec: float = 4.0,
) -> bool:
    targets = [p for p in pids if _is_pid_alive(p)]
    if not targets:
        return True

    for p in targets:
        try:
            os.kill(p, signal.SIGTERM)
        except OSError:
            pass

    deadline = time.monotonic() + grace_sec
    while time.monotonic() < deadline:
        targets = [p for p in targets if _is_pid_alive(p)]
        if not targets:
            return True
        if cancel_event and cancel_event.is_set():
            # Vẫn đợi thoát dứt điểm nếu đã gửi SIGTERM, chuyển nhanh sang SIGKILL
            break
        time.sleep(0.15)

    targets = [p for p in targets if _is_pid_alive(p)]
    if targets:
        for p in targets:
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass
        hard_deadline = time.monotonic() + hard_sec
        while time.monotonic() < hard_deadline:
            targets = [p for p in targets if _is_pid_alive(p)]
            if not targets:
                return True
            time.sleep(0.15)

    return not any(_is_pid_alive(p) for p in targets)


def _is_port_busy(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def _launch_zalo(app_path: str, user_data_dir_arg: Optional[str], proxy_port: Optional[int] = None) -> subprocess.CompletedProcess:
    cmd = ["open", "-na", app_path]
    extra_args: List[str] = []
    if proxy_port is not None:
        extra_args.extend(
            [
                f"--proxy-server=127.0.0.1:{proxy_port}",
                "--ignore-certificate-errors",
                "--disable-quic",
            ]
        )
    if user_data_dir_arg:
        extra_args.append(f"--user-data-dir={user_data_dir_arg}")
    if extra_args:
        cmd.append("--args")
        cmd.extend(extra_args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=15)


def run_capture(args: argparse.Namespace) -> int:
    real_stdout = sys.stdout
    emitter = JsonlEmitter(real_stdout)
    account_id: str = args.account_id
    app_path = norm_path_str(args.app_path) or args.app_path
    user_data_dir_arg: Optional[str] = args.user_data_dir_arg or None
    timeout_sec = max(10, min(int(args.timeout or 90), 600))
    preferred_port = int(args.preferred_port or 8888)
    seed_pids: List[int] = []
    if args.pids:
        for tok in args.pids.split(","):
            tok = tok.strip()
            if tok.isdigit():
                seed_pids.append(int(tok))

    if not Path(app_path).is_dir():
        emitter.emit(
            "error",
            accountId=account_id,
            code="APP_NOT_FOUND",
            message=f"Không tìm thấy ứng dụng Zalo tại {app_path}",
        )
        return 2

    cancel_event = threading.Event()
    dkey_found_event = threading.Event()
    wake_event = threading.Event()
    capture_state: Dict[str, Any] = {
        "dkey": None,
        "source": None,
        "capturedUid": None,
        "tls_hosts": set(),
        "last_host": None,
    }
    state_lock = threading.Lock()
    total_stages = 4

    def _telemetry_snapshot() -> Dict[str, Any]:
        with state_lock:
            return {
                "tlsHostsCount": len(capture_state["tls_hosts"]),
                "lastHost": capture_state["last_host"],
            }

    def _emit_status(
        phase: str,
        progress: int,
        message: str,
        stage_index: int,
        port: Optional[int],
        elapsed_sec: Optional[int] = None,
        remaining_sec: Optional[int] = None,
    ) -> None:
        tele = _telemetry_snapshot()
        emitter.emit(
            "status",
            accountId=account_id,
            phase=phase,
            progress=progress,
            message=message,
            stageIndex=stage_index,
            totalStages=total_stages,
            tlsHostsCount=tele["tlsHostsCount"],
            lastHost=tele["lastHost"],
            elapsedSec=elapsed_sec,
            remainingSec=remaining_sec,
            port=port,
        )

    def _request_cancel(_signum=None, _frame=None) -> None:
        cancel_event.set()
        wake_event.set()

    signal.signal(signal.SIGTERM, _request_cancel)
    signal.signal(signal.SIGINT, _request_cancel)

    def _stdin_watcher() -> None:
        try:
            for line in sys.stdin:
                cmd_str = line.strip().lower()
                if cmd_str == "cancel" or cmd_str == '{"cmd":"cancel"}':
                    _request_cancel()
                    return
                if cmd_str.startswith("{"):
                    try:
                        obj = json.loads(cmd_str)
                        if obj.get("cmd") == "cancel":
                            _request_cancel()
                            return
                    except json.JSONDecodeError:
                        pass
        except Exception:
            pass

    threading.Thread(target=_stdin_watcher, daemon=True).start()

    # Nạp zalo_key_capture.py (không sửa file gốc)
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import zalo_key_capture as ZC  # noqa: E402

    # 1) Ghi nhận PID các instance KHÔNG liên quan trước khi động vào instance mục tiêu
    all_before = list_all_processes()
    zalo_before = parse_zalo_processes(all_before)
    target_pids_before = _find_target_instance_pids(app_path, user_data_dir_arg, seed_pids)
    unrelated_pids = {zp.pid for zp in zalo_before} - set(target_pids_before)
    was_running_before = len(target_pids_before) > 0

    bound_port: Optional[int] = None
    server = None
    cert_factory = None
    launched_proxy_zalo = False
    proxy_relaunch_needed = False

    try:
        # 2) Đóng đúng instance mục tiêu nếu đang chạy
        _emit_status(
            phase="stopping",
            progress=10,
            message="Đang đóng phiên bản Zalo được chọn (giữ nguyên các app khác)...",
            stage_index=1,
            port=None,
        )
        if target_pids_before:
            emitter.emit(
                "log",
                accountId=account_id,
                level="info",
                message=f"Đóng {len(target_pids_before)} tiến trình của {Path(app_path).name}: {target_pids_before}",
            )
            ok_dead = _kill_specific_pids(target_pids_before, cancel_event=cancel_event)
            if not ok_dead:
                emitter.emit(
                    "error",
                    accountId=account_id,
                    code="STOP_ZALO_FAILED",
                    message="Không thể đóng hoàn toàn tiến trình Zalo cũ.",
                    detail=f"PIDs còn chạy: {[p for p in target_pids_before if _is_pid_alive(p)]}",
                )
                return 3
            proxy_relaunch_needed = True
            if wake_event.wait(0.4):
                pass

        if cancel_event.is_set():
            if was_running_before:
                _emit_status(
                    phase="restoring",
                    progress=95,
                    message="Đã hủy — đang mở lại Zalo ở chế độ thường...",
                    stage_index=4,
                    port=None,
                )
                _launch_zalo(app_path, user_data_dir_arg, proxy_port=None)
            emitter.emit(
                "done",
                accountId=account_id,
                found=False,
                cancelled=True,
                dkey=None,
                capturedUid=None,
                source=None,
                port=None,
            )
            return 0

        # 3) Sinh chứng chỉ + mở proxy MITM cục bộ
        _emit_status(
            phase="starting_proxy",
            progress=25,
            message="Đang khởi tạo chứng chỉ và proxy MITM cục bộ...",
            stage_index=2,
            port=None,
        )
        cert_factory = ZC.CertFactory()
        ZC.ZaloProxyHandler.certs = cert_factory

        class ScannerProxyHandler(ZC.ZaloProxyHandler):
            certs = cert_factory

            def _record(self, host: str, path_query: str, body: bytes) -> None:
                info = None
                try:
                    if hasattr(ZC, "try_extract_dkey_info"):
                        info = ZC.try_extract_dkey_info(host, path_query, body)
                    else:
                        dk = ZC.try_extract_dkey(host, path_query, body)
                        if dk:
                            info = {"dkey": dk, "capturedUid": None, "source": f"{host}{path_query[:120]}"}
                except Exception:
                    info = None
                if info and info.get("dkey"):
                    dkey = str(info["dkey"])
                    cap_uid = info.get("capturedUid")
                    src = info.get("source") or f"{host}{path_query[:120]}"
                    with state_lock:
                        already = capture_state["dkey"] is not None
                        if not already:
                            capture_state["dkey"] = dkey
                            capture_state["source"] = src
                            capture_state["capturedUid"] = cap_uid
                    if not already:
                        uid_note = f" (UID {cap_uid})" if cap_uid else ""
                        emitter.emit(
                            "log",
                            accountId=account_id,
                            level="success",
                            message=f"Đã trích xuất dkey{uid_note} từ {src}",
                        )
                        dkey_found_event.set()
                        wake_event.set()

        # Thử port ưu tiên (8888), bận thì fallback sang ephemeral port (0)
        bind_candidates = [preferred_port] if not _is_port_busy(preferred_port) else []
        bind_candidates.append(0)
        last_bind_err: Optional[Exception] = None
        for cand_port in bind_candidates:
            try:
                server = ZC.QuietServer(("127.0.0.1", cand_port), ScannerProxyHandler)
                bound_port = int(server.server_address[1])
                break
            except OSError as exc:
                last_bind_err = exc

        if server is None or bound_port is None:
            emitter.emit(
                "error",
                accountId=account_id,
                code="PROXY_BIND_FAILED",
                message="Không thể mở cổng proxy cục bộ 127.0.0.1.",
                detail=str(last_bind_err) if last_bind_err else None,
            )
            return 4

        if bound_port != preferred_port:
            emitter.emit(
                "log",
                accountId=account_id,
                level="warn",
                message=f"Cổng {preferred_port} đang bận, đã tự chuyển sang cổng {bound_port}.",
            )

        def _on_tls_host(host: str) -> None:
            with state_lock:
                capture_state["tls_hosts"].add(host)
                capture_state["last_host"] = host

        # Chuyển hướng stdout của ZaloProxyHandler để không lẫn text thô vào JSONL
        sys.stdout = StdoutLogForwarder(emitter, account_id, on_tls_host=_on_tls_host)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        emitter.emit(
            "log",
            accountId=account_id,
            level="info",
            message=f"Proxy MITM lắng nghe tại 127.0.0.1:{bound_port}",
        )

        # 4) Khởi chạy đúng appPath qua proxy
        _emit_status(
            phase="launching_zalo",
            progress=40,
            message=f"Đang mở {Path(app_path).name} qua proxy 127.0.0.1:{bound_port}...",
            stage_index=3,
            port=bound_port,
            elapsed_sec=0,
            remaining_sec=timeout_sec,
        )
        launch_res = _launch_zalo(app_path, user_data_dir_arg, proxy_port=bound_port)
        if launch_res.returncode != 0:
            err_detail = (launch_res.stderr or launch_res.stdout or "").strip()
            emitter.emit(
                "error",
                accountId=account_id,
                code="LAUNCH_ZALO_FAILED",
                message=f"Không thể mở {Path(app_path).name} ở chế độ proxy.",
                detail=err_detail or f"open exited {launch_res.returncode}",
            )
            return 5

        launched_proxy_zalo = True
        proxy_relaunch_needed = True

        # 5) Chờ bắt được dkey, hết timeout hoặc bị hủy
        _emit_status(
            phase="waiting",
            progress=45,
            message=f"Proxy 127.0.0.1:{bound_port} sẵn sàng — đang chờ Zalo gửi request API (tối đa {timeout_sec}s)...",
            stage_index=3,
            port=bound_port,
            elapsed_sec=0,
            remaining_sec=timeout_sec,
        )

        start_ts = time.monotonic()
        last_tick_emit = 0.0
        last_seen_hosts_count = 0
        while not wake_event.is_set():
            elapsed = time.monotonic() - start_ts
            if elapsed >= timeout_sec:
                break
            cur_hosts_count = _telemetry_snapshot()["tlsHostsCount"]
            if (elapsed - last_tick_emit >= 1.0) or (cur_hosts_count != last_seen_hosts_count and elapsed - last_tick_emit >= 0.3):
                last_tick_emit = elapsed
                last_seen_hosts_count = cur_hosts_count
                elapsed_i = int(elapsed)
                remaining = max(0, int(round(timeout_sec - elapsed)))
                progress = min(92, 45 + int((elapsed / timeout_sec) * 47))
                _emit_status(
                    phase="waiting",
                    progress=progress,
                    message=f"Đang chờ bắt khóa từ {Path(app_path).name} (còn {remaining}s)...",
                    stage_index=3,
                    port=bound_port,
                    elapsed_sec=elapsed_i,
                    remaining_sec=remaining,
                )
            wake_event.wait(0.25)

    finally:
        # Khôi phục sys.stdout gốc
        sys.stdout = real_stdout

        # 6) Dừng proxy, tắt instance Zalo proxy-mode và mở lại Zalo chế độ thường
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

        if launched_proxy_zalo or proxy_relaunch_needed:
            _emit_status(
                phase="restoring",
                progress=95,
                message="Đang tắt proxy và đưa Zalo trở lại chế độ thường...",
                stage_index=4,
                port=bound_port,
            )

        if launched_proxy_zalo:
            # Đợi ngắn để open -na kịp đăng ký tiến trình nếu hủy ngay lập tức
            proxy_pids = _find_target_instance_pids(
                app_path,
                user_data_dir_arg,
                seed_pids=[],
                proxy_port=bound_port,
                unrelated_pids=unrelated_pids,
            )
            if not proxy_pids:
                time.sleep(0.6)
                proxy_pids = _find_target_instance_pids(
                    app_path,
                    user_data_dir_arg,
                    seed_pids=[],
                    proxy_port=bound_port,
                    unrelated_pids=unrelated_pids,
                )
            if proxy_pids:
                emitter.emit(
                    "log",
                    accountId=account_id,
                    level="info",
                    message=f"Đóng tiến trình proxy-mode: {proxy_pids}",
                )
                _kill_specific_pids(proxy_pids, cancel_event=None)
                time.sleep(0.4)

        if launched_proxy_zalo or (was_running_before and proxy_relaunch_needed):
            relaunch_res = _launch_zalo(app_path, user_data_dir_arg, proxy_port=None)
            if relaunch_res.returncode == 0:
                emitter.emit(
                    "log",
                    accountId=account_id,
                    level="info",
                    message=f"Đã mở lại {Path(app_path).name} ở chế độ thường.",
                )
            else:
                emitter.emit(
                    "log",
                    accountId=account_id,
                    level="warn",
                    message=f"Không thể tự mở lại {Path(app_path).name}: {(relaunch_res.stderr or '').strip()}",
                )

        if cert_factory is not None:
            shutil.rmtree(cert_factory.tmpdir, ignore_errors=True)

    with state_lock:
        dkey = capture_state["dkey"]
        source = capture_state["source"]
        captured_uid = capture_state["capturedUid"]
    cancelled = cancel_event.is_set() and not dkey
    found = bool(dkey)

    if found:
        final_phase = "done"
        final_msg = "Đã tìm thấy khóa mã hóa (dkey) và khôi phục Zalo bình thường."
    elif cancelled:
        final_phase = "cancelled"
        final_msg = "Đã hủy tìm kiếm khóa và khôi phục Zalo bình thường."
    else:
        final_phase = "timeout"
        final_msg = "Hết thời gian chờ nhưng chưa bắt được khóa mã hóa."

    _emit_status(
        phase=final_phase,
        progress=100,
        message=final_msg,
        stage_index=4,
        port=bound_port,
    )
    emitter.emit(
        "done",
        accountId=account_id,
        found=found,
        cancelled=cancelled,
        dkey=dkey,
        capturedUid=captured_uid,
        source=source,
        port=bound_port,
    )
    return 0


# ---------------------------------------------------------------------------
# Lệnh `inspect` & `decrypt`
# ---------------------------------------------------------------------------

def inspect_backup_path(file_path: str) -> Dict[str, Any]:
    raw = (file_path or "").strip()
    if not raw:
        return {
            "ok": False,
            "canceled": False,
            "data": None,
            "error": make_error("INVALID_PATH", "Vui lòng nhập đường dẫn file backup."),
        }
    expanded = os.path.expanduser(raw)
    p = Path(expanded).resolve()
    if not p.exists():
        return {
            "ok": False,
            "canceled": False,
            "data": None,
            "error": make_error("FILE_NOT_FOUND", "Không tìm thấy file backup tại đường dẫn đã nhập.", str(p)),
        }
    if not p.is_file():
        return {
            "ok": False,
            "canceled": False,
            "data": None,
            "error": make_error("NOT_A_FILE", "Đường dẫn không phải là một file hợp lệ.", str(p)),
        }
    try:
        size = p.stat().st_size
    except OSError as exc:
        return {
            "ok": False,
            "canceled": False,
            "data": None,
            "error": make_error("STAT_FAILED", "Không đọc được thông tin file backup.", str(exc)),
        }
    if size <= 0:
        return {
            "ok": False,
            "canceled": False,
            "data": None,
            "error": make_error("EMPTY_FILE", "File backup rỗng (0 bytes).", str(p)),
        }

    version = "v2" if p.name.lower().endswith(".zl.zip") else "v1"
    return {
        "ok": True,
        "canceled": False,
        "data": {
            "path": str(p),
            "name": p.name,
            "size": size,
            "version": version,
        },
        "error": None,
    }


def decrypt_backup(
    account_id: Optional[str],
    backup_path: str,
    dkey: str,
    out_dir: Optional[str],
    version: str = "auto",
) -> Dict[str, Any]:
    inspected = inspect_backup_path(backup_path)
    if not inspected["ok"]:
        return {"ok": False, "data": None, "error": inspected["error"]}

    resolved_backup = Path(inspected["data"]["path"])
    clean_dkey = (dkey or "").strip()
    if not clean_dkey:
        return {
            "ok": False,
            "data": None,
            "error": make_error("INVALID_DKEY", "Vui lòng nhập khóa mã hóa (dkey) để giải mã."),
        }

    ver = (version or "auto").strip().lower()
    if ver not in ("auto", "v1", "v2"):
        return {
            "ok": False,
            "data": None,
            "error": make_error("INVALID_VERSION", f"Phiên bản backup không hợp lệ: {version}", "Chỉ hỗ trợ auto, v1 hoặc v2."),
        }

    resolved_ver_hint = inspected["data"]["version"] if ver == "auto" else ver
    if resolved_ver_hint == "v2" and len(clean_dkey) < 13:
        return {
            "ok": False,
            "data": None,
            "error": make_error(
                "INVALID_DKEY",
                f"Khóa dkey cho backup V2 phải dài ít nhất 13 ký tự (hiện có {len(clean_dkey)} ký tự).",
            ),
        }

    if out_dir and out_dir.strip():
        resolved_out = Path(os.path.expanduser(out_dir.strip())).resolve()
    else:
        stem = re.sub(r"\.zl\.zip$|\.zip$", "", resolved_backup.name, flags=re.IGNORECASE)
        resolved_out = resolved_backup.parent / f"{stem}_extracted"

    decrypt_script = HERE / "zalo_decrypt.py"
    if not decrypt_script.is_file():
        return {
            "ok": False,
            "data": None,
            "error": make_error("MISSING_DECRYPT_SCRIPT", "Không tìm thấy zalo_decrypt.py.", str(decrypt_script)),
        }

    cmd = [
        sys.executable,
        str(decrypt_script),
        "backup",
        str(resolved_backup),
        "--key",
        clean_dkey,
        "-o",
        str(resolved_out),
        "--version",
        ver,
    ]
    proc = subprocess.run(cmd, cwd=str(HERE), capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        msg = "Giải mã backup thất bại — vui lòng kiểm tra lại khóa dkey hoặc phiên bản backup (V1/V2)."
        if "ustar" in detail or "OpenSSL AES-CBC" in detail:
            code = "DECRYPT_WRONG_KEY_OR_VERSION"
        else:
            code = "DECRYPT_FAILED"
        return {
            "ok": False,
            "data": None,
            "error": make_error(code, msg, detail or f"zalo_decrypt.py exited {proc.returncode}"),
        }

    try:
        idx = proc.stdout.index("{")
        parsed = json.loads(proc.stdout[idx:])
    except Exception as exc:
        return {
            "ok": False,
            "data": None,
            "error": make_error("INVALID_DECRYPT_OUTPUT", "Không đọc được kết quả JSON từ zalo_decrypt.py.", str(exc)),
        }

    return {
        "ok": True,
        "data": {
            "accountId": account_id or None,
            "version": parsed.get("version"),
            "tarSize": parsed.get("tar_size"),
            "outDir": parsed.get("out_dir") or str(resolved_out),
            "extractedFiles": parsed.get("extracted_files"),
        },
        "error": None,
    }


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Zalo machine scanner, key capture orchestrator & backup decryptor")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("scan", help="Quét máy tìm Zalo app, tiến trình đang chạy và tài khoản đã đăng nhập")

    p_cap = sub.add_parser("capture", help="Chạy proxy MITM bắt dkey cho đúng instance Zalo mục tiêu")
    p_cap.add_argument("--account-id", required=True)
    p_cap.add_argument("--app-path", required=True)
    p_cap.add_argument("--data-dir", default="")
    p_cap.add_argument("--user-data-dir-arg", default="")
    p_cap.add_argument("--pids", default="")
    p_cap.add_argument("--uid", default="")
    p_cap.add_argument("--timeout", type=int, default=90)
    p_cap.add_argument("--preferred-port", type=int, default=8888)

    p_ins = sub.add_parser("inspect", help="Kiểm tra file backup theo đường dẫn thủ công")
    p_ins.add_argument("path")

    p_dec = sub.add_parser("decrypt", help="Giải mã file backup thông qua zalo_decrypt.py")
    p_dec.add_argument("backup_path")
    p_dec.add_argument("--dkey", "--key", dest="dkey", required=True)
    p_dec.add_argument("-o", "--out", dest="out_dir", default="")
    p_dec.add_argument("--version", default="auto")
    p_dec.add_argument("--account-id", default="")

    return ap


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "scan":
        try:
            data = scan_machine()
            print(json.dumps(data, indent=2, ensure_ascii=False))
            return 0
        except Exception as exc:
            print(
                json.dumps(
                    {"error": make_error("SCAN_FAILED", "Quét máy thất bại.", str(exc))},
                    ensure_ascii=False,
                ),
                file=sys.stderr,
            )
            return 1

    if args.cmd == "capture":
        return run_capture(args)

    if args.cmd == "inspect":
        res = inspect_backup_path(args.path)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["ok"] else 1

    if args.cmd == "decrypt":
        res = decrypt_backup(
            account_id=args.account_id or None,
            backup_path=args.backup_path,
            dkey=args.dkey,
            out_dir=args.out_dir or None,
            version=args.version,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["ok"] else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
