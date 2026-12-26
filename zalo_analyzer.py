#!/usr/bin/env python3
"""
Zalo Backup Analyzer (Python 3 stdlib only).

Phân tích dữ liệu đã giải mã trong một thư mục backup Zalo cụ thể:
  - analyze : Thống kê tổng quan, loại tin nhắn, người gửi, dòng thời gian, hội thoại, tệp & media.
  - query   : Truy vấn, lọc, tìm kiếm, phân trang tin nhắn (kèm raw JSON & matchedFiles).
  - preview : Xem trước tệp an toàn (hỗ trợ decode .jxl -> PNG qua `sips`, ảnh, text/zdb/json, binary hex).
  - export  : Xuất tin nhắn ra JSON, CSV (UTF-8 BOM) hoặc TXT.
  - rpc     : Nhận payload JSON qua stdin để Electron gọi an toàn không lo escaping.
"""

from __future__ import annotations

import argparse
import base64
import collections
import csv
from datetime import datetime
import hashlib
import importlib.util
import io
import json
import mimetypes
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

HERE = Path(__file__).resolve().parent
DEFAULT_STORAGE_DB = Path.home() / "Library" / "Application Support" / "ZaloData" / "Database" / "_production" / "Storage.db"
JXL_CACHE_DIR = Path("/tmp/zkc_jxl_cache")

IMAGE_EXTS = {".jxl", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".heic"}
VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".avi", ".mkv", ".webm"}
AUDIO_EXTS = {".mp3", ".m4a", ".aac", ".ogg", ".opus", ".wav", ".flac"}
DB_EXTS = {".zdb", ".zb", ".db", ".sqlite", ".sqlite3"}
DOC_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".json", ".md", ".rtf", ".zip", ".rar", ".7z", ".tar",
}
TEXT_PREVIEW_EXTS = {
    ".txt", ".json", ".zdb", ".log", ".csv", ".md", ".xml", ".html",
    ".htm", ".js", ".ts", ".py", ".ini", ".conf", ".yaml", ".yml", ".tsv",
}

MAX_PREVIEW_IMAGE_BYTES = 8 * 1024 * 1024
MAX_PREVIEW_TEXT_BYTES = 256 * 1024

_ZD_MOD = None


def _get_zalo_decrypt():
    global _ZD_MOD
    if _ZD_MOD is None:
        spec = importlib.util.spec_from_file_location("zalo_decrypt", HERE / "zalo_decrypt.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _ZD_MOD = mod
    return _ZD_MOD


def _make_error(code: str, message: str, detail: Optional[str] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if detail:
        err["detail"] = detail
    return err


def _resolve_extracted_root(extracted_dir: str) -> Path:
    raw = (extracted_dir or "").strip()
    if not raw:
        raise ValueError("Vui lòng chọn thư mục backup đã giải mã.")
    p = Path(os.path.expanduser(raw)).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Không tìm thấy thư mục: {p}")
    if not p.is_dir():
        raise NotADirectoryError(f"Đường dẫn không phải là thư mục: {p}")
    return p


def _categorize_ext(ext: str) -> str:
    e = ext.lower()
    if e in IMAGE_EXTS:
        return "image"
    if e in VIDEO_EXTS:
        return "video"
    if e in AUDIO_EXTS:
        return "audio"
    if e in DB_EXTS:
        return "database"
    if e in DOC_EXTS:
        return "document"
    return "other"


def _infer_conv_id_from_path(rel_path: str, name: str) -> Optional[str]:
    parts = Path(rel_path).parts
    for idx, part in enumerate(parts):
        if part in ("resource", "file", "fileNoise") and idx + 1 < len(parts):
            nxt = parts[idx + 1]
            if re.match(r"^g?\d{8,}$", nxt):
                return nxt
    # Thử tách từ tên file <ts>_<uid>_<convId>_<md5>.ext
    stem_parts = Path(name).stem.split("_")
    if len(stem_parts) >= 4 and re.match(r"^g?\d{8,}$", stem_parts[2]):
        return stem_parts[2]
    return None


def _parse_timestamp_ms(raw: Dict[str, Any]) -> Optional[int]:
    for key in ("sendDttm", "localDttm", "serverTime", "originTs", "ts", "staredDttm"):
        val = raw.get(key)
        if val is None or val == "":
            continue
        try:
            num = int(float(str(val).strip()))
        except (ValueError, TypeError):
            continue
        if num <= 0:
            continue
        if num < 10_000_000_000:
            num *= 1000
        return num
    return None


def _map_type_label(msg_type: Any, origin_msg_type: Optional[str]) -> str:
    omt = (origin_msg_type or "").strip().lower()
    if omt:
        if omt == "webchat":
            return "Tin nhắn văn bản"
        if omt == "chat.photo":
            return "Hình ảnh"
        if omt == "chat.sticker":
            return "Sticker"
        if omt == "chat.voice":
            return "Tin nhắn thoại"
        if omt.startswith("chat.video"):
            return "Video"
        if omt == "chat.recommended":
            return "Thẻ / Liên kết"
        if omt == "share.file" or omt == "chat.file":
            return "Tệp đính kèm"
        if omt == "chat.list.action":
            return "Tin tức / Danh sách"
        if "ecard" in omt:
            return "Thiệp / E-card"
        if "location" in omt:
            return "Vị trí"
        if "doodle" in omt:
            return "Hình vẽ"
        if "group" in omt or "event" in omt:
            return "Sự kiện nhóm"
        if "call" in omt:
            return "Cuộc gọi"
        if "card" in omt:
            return "Danh thiếp"

    try:
        mt = int(msg_type) if msg_type is not None else None
    except (ValueError, TypeError):
        mt = None
    mapping = {
        1: "Tin nhắn văn bản",
        2: "Hình ảnh",
        3: "Tin nhắn thoại",
        4: "Sticker",
        6: "Thẻ / Liên kết",
        18: "Video",
        19: "Tệp đính kèm",
        21: "Tin tức / Danh sách",
    }
    if mt in mapping:
        return mapping[mt]
    if origin_msg_type:
        return str(origin_msg_type)
    if mt is not None:
        return f"Loại #{mt}"
    return "Khác"


def _safe_json_loads(s: Any) -> Any:
    if not isinstance(s, str):
        return None
    st = s.strip()
    if not st or not st.startswith(("{", "[")):
        return None
    try:
        return json.loads(st)
    except json.JSONDecodeError:
        return None


def _extract_text_and_attachments(raw: Dict[str, Any], type_label: str) -> Tuple[str, str, List[Dict[str, Any]]]:
    msg_val = raw.get("message")
    attachments: List[Dict[str, Any]] = []
    parts: List[str] = []

    if isinstance(msg_val, str):
        if msg_val.strip():
            parts.append(msg_val.strip())
    elif isinstance(msg_val, dict):
        title = str(msg_val.get("title") or "").strip()
        desc = str(msg_val.get("description") or "").strip()
        href = str(msg_val.get("href") or "").strip()
        params_obj = _safe_json_loads(msg_val.get("params"))
        if isinstance(params_obj, dict):
            media_title = str(params_obj.get("mediaTitle") or "").strip()
            file_name = str(params_obj.get("fileName") or "").strip()
            file_size = params_obj.get("fileSize")
            p_href = str(params_obj.get("href") or "").strip()
            if media_title and media_title not in parts:
                parts.append(media_title)
            if file_name and file_name not in parts:
                parts.append(file_name)
            if any(params_obj.get(k) for k in ("fileName", "href", "hd", "normalUrl", "thumb", "checksum")):
                attachments.append(
                    {
                        "name": file_name or media_title or title or None,
                        "size": int(file_size) if str(file_size or "").isdigit() else None,
                        "href": p_href or href or None,
                        "checksum": params_obj.get("checksum"),
                        "duration": params_obj.get("duration"),
                    }
                )
        if title and title not in parts:
            parts.append(title)
        if desc and desc not in parts:
            parts.append(desc)
        if href and href not in parts and not attachments:
            parts.append(href)
        if not parts and msg_val.get("catId") is not None and msg_val.get("id") is not None:
            parts.append(f"[Sticker #{msg_val.get('id')}]")
    elif isinstance(msg_val, list):
        for elem in msg_val:
            if isinstance(elem, dict):
                t = str(elem.get("title") or elem.get("description") or "").strip()
                if t:
                    parts.append(t)
                if elem.get("href"):
                    attachments.append({"name": t or None, "href": elem.get("href")})

    for extra_key in ("msgText", "content", "actionText"):
        ev = raw.get(extra_key)
        if isinstance(ev, str) and ev.strip() and ev.strip() not in parts:
            parts.append(ev.strip())

    raw_atts = raw.get("attachments")
    if isinstance(raw_atts, list):
        for a in raw_atts:
            if isinstance(a, dict):
                attachments.append(a)

    full_text = "\n".join(parts).strip()
    if full_text:
        one_line = re.sub(r"\s+", " ", full_text).strip()
        summary = one_line if len(one_line) <= 160 else one_line[:157] + "..."
    else:
        summary = f"[{type_label}]"
    return full_text, summary, attachments


def _load_storage_db_names() -> Dict[str, str]:
    names: Dict[str, str] = {}
    if not DEFAULT_STORAGE_DB.is_file():
        return names
    conn = None
    try:
        uri = f"{DEFAULT_STORAGE_DB.resolve().as_uri()}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
        for row in conn.execute('SELECT key, val FROM "info-cache"'):
            if not row or not isinstance(row[0], str) or not isinstance(row[1], str):
                continue
            key_s = row[0]
            uid = key_s[2:] if key_s.startswith("0_") else key_s
            try:
                obj = json.loads(row[1])
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                zname = obj.get("zName") or obj.get("displayName") or obj.get("name")
                if isinstance(zname, str) and zname.strip():
                    names[uid] = zname.strip()
    except (sqlite3.Error, OSError):
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
    return names


def _collect_files_and_dbs(root: Path) -> Tuple[List[Dict[str, Any]], List[Path], List[Path], List[Path]]:
    files_list: List[Dict[str, Any]] = []
    conv_dbs: List[Path] = []
    msg_dbs: List[Path] = []
    all_dbs: List[Path] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fname in sorted(filenames):
            if fname == ".DS_Store":
                continue
            fp = Path(dirpath) / fname
            if fp.is_symlink():
                continue
            try:
                st = fp.stat()
            except OSError:
                continue
            rel = str(fp.relative_to(root))
            ext = fp.suffix.lower()
            cat = _categorize_ext(ext)
            conv_id = _infer_conv_id_from_path(rel, fname)
            files_list.append(
                {
                    "relPath": rel,
                    "absPath": str(fp),
                    "name": fname,
                    "ext": ext or "(none)",
                    "size": int(st.st_size),
                    "category": cat,
                    "convId": conv_id,
                    "mtimeMs": int(st.st_mtime * 1000),
                }
            )
            low = fname.lower()
            if ext in (".zdb", ".zb"):
                all_dbs.append(fp)
                if "_zconversation." in low:
                    conv_dbs.append(fp)
                elif "_zmessage." in low:
                    msg_dbs.append(fp)

    return files_list, conv_dbs, msg_dbs, all_dbs


def _read_db_records(db_path: Path, dkey: Optional[str]) -> Tuple[List[Dict[str, Any]], bool]:
    zd = _get_zalo_decrypt()
    is_zb = db_path.suffix.lower() == ".zb"
    rows: List[Dict[str, Any]] = []
    needs_dkey = False
    if is_zb and not (dkey and dkey.strip()):
        return rows, True
    try:
        for rec in zd.decode_backup_db_lines(db_path, dkey=dkey.strip() if dkey else None):
            if isinstance(rec, dict):
                rows.append(rec)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError, OSError):
        if is_zb:
            needs_dkey = True
    return rows, needs_dkey


def _detect_owner_uid(root: Path, conv_dbs: List[Path], msg_dbs: List[Path]) -> Optional[str]:
    for dbp in msg_dbs + conv_dbs:
        m = re.match(r"^(\d{6,})_z(?:message|conversation)\.", dbp.name, flags=re.IGNORECASE)
        if m:
            return m.group(1)
    if root.name.isdigit() and len(root.name) >= 6:
        return root.name
    for p in root.iterdir():
        if p.is_dir() and p.name.isdigit() and len(p.name) >= 6:
            return p.name
    return None


def _build_file_index(
    files_list: List[Dict[str, Any]],
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]]]:
    by_md5: Dict[str, List[Dict[str, Any]]] = {}
    by_name: Dict[str, List[Dict[str, Any]]] = {}
    by_cli_id: Dict[str, List[Dict[str, Any]]] = {}
    for f in files_list:
        by_name.setdefault(f["name"], []).append(f)
        m = re.search(r"([0-9a-f]{32})\.[^.]+$", f["name"], flags=re.IGNORECASE)
        if m:
            by_md5.setdefault(m.group(1).lower(), []).append(f)
        stem_parts = Path(f["name"]).stem.split("_")
        if stem_parts and stem_parts[0].isdigit() and len(stem_parts[0]) >= 10:
            by_cli_id.setdefault(stem_parts[0], []).append(f)
    return by_md5, by_name, by_cli_id


def _match_files_for_message(
    raw: Dict[str, Any],
    conv_id: str,
    by_md5: Dict[str, List[Dict[str, Any]]],
    by_name: Dict[str, List[Dict[str, Any]]],
    by_cli_id: Dict[str, List[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    matched: List[Dict[str, Any]] = []
    seen_rel: Set[str] = set()

    def _add(f: Dict[str, Any]) -> None:
        if f["relPath"] not in seen_rel:
            seen_rel.add(f["relPath"])
            matched.append(
                {"relPath": f["relPath"], "name": f["name"], "category": f["category"], "size": f["size"]}
            )

    lp = raw.get("localPath")
    if isinstance(lp, str) and lp.strip():
        base = Path(lp.strip()).name
        for f in by_name.get(base, []):
            _add(f)

    cli_id = str(raw.get("cliMsgId") or "").strip()
    if cli_id:
        for f in by_cli_id.get(cli_id, []):
            if not f["convId"] or f["convId"] == conv_id:
                _add(f)

    # Dò hash 32 ký tự hex trong payload JSON (nếu khớp checksum/tên file)
    blob = json.dumps(raw.get("message") or "", ensure_ascii=False)
    for token in set(re.findall(r"[0-9a-f]{32}", blob, flags=re.IGNORECASE)):
        for f in by_md5.get(token.lower(), []):
            _add(f)
    return matched


def _load_backup_dataset(extracted_dir: str, dkey: Optional[str] = None) -> Dict[str, Any]:
    root = _resolve_extracted_root(extracted_dir)
    files_list, conv_dbs, msg_dbs, all_dbs = _collect_files_and_dbs(root)
    owner_uid = _detect_owner_uid(root, conv_dbs, msg_dbs)

    needs_dkey_for_zb = False
    conv_raw_list: List[Dict[str, Any]] = []
    msg_raw_list: List[Dict[str, Any]] = []
    db_files_info: List[Dict[str, Any]] = []

    for dbp in all_dbs:
        rel = str(dbp.relative_to(root))
        size = dbp.stat().st_size
        recs, need_key = _read_db_records(dbp, dkey)
        if need_key:
            needs_dkey_for_zb = True
        low = dbp.name.lower()
        if "_zconversation." in low:
            kind = "conversation"
            conv_raw_list.extend(recs)
        elif "_zmessage." in low:
            kind = "message"
            msg_raw_list.extend(recs)
        else:
            kind = "other"
        db_files_info.append(
            {"relPath": rel, "name": dbp.name, "size": size, "rows": len(recs), "kind": kind}
        )

    # Xây dựng bảng tên hiển thị: dName từ tin nhắn + Storage.db (read-only)
    name_map = _load_storage_db_names()
    for m in msg_raw_list:
        uid = str(m.get("fromUid") or "").strip()
        dn = str(m.get("dName") or "").strip()
        if uid and dn and uid not in name_map:
            name_map[uid] = dn

    known_conv_ids: Set[str] = {str(c.get("userId")).strip() for c in conv_raw_list if c.get("userId")}
    by_md5, by_name, by_cli_id = _build_file_index(files_list)

    normalized_messages: List[Dict[str, Any]] = []
    for idx, raw in enumerate(msg_raw_list):
        from_uid = str(raw.get("fromUid") or "").strip()
        to_uid = str(raw.get("toUid") or "").strip()
        if to_uid.startswith("g"):
            conv_id = to_uid
        elif owner_uid and from_uid == owner_uid and to_uid:
            conv_id = to_uid
        elif owner_uid and to_uid == owner_uid and from_uid:
            conv_id = from_uid
        elif to_uid and to_uid in known_conv_ids:
            conv_id = to_uid
        elif from_uid and from_uid in known_conv_ids:
            conv_id = from_uid
        else:
            conv_id = to_uid or from_uid or "unknown"

        is_self = bool(owner_uid and from_uid == owner_uid)
        raw_dname = str(raw.get("dName") or "").strip()
        display_name = raw_dname or name_map.get(from_uid) or ("Bạn" if is_self else None)
        msg_type = raw.get("msgType")
        origin_msg_type = raw.get("originMsgType")
        type_label = _map_type_label(msg_type, origin_msg_type)
        ts_ms = _parse_timestamp_ms(raw)
        text, summary, attachments = _extract_text_and_attachments(raw, type_label)
        matched_files = _match_files_for_message(raw, conv_id, by_md5, by_name, by_cli_id)

        normalized_messages.append(
            {
                "rowIndex": idx,
                "msgId": str(raw.get("msgId") or ""),
                "cliMsgId": str(raw.get("cliMsgId") or ""),
                "convId": conv_id,
                "fromUid": from_uid,
                "toUid": to_uid,
                "dName": display_name,
                "isSelf": is_self,
                "msgType": msg_type,
                "originMsgType": origin_msg_type,
                "typeLabel": type_label,
                "timestampMs": ts_ms,
                "text": text,
                "summary": summary,
                "quote": raw.get("quote"),
                "mentions": raw.get("mentions") if isinstance(raw.get("mentions"), list) else [],
                "hasReact": bool(raw.get("hasReact")),
                "localPath": raw.get("localPath"),
                "attachments": attachments,
                "matchedFiles": matched_files,
                "raw": raw,
            }
        )

    return {
        "root": root,
        "ownerUid": owner_uid,
        "needsDkeyForZb": needs_dkey_for_zb,
        "files": files_list,
        "dbFiles": db_files_info,
        "convRaw": conv_raw_list,
        "messages": normalized_messages,
        "nameMap": name_map,
    }


def analyze_dir(extracted_dir: str, dkey: Optional[str] = None) -> Dict[str, Any]:
    ds = _load_backup_dataset(extracted_dir, dkey=dkey)
    root: Path = ds["root"]
    files_list: List[Dict[str, Any]] = ds["files"]
    messages: List[Dict[str, Any]] = ds["messages"]
    conv_raw_list: List[Dict[str, Any]] = ds["convRaw"]
    name_map: Dict[str, str] = ds["nameMap"]
    owner_uid: Optional[str] = ds["ownerUid"]

    # Thống kê tệp & media theo thư mục/ext
    total_bytes = sum(f["size"] for f in files_list)
    image_count = sum(1 for f in files_list if f["category"] == "image")
    media_file_count = sum(1 for f in files_list if f["category"] in ("image", "video", "audio"))
    document_count = sum(1 for f in files_list if f["category"] == "document")
    other_file_count = len(files_list) - media_file_count - document_count

    ext_buckets: Dict[Tuple[str, str], Dict[str, Any]] = {}
    media_by_conv: collections.Counter = collections.Counter()
    for f in files_list:
        key = (f["category"], f["ext"])
        b = ext_buckets.setdefault(key, {"category": f["category"], "ext": f["ext"], "count": 0, "totalBytes": 0})
        b["count"] += 1
        b["totalBytes"] += f["size"]
        if f["convId"] and f["category"] in ("image", "video", "audio", "document"):
            media_by_conv[f["convId"]] += 1

    file_stats = sorted(ext_buckets.values(), key=lambda x: (-x["count"], -x["totalBytes"], x["ext"]))

    # Thống kê tin nhắn
    total_messages = len(messages)
    type_counts: collections.Counter = collections.Counter()
    sender_counts: collections.Counter = collections.Counter()
    sender_names: Dict[str, Optional[str]] = {}
    day_counts: collections.Counter = collections.Counter()
    hour_counts: collections.Counter = collections.Counter()
    min_ts: Optional[int] = None
    max_ts: Optional[int] = None

    msgs_by_conv: Dict[str, List[Dict[str, Any]]] = {}

    for m in messages:
        msgs_by_conv.setdefault(m["convId"], []).append(m)
        mt_key = (m["msgType"], m["originMsgType"], m["typeLabel"])
        type_counts[mt_key] += 1

        f_uid = m["fromUid"] or "unknown"
        sender_counts[f_uid] += 1
        if m["dName"] and f_uid not in sender_names:
            sender_names[f_uid] = m["dName"]

        ts = m["timestampMs"]
        if ts is not None:
            if min_ts is None or ts < min_ts:
                min_ts = ts
            if max_ts is None or ts > max_ts:
                max_ts = ts
            try:
                dt = datetime.fromtimestamp(ts / 1000.0)
                day_counts[dt.strftime("%Y-%m-%d")] += 1
                hour_counts[dt.hour] += 1
            except (OSError, OverflowError, ValueError):
                pass

    msg_type_breakdown = [
        {
            "msgType": k[0],
            "originMsgType": k[1],
            "label": k[2],
            "count": cnt,
            "percent": round((cnt / total_messages) * 100, 1) if total_messages else 0.0,
        }
        for k, cnt in type_counts.most_common()
    ]

    top_senders = [
        {
            "uid": uid,
            "displayName": sender_names.get(uid) or name_map.get(uid) or ("Bạn" if owner_uid and uid == owner_uid else None),
            "isSelf": bool(owner_uid and uid == owner_uid),
            "count": cnt,
            "percent": round((cnt / total_messages) * 100, 1) if total_messages else 0.0,
        }
        for uid, cnt in sender_counts.most_common(25)
    ]

    sorted_days = sorted(day_counts.items())
    if len(sorted_days) > 90:
        sorted_days = sorted_days[-90:]
    timeline_by_day = [{"date": d, "count": c} for d, c in sorted_days]
    activity_by_hour = [{"hour": h, "count": hour_counts.get(h, 0)} for h in range(24)]

    # Tổng hợp hội thoại từ zconversation + tin nhắn
    conv_meta_by_id: Dict[str, Dict[str, Any]] = {}
    for c in conv_raw_list:
        cid = str(c.get("userId") or "").strip()
        if cid:
            conv_meta_by_id[cid] = c

    all_conv_ids = set(conv_meta_by_id.keys()) | set(msgs_by_conv.keys())
    conversations: List[Dict[str, Any]] = []
    for cid in all_conv_ids:
        c_raw = conv_meta_by_id.get(cid, {})
        c_msgs = msgs_by_conv.get(cid, [])
        is_group = bool(c_raw.get("isGroup")) if "isGroup" in c_raw else cid.startswith("g")
        pinned = int(c_raw.get("pinned") or 0)
        label = c_raw.get("label")
        num_declared = c_raw.get("numMsg")

        c_timestamps = [m["timestampMs"] for m in c_msgs if m["timestampMs"] is not None]
        info_cs = c_raw.get("infoCheckSearch")
        if not c_timestamps and isinstance(info_cs, dict) and info_cs.get("lastMessageTime"):
            try:
                c_timestamps.append(int(info_cs["lastMessageTime"]))
            except (ValueError, TypeError):
                pass
        first_ms = min(c_timestamps) if c_timestamps else None
        last_ms = max(c_timestamps) if c_timestamps else None

        last_msg = None
        if c_msgs:
            last_msg = max(c_msgs, key=lambda m: (m["timestampMs"] or 0, m["rowIndex"]))

        part_counts: collections.Counter = collections.Counter()
        part_names: Dict[str, Optional[str]] = {}
        for m in c_msgs:
            u = m["fromUid"] or "unknown"
            part_counts[u] += 1
            if m["dName"] and u not in part_names:
                part_names[u] = m["dName"]

        participants = [
            {
                "uid": u,
                "displayName": part_names.get(u) or name_map.get(u) or ("Bạn" if owner_uid and u == owner_uid else None),
                "count": cnt,
            }
            for u, cnt in part_counts.most_common(12)
        ]

        if is_group:
            title = name_map.get(cid) or f"Nhóm {cid}"
        else:
            title = name_map.get(cid) or (part_names.get(cid) if cid in part_names else None) or cid

        conversations.append(
            {
                "convId": cid,
                "title": title,
                "isGroup": is_group,
                "pinned": pinned,
                "label": label,
                "numMsgDeclared": int(num_declared) if isinstance(num_declared, (int, float)) else None,
                "parsedMsgCount": len(c_msgs),
                "mediaCount": media_by_conv.get(cid, 0),
                "firstMessageMs": first_ms,
                "lastMessageMs": last_ms,
                "lastSenderName": (last_msg["dName"] or last_msg["fromUid"]) if last_msg else None,
                "lastPreview": last_msg["summary"] if last_msg else None,
                "participants": participants,
            }
        )

    conversations.sort(
        key=lambda c: (
            -(1 if c["pinned"] else 0),
            -(c["lastMessageMs"] or 0),
            -c["parsedMsgCount"],
            c["convId"],
        )
    )

    group_count = sum(1 for c in conversations if c["isGroup"])
    direct_count = len(conversations) - group_count
    pinned_count = sum(1 for c in conversations if c["pinned"])

    return {
        "extractedDir": str(root),
        "ownerUid": owner_uid,
        "summary": {
            "totalConversations": len(conversations),
            "groupConversations": group_count,
            "directConversations": direct_count,
            "pinnedConversations": pinned_count,
            "totalMessages": total_messages,
            "totalFiles": len(files_list),
            "totalBytes": total_bytes,
            "mediaFileCount": media_file_count,
            "imageCount": image_count,
            "documentCount": document_count,
            "otherFileCount": other_file_count,
            "dateRange": {
                "startMs": min_ts,
                "endMs": max_ts,
            },
            "needsDkeyForZb": ds["needsDkeyForZb"],
        },
        "msgTypeBreakdown": msg_type_breakdown,
        "topSenders": top_senders,
        "timelineByDay": timeline_by_day,
        "activityByHour": activity_by_hour,
        "fileStats": file_stats,
        "conversations": conversations,
        "dbFiles": ds["dbFiles"],
        "files": files_list,
    }


def _filter_messages(
    ds: Dict[str, Any],
    *,
    conv_id: Optional[str] = None,
    search: str = "",
    msg_type: Optional[Any] = None,
    origin_msg_type: Optional[str] = None,
    from_uid: Optional[str] = None,
    date_from_ms: Optional[int] = None,
    date_to_ms: Optional[int] = None,
    sort_dir: str = "desc",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    messages: List[Dict[str, Any]] = ds["messages"]
    name_map: Dict[str, str] = ds["nameMap"]
    owner_uid: Optional[str] = ds["ownerUid"]

    conv_filter = (conv_id or "").strip() or None
    base_pool = [m for m in messages if not conv_filter or m["convId"] == conv_filter]

    # Tính availableMsgTypes & availableSenders trên pool của hội thoại hiện tại
    mt_counter: collections.Counter = collections.Counter()
    sender_counter: collections.Counter = collections.Counter()
    sender_names: Dict[str, Optional[str]] = {}
    for m in base_pool:
        mt_counter[(m["msgType"], m["originMsgType"], m["typeLabel"])] += 1
        u = m["fromUid"] or "unknown"
        sender_counter[u] += 1
        if m["dName"] and u not in sender_names:
            sender_names[u] = m["dName"]

    available_types = [
        {"msgType": k[0], "originMsgType": k[1], "label": k[2], "count": cnt}
        for k, cnt in mt_counter.most_common()
    ]
    available_senders = [
        {
            "uid": u,
            "displayName": sender_names.get(u) or name_map.get(u) or ("Bạn" if owner_uid and u == owner_uid else None),
            "isSelf": bool(owner_uid and u == owner_uid),
            "count": cnt,
        }
        for u, cnt in sender_counter.most_common()
    ]

    search_q = (search or "").strip().lower()
    mt_filter_str = str(msg_type).strip() if msg_type not in (None, "") else None
    omt_filter = (origin_msg_type or "").strip() or None
    uid_filter = (from_uid or "").strip() or None

    filtered: List[Dict[str, Any]] = []
    for m in base_pool:
        if mt_filter_str is not None and str(m["msgType"]) != mt_filter_str:
            continue
        if omt_filter is not None and str(m["originMsgType"] or "") != omt_filter:
            continue
        if uid_filter is not None and m["fromUid"] != uid_filter:
            continue
        ts = m["timestampMs"]
        if date_from_ms is not None and (ts is None or ts < date_from_ms):
            continue
        if date_to_ms is not None and (ts is None or ts > date_to_ms):
            continue
        if search_q:
            haystack = " ".join(
                [
                    m["text"] or "",
                    m["summary"] or "",
                    m["dName"] or "",
                    m["fromUid"] or "",
                    m["convId"] or "",
                    m["msgId"] or "",
                    m["typeLabel"] or "",
                    json.dumps(m["attachments"], ensure_ascii=False) if m["attachments"] else "",
                ]
            ).lower()
            if search_q not in haystack:
                continue
        filtered.append(m)

    reverse = (sort_dir or "desc").strip().lower() != "asc"
    filtered.sort(key=lambda m: (m["timestampMs"] or 0, m["rowIndex"]), reverse=reverse)
    return filtered, available_types, available_senders


def query_messages(
    extracted_dir: str,
    conv_id: Optional[str] = None,
    search: str = "",
    msg_type: Optional[Any] = None,
    origin_msg_type: Optional[str] = None,
    from_uid: Optional[str] = None,
    date_from_ms: Optional[int] = None,
    date_to_ms: Optional[int] = None,
    sort_dir: str = "desc",
    offset: int = 0,
    limit: int = 50,
    dkey: Optional[str] = None,
) -> Dict[str, Any]:
    ds = _load_backup_dataset(extracted_dir, dkey=dkey)
    filtered, available_types, available_senders = _filter_messages(
        ds,
        conv_id=conv_id,
        search=search,
        msg_type=msg_type,
        origin_msg_type=origin_msg_type,
        from_uid=from_uid,
        date_from_ms=date_from_ms,
        date_to_ms=date_to_ms,
        sort_dir=sort_dir,
    )
    safe_offset = max(0, int(offset or 0))
    safe_limit = max(1, min(int(limit or 50), 500))
    page_items = filtered[safe_offset : safe_offset + safe_limit]

    return {
        "total": len(filtered),
        "offset": safe_offset,
        "limit": safe_limit,
        "items": page_items,
        "availableMsgTypes": available_types,
        "availableSenders": available_senders,
    }


def _safe_resolve_inside(root: Path, file_path: str) -> Path:
    raw = (file_path or "").strip()
    if not raw:
        raise ValueError("Thiếu đường dẫn file cần xem trước.")
    cand = Path(os.path.expanduser(raw))
    target = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
    if root != target and root not in target.parents:
        raise PermissionError(f"Từ chối truy cập ngoài thư mục giải mã: {raw}")
    if not target.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp: {target}")
    if not target.is_file():
        raise IsADirectoryError(f"Đường dẫn không phải là tệp: {target}")
    return target


def _convert_jxl_to_png(src: Path) -> Path:
    JXL_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    st = src.stat()
    key_src = f"{src}|{st.st_size}|{st.st_mtime_ns}".encode("utf-8")
    digest = hashlib.sha1(key_src).hexdigest()
    out_png = JXL_CACHE_DIR / f"{digest}.png"
    if out_png.is_file() and out_png.stat().st_size > 0:
        return out_png

    tmp_out = JXL_CACHE_DIR / f"{digest}.{os.getpid()}.tmp.png"
    proc = subprocess.run(
        ["sips", "-s", "format", "png", str(src), "--out", str(tmp_out)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0 or not tmp_out.is_file():
        tmp_out.unlink(missing_ok=True)
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Không thể giải mã ảnh .jxl bằng sips: {err}")

    # Giảm kích thước nếu PNG vượt ngưỡng 6 MB để giao diện hiển thị mượt
    if tmp_out.stat().st_size > 6 * 1024 * 1024:
        subprocess.run(
            ["sips", "-Z", "1600", str(tmp_out), "--out", str(tmp_out)],
            capture_output=True,
            text=True,
            timeout=20,
        )
    tmp_out.replace(out_png)
    return out_png


def preview_file(extracted_dir: str, file_path: str) -> Dict[str, Any]:
    root = _resolve_extracted_root(extracted_dir)
    target = _safe_resolve_inside(root, file_path)
    rel_path = str(target.relative_to(root))
    size = target.stat().st_size
    ext = target.suffix.lower()

    if ext == ".jxl":
        png_path = _convert_jxl_to_png(target)
        png_bytes = png_path.read_bytes()
        if len(png_bytes) > MAX_PREVIEW_IMAGE_BYTES:
            raise ValueError("Ảnh sau chuyển đổi vượt giới hạn 8MB để xem trước nội tuyến.")
        b64 = base64.b64encode(png_bytes).decode("ascii")
        return {
            "kind": "image",
            "name": target.name,
            "relPath": rel_path,
            "size": size,
            "mimeType": "image/png",
            "convertedFrom": "jxl",
            "dataUrl": f"data:image/png;base64,{b64}",
        }

    if ext in IMAGE_EXTS:
        if size > MAX_PREVIEW_IMAGE_BYTES:
            raise ValueError("Tệp ảnh vượt giới hạn 8MB để xem trước nội tuyến.")
        mime, _ = mimetypes.guess_type(target.name)
        mime = mime or "image/png"
        b64 = base64.b64encode(target.read_bytes()).decode("ascii")
        return {
            "kind": "image",
            "name": target.name,
            "relPath": rel_path,
            "size": size,
            "mimeType": mime,
            "dataUrl": f"data:{mime};base64,{b64}",
        }

    # Đọc tối đa MAX_PREVIEW_TEXT_BYTES để phân biệt text vs binary
    with target.open("rb") as f:
        head = f.read(MAX_PREVIEW_TEXT_BYTES)
    is_text = ext in TEXT_PREVIEW_EXTS or (b"\x00" not in head[:4096])
    if is_text:
        text = head.decode("utf-8", errors="replace")
        truncated = size > MAX_PREVIEW_TEXT_BYTES
        return {
            "kind": "text",
            "name": target.name,
            "relPath": rel_path,
            "size": size,
            "text": text,
            "lineCount": text.count("\n") + (1 if text else 0),
            "truncated": truncated,
        }

    sample = head[:512]
    hex_lines: List[str] = []
    for off in range(0, len(sample), 16):
        chunk = sample[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        hex_lines.append(f"{off:08x}  {hex_part:<47}  |{ascii_part}|")
    return {
        "kind": "binary",
        "name": target.name,
        "relPath": rel_path,
        "size": size,
        "hexPreview": "\n".join(hex_lines),
    }


def export_messages(
    extracted_dir: str,
    out_path: str,
    fmt: str = "json",
    conv_id: Optional[str] = None,
    search: str = "",
    msg_type: Optional[Any] = None,
    from_uid: Optional[str] = None,
    dkey: Optional[str] = None,
    origin_msg_type: Optional[str] = None,
    date_from_ms: Optional[int] = None,
    date_to_ms: Optional[int] = None,
    sort_dir: str = "asc",
) -> Dict[str, Any]:
    norm_fmt = (fmt or "json").strip().lower()
    if norm_fmt not in ("json", "csv", "txt"):
        raise ValueError(f"Định dạng xuất không hợp lệ: {fmt} (chỉ nhận json, csv, txt)")

    ds = _load_backup_dataset(extracted_dir, dkey=dkey)
    items, _, _ = _filter_messages(
        ds,
        conv_id=conv_id,
        search=search,
        msg_type=msg_type,
        origin_msg_type=origin_msg_type,
        from_uid=from_uid,
        date_from_ms=date_from_ms,
        date_to_ms=date_to_ms,
        sort_dir=sort_dir,
    )

    out_p = Path(os.path.expanduser(out_path.strip())).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)

    if norm_fmt == "json":
        payload = {
            "extractedDir": str(ds["root"]),
            "ownerUid": ds["ownerUid"],
            "exportedCount": len(items),
            "messages": [
                {k: v for k, v in m.items() if k != "raw"}
                for m in items
            ],
        }
        out_p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    elif norm_fmt == "csv":
        with out_p.open("w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(
                [
                    "timestampIso",
                    "timestampMs",
                    "convId",
                    "msgId",
                    "fromUid",
                    "senderName",
                    "typeLabel",
                    "originMsgType",
                    "text",
                    "matchedFiles",
                ]
            )
            for m in items:
                ts = m["timestampMs"]
                iso = datetime.fromtimestamp(ts / 1000.0).strftime("%Y-%m-%d %H:%M:%S") if ts else ""
                files_str = "; ".join(f["relPath"] for f in m["matchedFiles"])
                writer.writerow(
                    [
                        iso,
                        ts or "",
                        m["convId"],
                        m["msgId"],
                        m["fromUid"],
                        m["dName"] or m["fromUid"],
                        m["typeLabel"],
                        m["originMsgType"] or "",
                        m["text"] or m["summary"],
                        files_str,
                    ]
                )
    else:
        lines: List[str] = []
        for m in items:
            ts = m["timestampMs"]
            iso = datetime.fromtimestamp(ts / 1000.0).strftime("%Y-%m-%d %H:%M:%S") if ts else "----"
            sender = m["dName"] or m["fromUid"] or "Unknown"
            content = m["text"] or m["summary"]
            lines.append(f"[{iso}] [{m['convId']}] {sender} ({m['typeLabel']}): {content}")
        out_p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    return {
        "outPath": str(out_p),
        "count": len(items),
        "format": norm_fmt,
    }


def _wrap_call(fn, *args, **kwargs) -> Tuple[int, Dict[str, Any]]:
    try:
        data = fn(*args, **kwargs)
        return 0, {"ok": True, "data": data, "error": None}
    except PermissionError as exc:
        return 1, {"ok": False, "data": None, "error": _make_error("PATH_TRAVERSAL", str(exc))}
    except FileNotFoundError as exc:
        return 1, {"ok": False, "data": None, "error": _make_error("NOT_FOUND", str(exc))}
    except NotADirectoryError as exc:
        return 1, {"ok": False, "data": None, "error": _make_error("NOT_A_DIRECTORY", str(exc))}
    except ValueError as exc:
        return 1, {"ok": False, "data": None, "error": _make_error("INVALID_INPUT", str(exc))}
    except Exception as exc:
        return 1, {"ok": False, "data": None, "error": _make_error("ANALYZER_ERROR", "Phân tích dữ liệu thất bại.", str(exc))}


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Phân tích, truy vấn, xem trước và xuất dữ liệu backup Zalo đã giải mã.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_an = sub.add_parser("analyze", help="Phân tích toàn bộ thư mục giải mã")
    p_an.add_argument("extracted_dir")
    p_an.add_argument("--dkey", default=None)

    p_q = sub.add_parser("query", help="Truy vấn và lọc tin nhắn")
    p_q.add_argument("extracted_dir")
    p_q.add_argument("--conv-id", default=None)
    p_q.add_argument("--search", default="")
    p_q.add_argument("--msg-type", default=None)
    p_q.add_argument("--origin-msg-type", default=None)
    p_q.add_argument("--from-uid", default=None)
    p_q.add_argument("--date-from-ms", type=int, default=None)
    p_q.add_argument("--date-to-ms", type=int, default=None)
    p_q.add_argument("--sort-dir", default="desc")
    p_q.add_argument("--offset", type=int, default=0)
    p_q.add_argument("--limit", type=int, default=50)
    p_q.add_argument("--dkey", default=None)

    p_pv = sub.add_parser("preview", help="Xem trước tệp trong thư mục đã giải mã")
    p_pv.add_argument("extracted_dir")
    p_pv.add_argument("file_path")

    p_ex = sub.add_parser("export", help="Xuất danh sách tin nhắn ra JSON/CSV/TXT")
    p_ex.add_argument("extracted_dir")
    p_ex.add_argument("--out", required=True)
    p_ex.add_argument("--format", dest="fmt", default="json", choices=["json", "csv", "txt"])
    p_ex.add_argument("--conv-id", default=None)
    p_ex.add_argument("--search", default="")
    p_ex.add_argument("--msg-type", default=None)
    p_ex.add_argument("--origin-msg-type", default=None)
    p_ex.add_argument("--from-uid", default=None)
    p_ex.add_argument("--date-from-ms", type=int, default=None)
    p_ex.add_argument("--date-to-ms", type=int, default=None)
    p_ex.add_argument("--sort-dir", default="asc")
    p_ex.add_argument("--dkey", default=None)

    sub.add_parser("rpc", help="Đọc {action, args} JSON từ stdin")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "analyze":
        code, res = _wrap_call(analyze_dir, args.extracted_dir, dkey=args.dkey)
    elif args.cmd == "query":
        code, res = _wrap_call(
            query_messages,
            args.extracted_dir,
            conv_id=args.conv_id,
            search=args.search,
            msg_type=args.msg_type,
            origin_msg_type=args.origin_msg_type,
            from_uid=args.from_uid,
            date_from_ms=args.date_from_ms,
            date_to_ms=args.date_to_ms,
            sort_dir=args.sort_dir,
            offset=args.offset,
            limit=args.limit,
            dkey=args.dkey,
        )
    elif args.cmd == "preview":
        code, res = _wrap_call(preview_file, args.extracted_dir, args.file_path)
    elif args.cmd == "export":
        code, res = _wrap_call(
            export_messages,
            args.extracted_dir,
            args.out,
            fmt=args.fmt,
            conv_id=args.conv_id,
            search=args.search,
            msg_type=args.msg_type,
            from_uid=args.from_uid,
            dkey=args.dkey,
            origin_msg_type=args.origin_msg_type,
            date_from_ms=args.date_from_ms,
            date_to_ms=args.date_to_ms,
            sort_dir=args.sort_dir,
        )
    elif args.cmd == "rpc":
        try:
            req = json.loads(sys.stdin.read())
            action = req.get("action")
            p = req.get("args") or {}
        except Exception as exc:
            print(json.dumps({"ok": False, "data": None, "error": _make_error("INVALID_RPC", "Payload JSON không hợp lệ.", str(exc))}, ensure_ascii=False))
            return 1

        if action == "analyze":
            code, res = _wrap_call(analyze_dir, p.get("extractedDir", ""), dkey=p.get("dkey"))
        elif action == "query":
            code, res = _wrap_call(
                query_messages,
                p.get("extractedDir", ""),
                conv_id=p.get("convId"),
                search=p.get("search") or "",
                msg_type=p.get("msgType"),
                origin_msg_type=p.get("originMsgType"),
                from_uid=p.get("fromUid"),
                date_from_ms=p.get("dateFromMs"),
                date_to_ms=p.get("dateToMs"),
                sort_dir=p.get("sortDir") or "desc",
                offset=p.get("offset") or 0,
                limit=p.get("limit") or 50,
                dkey=p.get("dkey"),
            )
        elif action == "preview":
            code, res = _wrap_call(preview_file, p.get("extractedDir", ""), p.get("filePath", ""))
        elif action == "export":
            code, res = _wrap_call(
                export_messages,
                p.get("extractedDir", ""),
                p.get("outPath", ""),
                fmt=p.get("format") or p.get("fmt") or "json",
                conv_id=p.get("convId"),
                search=p.get("search") or "",
                msg_type=p.get("msgType"),
                from_uid=p.get("fromUid"),
                dkey=p.get("dkey"),
                origin_msg_type=p.get("originMsgType"),
                date_from_ms=p.get("dateFromMs"),
                date_to_ms=p.get("dateToMs"),
                sort_dir=p.get("sortDir") or "asc",
            )
        else:
            code, res = 1, {"ok": False, "data": None, "error": _make_error("UNKNOWN_ACTION", f"Hành động RPC không hợp lệ: {action}")}
    else:
        code, res = 1, {"ok": False, "data": None, "error": _make_error("UNKNOWN_CMD", f"Lệnh không hợp lệ: {args.cmd}")}

    print(json.dumps(res, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
