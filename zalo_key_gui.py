#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GUI bắt dkey (UIN) từ Zalo PC + giải mã backup Zalo (V2: .zl.zip / V1: .zip).

Cách dùng:
  1. Bấm "QUÉT KEY"  -> app tắt Zalo, cho chạy lại qua proxy MITM,
     bắt dkey trong response API (data.dkey mã hoá HOẶC JSON thô),
     đồng thời hiển thị UID tài khoản đang đăng nhập trên máy.
  2. Chọn file backup -> app tự nhận diện phiên bản (V2/V1).
  3. Bấm "GIẢI MÃ BACKUP" -> giải mã + tự mở thư mục chứa kết quả.

Chỉ cần python3 + openssl (macOS/có sẵn). Không cần package ngoài.
"""
from __future__ import annotations

import subprocess
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox

import zalo_key_capture as ZC
import zalo_decrypt as ZD

HERE = Path(__file__).resolve().parent
ZALO_APP = "/Applications/Zalo.app"
PORT = 8888

# Cờ Chromium bắt buộc: proxy + bỏ verify cert + tắt QUIC (HTTP/3 né proxy UDP)
ZALO_FLAGS = [
    f"--proxy-server=127.0.0.1:{PORT}",
    "--ignore-certificate-errors",
    "--disable-quic",
]

# Màu giao diện
C_BG      = "#1e1f26"
C_PANEL   = "#2a2b35"
C_FG      = "#e8e8ea"
C_ACCENT  = "#4f8cff"
C_OK      = "#3ddc84"
C_WARN    = "#ffb020"
C_ERR     = "#ff5c5c"
C_DIM     = "#9a9aa5"


def _now() -> str:
    return time.strftime("%H:%M:%S")


class ZaloKeyApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("Zalo Key Capture — bắt dkey & giải mã backup")
        root.geometry("780x720")
        root.configure(bg=C_BG)

        self.dkey_var = tk.StringVar(value="")
        self.backup_var = tk.StringVar(value="")
        self.out_var = tk.StringVar(value=str(HERE))

        self._build_ui(root)
        self._preload_captured()
        # Tự kiểm tra tài khoản đăng nhập khi mở app
        self.root.after(300, self._check_account_async)

    # ------------------------------------------------------------------ UI --
    def _btn(self, parent, text, cmd, state="normal", width=None):
        """Nút tk thuần — luôn tôn trọng bg/fg trên macOS (ttk có thể bị
        theme aqua đè thành trắng)."""
        kw = dict(text=text, command=cmd, state=state,
                  bg=C_PANEL, fg=C_FG, activebackground=C_ACCENT,
                  activeforeground="#ffffff", relief="flat", bd=0,
                  font=("Menlo", 12, "bold"), padx=10, pady=6,
                  highlightthickness=0, cursor="hand2")
        if width:
            kw["width"] = width
        return tk.Button(parent, **kw)

    def _panel(self, parent, title):
        return tk.LabelFrame(parent, text=title, bg=C_BG, fg=C_ACCENT,
                             font=("Menlo", 12, "bold"), bd=1, relief="groove")

    def _build_ui(self, root: tk.Tk):
        pad = {"padx": 12, "pady": 4}

        # ---- Header --------------------------------------------------------
        head = tk.Frame(root, bg=C_BG)
        head.pack(fill="x", **pad)
        tk.Label(head, text="ZALO KEY CAPTURE", bg=C_BG, fg=C_ACCENT,
                 font=("Menlo", 16, "bold")).pack(side="left")
        self.status_lbl = tk.Label(head, text="● SẴN SÀNG", bg=C_BG, fg=C_DIM,
                                   font=("Menlo", 12, "bold"))
        self.status_lbl.pack(side="right")

        # ---- 1. Tài khoản trên máy -----------------------------------------
        f_acc = self._panel(root, " 1. TAI KHOAN ZALO DANG DANG NHAP TREN MAY ")
        f_acc.pack(fill="x", **pad)
        row = tk.Frame(f_acc, bg=C_BG)
        row.pack(fill="x", padx=8, pady=6)
        self.acc_lbl = tk.Label(row, text="Chưa kiểm tra", bg=C_BG, fg=C_DIM,
                                font=("Menlo", 13), anchor="w")
        self.acc_lbl.pack(side="left", fill="x", expand=True)
        self._btn(row, "QUÉT KEY", self.start_scan)\
            .pack(side="right", padx=4)
        self._btn(row, "KIỂM TRA", self._check_account_async)\
            .pack(side="right", padx=4)

        # ---- 2. Tiến trình quét --------------------------------------------
        f_scan = self._panel(
            root, " 2. TIẾN TRÌNH QUÉT (proxy MITM 127.0.0.1:%d) " % PORT)
        f_scan.pack(fill="x", **pad)
        self.progress = ttk.Progressbar(f_scan, mode="indeterminate", length=400)
        self.progress.pack(fill="x", padx=8, pady=(8, 2))
        self.scan_lbl = tk.Label(f_scan, text="Bấm QUÉT KEY: app sẽ tắt Zalo, cho chạy lại "
                                              "qua proxy để bắt dkey từ server.",
                                 bg=C_BG, fg=C_DIM, font=("Menlo", 11),
                                 wraplength=700, justify="left", anchor="w")
        self.scan_lbl.pack(fill="x", padx=8, pady=(0, 8))

        # ---- 3. dkey bắt được ----------------------------------------------
        f_key = self._panel(root, " 3. KEY (dkey / UIN) ")
        f_key.pack(fill="x", **pad)
        row = tk.Frame(f_key, bg=C_BG)
        row.pack(fill="x", padx=8, pady=6)
        tk.Entry(row, textvariable=self.dkey_var, width=30,
                 font=("Menlo", 13), bg=C_PANEL, fg=C_FG,
                 insertbackground=C_FG).pack(side="left", fill="x", expand=True)
        self._btn(row, "COPY", self._copy_dkey, width=6)\
            .pack(side="left", padx=4)

        # ---- 4. File backup -------------------------------------------------
        f_bk = self._panel(root, " 4. FILE BACKUP & GIẢI MÃ ")
        f_bk.pack(fill="x", **pad)
        row = tk.Frame(f_bk, bg=C_BG)
        row.pack(fill="x", padx=8, pady=6)
        tk.Entry(row, textvariable=self.backup_var, width=40,
                 font=("Menlo", 11), bg=C_PANEL, fg=C_FG,
                 insertbackground=C_FG).pack(side="left", fill="x", expand=True)
        self._btn(row, "CHỌN FILE", self.browse_backup)\
            .pack(side="left", padx=4)
        self.bk_info = tk.Label(f_bk, text="Chưa chọn file. Hỗ trợ .zl.zip (V2) và .zip (V1).",
                                bg=C_BG, fg=C_DIM, font=("Menlo", 11), anchor="w")
        self.bk_info.pack(fill="x", padx=8, pady=(0, 4))
        row2 = tk.Frame(f_bk, bg=C_BG)
        row2.pack(fill="x", padx=8, pady=(0, 8))
        self._btn(row2, "GIẢI MÃ BACKUP", self.decrypt)\
            .pack(side="left")
        self.reveal_btn = self._btn(row2, "MỞ THƯ MỤC KẾT QUẢ",
                                    self._reveal_result, state="disabled")
        self.reveal_btn.pack(side="left", padx=6)
        tk.Label(row2, text="Thư mục out:", bg=C_BG, fg=C_DIM,
                 font=("Menlo", 11)).pack(side="left", padx=(12, 4))
        tk.Entry(row2, textvariable=self.out_var, width=22,
                 font=("Menlo", 11), bg=C_PANEL, fg=C_FG,
                 insertbackground=C_FG).pack(side="left", fill="x", expand=True)

        # ---- Log -------------------------------------------------------------
        f_log = self._panel(root, " NHẬT KÝ ")
        f_log.pack(fill="both", expand=True, **pad)
        self.txt = tk.Text(f_log, height=12, bg="#141519", fg=C_FG,
                           font=("Menlo", 11), state="disabled", wrap="word")
        sb = tk.Scrollbar(f_log, command=self.txt.yview)
        self.txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt.pack(fill="both", expand=True, padx=4, pady=4)
        self._btn(f_log, "Xoá log", self._clear_log)\
            .pack(anchor="e", padx=6, pady=(0, 6))

        # ---- Đường dẫn file backup đã chọn -----------------------------------
        self.file_lbl = tk.Label(root, text="", bg=C_BG, fg=C_DIM, font=("Menlo", 10))
        self.file_lbl.pack(fill="x", padx=12, pady=(0, 8))

    # ------------------------------------------------------------- helpers --
    def _set_status(self, text: str, color: str):
        self.root.after(0, lambda: self.status_lbl.config(
            text="● " + text, fg=color))

    def _set_scan(self, text: str, color: str = C_DIM):
        self.root.after(0, lambda: self.scan_lbl.config(text=text, fg=color))

    def logf(self, msg: str):
        line = f"[{_now()}] {msg}\n"

        def _append():
            self.txt.configure(state="normal")
            self.txt.insert("end", line)
            self.txt.see("end")
            self.txt.configure(state="disabled")
        self.root.after(0, _append)

    def _clear_log(self):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")

    def _copy_dkey(self):
        v = self.dkey_var.get().strip()
        if not v:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(v)
        self.logf("[i] Đã copy dkey vào clipboard.")

    def _reveal_result(self):
        p = getattr(self, "_last_result", None)
        if p:
            subprocess.run(["open", "-R", str(p)], check=False)

    def _preload_captured(self):
        cf = ZC.HERE / "captured_dkey.json"
        if cf.exists():
            try:
                import json
                d = json.loads(cf.read_text())
                if d.get("dkey"):
                    self.dkey_var.set(str(d["dkey"]))
                    self.logf(f"[i] Đã nạp dkey từ {cf.name}: {d['dkey']}")
            except Exception:
                pass

    # ------------------------------------------------ tài khoản đăng nhập ----
    def _check_account_async(self):
        threading.Thread(target=self._check_account_worker, daemon=True).start()

    def _check_account_worker(self):
        self._set_status("ĐANG KIỂM TRA TÀI KHOẢN", C_WARN)
        uid = ZC.detect_logged_in_uin()
        if uid:
            text = f"UID đang đăng nhập: {uid}"
            if self.dkey_var.get().strip() and self.dkey_var.get().strip() != uid:
                text += f"   (khác dkey đã lưu — backup có thể dùng dkey riêng)"
            self.root.after(0, lambda: (
                self.acc_lbl.config(text=text, fg=C_OK),
                self._set_status("SẴN SÀNG", C_DIM),
            ))
            self.logf(f"[i] {text}")
        else:
            self.root.after(0, lambda: (
                self.acc_lbl.config(
                    text="Không tìm thấy tài khoản Zalo nào trên máy "
                         "(Zalo chưa đăng nhập / chưa chạy?).", fg=C_ERR),
                self._set_status("SẴN SÀNG", C_DIM),
            ))
            self.logf("[!] Không tìm thấy tài khoản Zalo nào đang đăng nhập.")

    # ---------------------------------------------------------- quét key ----
    def start_scan(self):
        self.progress.start(12)
        self._set_status("ĐANG QUÉT...", C_ACCENT)
        self._set_scan("Đang tắt Zalo và mở lại qua proxy MITM...", C_WARN)
        self.logf("[*] Bắt đầu QUÉT KEY (proxy 127.0.0.1:%d)..." % PORT)
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_done_ui(self, ok: bool, msg: str, color: str):
        self.progress.stop()
        self._set_status("QUÉT THÀNH CÔNG" if ok else "QUÉT XONG", C_OK if ok else C_DIM)
        self._set_scan(msg, color)

    def _scan_worker(self):
        # Reset cờ bắt key cho lần quét mới
        ZC.DKEY_FOUND.clear()
        with ZC.LOCK:
            ZC.CAPTURED.clear()

        # Kiểm tra tài khoản Zalo đang đăng nhập trên máy
        self._set_scan("Đang đọc dữ liệu Zalo để xác định tài khoản...", C_WARN)
        local_uid = ZC.detect_logged_in_uin()
        if local_uid:
            self.root.after(0, lambda: self.acc_lbl.config(
                text=f"UID đang đăng nhập: {local_uid}", fg=C_OK))
            self.logf(f"[i] Tài khoản Zalo đang đăng nhập trên máy: UID = {local_uid}")
        else:
            self.logf("[!] Không tìm thấy tài khoản Zalo nào đang đăng nhập trên máy.")

        # Khởi động proxy
        self._set_scan("Khởi động proxy MITM...", C_WARN)
        try:
            ZC.ZaloProxyHandler.certs = ZC.CertFactory()
            server = ZC.QuietServer(("127.0.0.1", PORT), ZC.ZaloProxyHandler)
        except OSError as e:
            self._scan_done_ui(False, f"Không mở được port {PORT}: {e}", C_ERR)
            return
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.logf("[*] Proxy MITM đã sẵn sàng trên 127.0.0.1:%d" % PORT)

        # Mở lại Zalo đi qua proxy
        self._set_scan("Đang tắt Zalo cũ và mở lại qua proxy...\n"
                       "Đợi Zalo gọi API (login/keepalive/kickout) — tối đa 90 giây.", C_WARN)
        self._launch_zalo(ZALO_FLAGS)

        got = ZC.DKEY_FOUND.wait(timeout=90)

        with ZC.LOCK:
            dkey = ZC.CAPTURED.get("dkey")
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass

        # Trả Zalo về chế độ thường (không qua proxy)
        self._set_scan("Quét xong. Đang đưa Zalo về chế độ thường...", C_WARN)
        self._launch_zalo(None)

        if got and dkey:
            self.logf(f"[+] BẮT ĐƯỢC dkey: {dkey}")
            self.dkey_var.set(str(dkey))
            self._scan_done_ui(True, f"Đã bắt được dkey: {dkey}", C_OK)
            if self.backup_var.get():
                self.root.after(300, self.decrypt)
            return

        # Không bắt được qua proxy: thử luôn UID đăng nhập làm dkey
        if local_uid and self.backup_var.get():
            self.logf("[*] Proxy không bắt được key. Thử giải backup bằng "
                      f"UID đăng nhập {local_uid} ...")
            self._scan_done_ui(False,
                               "Không bắt được dkey qua proxy — "
                               f"đang thử UID {local_uid} làm key...", C_WARN)
            self.dkey_var.set(local_uid)
            self.root.after(200, self.decrypt)
        else:
            self._scan_done_ui(False,
                               "Không bắt được key trong 90s.\n"
                               "  • Kiểm tra Zalo đã đăng nhập và đang chạy.\n"
                               "  • Thử bấm QUÉT KEY lần nữa.\n"
                               "  • Hoặc nhập dkey tay rồi bấm GIẢI MÃ BACKUP.", C_ERR)

    def _launch_zalo(self, extra_args=None):
        # Force-kill toàn bộ tiến trình Zalo (osascript quit có thể không chết
        # hết helper => instance mới không nhận cờ proxy)
        subprocess.run(["pkill", "-f", "Zalo.app/Contents/MacOS"],
                       capture_output=True)
        subprocess.run(["pkill", "-f", "/Applications/Zalo.app"],
                       capture_output=True)
        # Đợi tiến trình chết hẳn
        for _ in range(20):
            r = subprocess.run(["pgrep", "-f", "/Applications/Zalo.app"],
                               capture_output=True)
            if r.returncode != 0:
                break
            time.sleep(0.3)
        time.sleep(0.5)
        cmd = ["open", "-na", ZALO_APP, "--args"]
        if extra_args:
            cmd += extra_args
        subprocess.run(cmd, check=False)

    # -------------------------------------------------------- chọn backup ----
    def browse_backup(self):
        p = filedialog.askopenfilename(
            title="Chọn file backup Zalo",
            filetypes=[("Backup Zalo", "*.zl.zip *.zip"), ("All files", "*.*")])
        if p:
            self.backup_var.set(p)
            self._show_backup_info(p)
            # Nếu đã có dkey thì giải luôn
            if self.dkey_var.get().strip():
                self.decrypt()

    def _show_backup_info(self, p: str):
        path = Path(p)
        if not path.exists():
            self.root.after(0, lambda: self.bk_info.config(
                text="File không tồn tại!", fg=C_ERR))
            return
        size = path.stat().st_size
        ver = "V2 (.zl.zip)" if path.name.endswith(".zl.zip") else "V1 (.zip)"
        info = (f"Đã chọn: {path.name} — {size/1024/1024:.2f} MB — "
                f"phiên bản {ver}")
        self.root.after(0, lambda: self.bk_info.config(text=info, fg=C_OK))
        self.file_lbl.config(text=str(path))

    # ---------------------------------------------------------- giải mã ------
    def decrypt(self):
        dkey = self.dkey_var.get().strip()
        if not dkey:
            messagebox.showwarning("Thiếu dkey",
                                   "Hãy bấm QUÉT KEY hoặc nhập dkey tay.")
            return
        backup = self.backup_var.get().strip()
        if not backup:
            messagebox.showwarning("Thiếu file", "Hãy chọn file backup Zalo.")
            return
        out_dir = Path(self.out_var.get().strip() or str(HERE))
        out_dir.mkdir(parents=True, exist_ok=True)

        self._set_status("ĐANG GIẢI MÃ", C_ACCENT)
        self.logf("[*] Giải mã %s bằng dkey=%s -> %s" % (
            Path(backup).name, dkey, out_dir / (Path(backup).stem + ".tar")))
        threading.Thread(
            target=self._decrypt_worker,
            args=(dkey, Path(backup), out_dir), daemon=True).start()

    def _decrypt_worker(self, dkey: str, backup: Path, out_dir: Path):
        try:
            tar = out_dir / (backup.stem + ".tar")
            if backup.suffix == ".zip" and backup.name.endswith(".zl.zip"):
                ZD.decrypt_backup_file_v2(backup, dkey, tar)
            else:
                ZD.decrypt_backup_file_v1(backup, dkey, tar)
            self._last_result = tar
            self.logf(f"[+] OK! Đã giải mã -> {tar}")
            self.root.after(0, lambda: (
                self.bk_info.config(
                    text=f"✅ Giải mã thành công: {tar.name} "
                         f"({tar.stat().st_size/1024/1024:.2f} MB)", fg=C_OK),
                self.reveal_btn.config(state="normal"),
                self._set_status("GIẢI MÃ THÀNH CÔNG", C_OK),
            ))
        except Exception as e:
            self.logf(f"[!] Lỗi giải mã: {e}")
            self.root.after(0, lambda: (
                self.bk_info.config(
                    text=f"❌ Giải mã thất bại: {e}\n"
                         "   Kiểm tra lại dkey — có thể backup thuộc "
                         "tài khoản/phiên khác.", fg=C_ERR),
                self._set_status("GIẢI MÃ THẤT BẠI", C_ERR),
            ))


def main():
    root = tk.Tk()
    ZaloKeyApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()