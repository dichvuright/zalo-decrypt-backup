// GUI eframe/egui: mở app → bấm "Quét máy" → tự dò path Zalo,
// bắt dkey qua proxy MITM, tự giải mã backup và đọc tin nhắn .zdb.
use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use crate::{extract, proxy, reader, scan};

/// Sự kiện gửi từ các thread nền về GUI.
enum Event {
    Log(String),
    Scanned(scan::ScanResult),
    Dkey(String),
    /// Kết quả giải mã + preview tin nhắn (dòng văn bản)
    Work(Vec<String>),
    /// Proxy đã dừng (lỗi hoặc kết thúc)
    Stopped(String),
}

/// Thư mục trích xuất mặc định: <tên_backup>_extracted cạnh file backup.
fn default_out(backup: &Path) -> PathBuf {
    let stem = backup
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("backup");
    backup
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("{stem}_extracted"))
}

/// Đi hết thư mục, ghi "  <kích thước>  <đường dẫn tương đối>" vào `lines`.
fn list_files(out_dir: &Path, lines: &mut Vec<String>) {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, base, out);
                } else {
                    out.push(p);
                }
            }
        }
    }
    let mut files = Vec::new();
    walk(out_dir, out_dir, &mut files);
    files.sort();
    lines.push(format!("[*] Nội dung tại {} ({} file):", out_dir.display(), files.len()));
    for f in &files {
        let rel = f.strip_prefix(out_dir).unwrap_or(f);
        let meta = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        lines.push(format!("  {meta:>10}  {}", rel.display()));
    }
}

fn collect_zdb(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_zdb(&p, out);
            } else if p
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_lowercase().ends_with(".zdb"))
                .unwrap_or(false)
            {
                out.push(p);
            }
        }
    }
}

/// Giải mã 1 file backup rồi sinh danh sách kết quả (file + preview tin nhắn).
fn run_decrypt(backup: &Path, dkey: &str) -> anyhow::Result<Vec<String>> {
    let out = default_out(backup);
    let mut lines = Vec::new();
    let n = extract::decrypt_backup(backup, dkey, &out)?;
    lines.push(format!("[+] Đã trích {n} file vào {}", out.display()));
    list_files(&out, &mut lines);
    let mut zdb = Vec::new();
    collect_zdb(&out, &mut zdb);
    for f in zdb.iter().take(5) {
        lines.push(format!("\n=== {} ===", f.display()));
        lines.extend(reader::preview_zdb(f, 15)?);
    }
    Ok(lines)
}

/// Cài phông chữ hệ thống (Segoe UI / Helvetica / DejaVu...) để tiếng Việt
/// có dấu hiển thị chuẩn + giao diện gần với native của từng OS.
fn install_fonts(ctx: &egui::Context) {
    let (prop, mono): (Vec<&str>, Vec<&str>) = match std::env::consts::OS {
        "windows" => (
            vec!["C:\\Windows\\Fonts\\segoeui.ttf"],
            vec!["C:\\Windows\\Fonts\\consola.ttf"],
        ),
        "macos" => (
            vec![
                "/System/Library/Fonts/Helvetica.ttc",
                "/System/Library/Fonts/Supplemental/Arial.ttf",
                "/System/Library/Fonts/SFNS.ttf",
            ],
            vec![
                "/System/Library/Fonts/SFNSMono.ttf",
                "/System/Library/Fonts/Menlo.ttc",
            ],
        ),
        _ => (
            vec![
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                "/usr/share/fonts/TTF/DejaVuSans.ttf",
            ],
            vec![
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            ],
        ),
    };
    let mut fonts = egui::FontDefinitions::default();
    for (paths, family, key) in [
        (prop, egui::FontFamily::Proportional, "ui_prop"),
        (mono, egui::FontFamily::Monospace, "ui_mono"),
    ] {
        let bytes = paths.iter().find_map(|p| std::fs::read(p).ok());
        if let Some(bytes) = bytes {
            fonts
                .font_data
                .insert(key.to_string(), egui::FontData::from_owned(bytes));
            if let Some(f) = fonts.families.get_mut(&family) {
                f.insert(0, key.to_string());
            }
        }
    }
    ctx.set_fonts(fonts);

    // Style sáng, bo góc kiểu native
    let mut visuals = egui::Visuals::light();
    visuals.window_rounding = egui::Rounding::same(8.0);
    ctx.set_visuals(visuals);
}

struct App {
    rx: Receiver<Event>,
    tx: Sender<Event>,
    fonts_ok: bool,
    proxy_running: bool,
    scanned: Option<scan::ScanResult>,
    backups: Vec<PathBuf>,
    backup_idx: usize,
    dkey: String,
    dkey_input: String,
    log: Vec<String>,
    output: Vec<String>,
    busy: bool,
}

impl App {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            rx,
            tx: tx.clone(),
            fonts_ok: false,
            proxy_running: false,
            scanned: None,
            backups: Vec::new(),
            backup_idx: 0,
            dkey: String::new(),
            dkey_input: String::new(),
            log: vec!["Sẵn sàng — bấm \"Quét máy\".".to_string()],
            output: Vec::new(),
            busy: false,
        }
    }

    /// Bước 1: dò path Zalo trên máy này.
    fn do_scan(&mut self) {
        self.busy = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = scan::scan();
            let _ = tx.send(Event::Log(format!(
                "[scan] OS={} — {} thư mục app, {} file backup, {} file .zdb",
                res.os,
                res.app_dirs.len(),
                res.backups.len(),
                res.zdb.len()
            )));
            let _ = tx.send(Event::Scanned(res));
        });
    }

    /// Bước 2: chạy proxy MITM, bắt dkey từ traffic Zalo.
    fn start_capture(&mut self) {
        if self.proxy_running {
            return;
        }
        let ca = std::env::current_dir()
            .map(|d| d.join("zkc_ca.pem"))
            .unwrap_or_else(|_| PathBuf::from("zkc_ca.pem"));
        let (sink_tx, sink_rx) = mpsc::channel::<String>();
        let tx = self.tx.clone();
        let ca2 = ca.clone();
        thread::spawn(move || {
            let r = proxy::run("127.0.0.1", 8888, &ca2, sink_tx);
            let _ = tx.send(Event::Stopped(match r {
                Ok(_) => "proxy dừng".to_string(),
                Err(e) => format!("proxy lỗi: {e}"),
            }));
        });
        // Forward dkey từ proxy sang GUI
        let tx2 = self.tx.clone();
        thread::spawn(move || {
            while let Ok(d) = sink_rx.recv() {
                let _ = tx2.send(Event::Dkey(d));
            }
        });
        self.proxy_running = true;
        self.log.push(format!(
            "[proxy] đang chạy 127.0.0.1:8888 — hãy mở Zalo / thao tác đồng bộ để bắt dkey. CA: {}",
            ca.display()
        ));
    }

    /// Bước 3: bắt được dkey → tự giải backup đầu tiên (hoặc đang chọn).
    fn spawn_decrypt(&mut self, backup: PathBuf, dkey: String) {
        self.busy = true;
        let tx = self.tx.clone();
        thread::spawn(move || match run_decrypt(&backup, &dkey) {
            Ok(lines) => {
                let _ = tx.send(Event::Work(lines));
            }
            Err(e) => {
                let _ = tx.send(Event::Log(format!("[!] Giải mã lỗi: {e}")));
            }
        });
    }

    fn poll_events(&mut self) {
        let mut dkey: Option<String> = None;
        loop {
            match self.rx.try_recv() {
                Ok(Event::Log(s)) => self.log.push(s),
                Ok(Event::Scanned(res)) => {
                    self.backups = res.backups.clone();
                    self.backup_idx = 0;
                    self.scanned = Some(res);
                    self.busy = false;
                }
                Ok(Event::Dkey(d)) => dkey = Some(d),
                Ok(Event::Work(lines)) => {
                    self.output = lines;
                    self.busy = false;
                }
                Ok(Event::Stopped(s)) => {
                    self.log.push(format!("[proxy] {s}"));
                    self.proxy_running = false;
                }
                Err(_) => break,
            }
        }
        if let Some(d) = dkey {
            self.log.push(format!("[+] BẮT ĐƯỢC dkey: {d}"));
            self.dkey = d.clone();
            self.dkey_input = d;
            if let Some(b) = self.backups.get(self.backup_idx).cloned() {
                self.log.push(format!("[*] Tự động giải {}", b.display()));
                self.spawn_decrypt(b, self.dkey.clone());
            } else {
                self.log.push("[!] Chưa có file backup nào — bấm Quét lại hoặc chọn file thủ công.".to_string());
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.fonts_ok {
            install_fonts(ctx);
            self.fonts_ok = true;
        }
        let had_events = {
            // poll trước khi vẽ
            let before = self.log.len() + self.output.len();
            self.poll_events();
            self.log.len() + self.output.len() != before || self.busy
        };

        // Thanh công cụ trên cùng
        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.heading("Zalo Key Capture");
                ui.add_space(12.0);
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Quét máy"))
                    .clicked()
                {
                    self.do_scan();
                }
                if ui
                    .add_enabled(!self.proxy_running && !self.busy, egui::Button::new("Bắt dkey"))
                    .clicked()
                {
                    self.start_capture();
                }
                let can_decrypt = !self.busy
                    && !self.dkey_input.trim().is_empty()
                    && self.backups.get(self.backup_idx).is_some();
                if ui.add_enabled(can_decrypt, egui::Button::new("Giải mã")).clicked() {
                    if let Some(b) = self.backups.get(self.backup_idx).cloned() {
                        self.spawn_decrypt(b, self.dkey_input.trim().to_string());
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(8.0);
                    if self.busy {
                        ui.colored_label(egui::Color32::from_rgb(180, 120, 0), "Đang xử lý…");
                    } else if self.proxy_running {
                        ui.colored_label(egui::Color32::from_rgb(0, 90, 200), "Proxy :8888 đang chạy");
                    } else if !self.dkey.is_empty() {
                        ui.colored_label(egui::Color32::from_rgb(0, 130, 60), "Đã có dkey");
                    }
                });
            });
        });

        // Ô nhập dkey dưới cùng
        egui::TopBottomPanel::bottom("dkey_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.label("dkey:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.dkey_input)
                        .hint_text("tự điền khi bắt được, hoặc dán thủ công"),
                );
            });
        });

        // Cột trái: kết quả quét
        egui::SidePanel::left("scan")
            .resizable(true)
            .default_width(340.0)
            .show(ctx, |ui| {
                ui.strong("Kết quả quét");
                ui.separator();
                let Some(res) = &self.scanned else {
                    ui.label("Chưa quét — bấm \"Quét máy\".");
                    return;
                };
                ui.label(format!("OS: {}", res.os));
                egui::ScrollArea::vertical()
                    .max_height(150.0)
                    .show(ui, |ui| {
                        for d in &res.app_dirs {
                            ui.label(egui::RichText::new(d.display().to_string()).small().weak());
                        }
                    });
                ui.separator();
                ui.strong(format!("Backup ({} file):", self.backups.len()));
                if self.backups.is_empty() {
                    ui.label(
                        egui::RichText::new("Chưa thấy file backup — vào Zalo PC bấm \"Sao lưu\" rồi Quét lại.").small(),
                    );
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (i, b) in self.backups.iter().enumerate() {
                        if ui
                            .selectable_label(i == self.backup_idx, b.display().to_string())
                            .clicked()
                        {
                            self.backup_idx = i;
                        }
                    }
                });
                ui.separator();
                ui.strong(format!("File .zdb: {}", res.zdb.len()));
            });

        // Giữa: nhật ký + kết quả giải mã
        egui::CentralPanel::default().show(ctx, |ui| {
            let avail = ui.available_height();
            ui.strong("Nhật ký");
            egui::ScrollArea::vertical()
                .stick_to_bottom(true)
                .max_height(avail * 0.35)
                .show(ui, |ui| {
                    for l in &self.log {
                        ui.label(l);
                    }
                });
            ui.separator();
            ui.add_space(6.0);
            ui.strong("Kết quả giải mã / tin nhắn");
            egui::ScrollArea::vertical().show(ui, |ui| {
                for l in &self.output {
                    ui.monospace(l);
                }
            });
        });

        if had_events {
            ctx.request_repaint();
        }
    }
}

/// Mở cửa sổ GUI.
pub fn start() -> anyhow::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 700.0])
            .with_title("Zalo Key Capture"),
        ..Default::default()
    };
    eframe::run_native("zkc", opts, Box::new(|_cc| Ok(Box::new(App::new()))))
        .map_err(|e| anyhow::anyhow!("{e}"))
}