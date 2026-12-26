// Tự dò đường dẫn Zalo theo hệ điều hành (Windows/macOS/Linux):
// thư mục ứng dụng, file backup (.zl.zip/.zip) và file tin nhắn .zdb.
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct ScanResult {
    /// Hệ điều hành hiện tại (windows/macos/linux/...)
    pub os: &'static str,
    /// Các thư mục ứng dụng Zalo tìm thấy
    pub app_dirs: Vec<PathBuf>,
    /// Các file backup Zalo (.zl.zip, *zalo*.zip, ...)
    pub backups: Vec<PathBuf>,
    /// Các file tin nhắn .zdb
    pub zdb: Vec<PathBuf>,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Các thư mục ứng dụng Zalo phổ biến trên Windows / macOS.
fn candidate_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        let appdata = PathBuf::from(appdata);
        dirs.push(appdata.join("ZaloPC"));
        dirs.push(appdata.join("Zalo"));
        dirs.push(appdata.join("zalo"));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        dirs.push(local.join("Zalo"));
        dirs.push(local.join("Programs").join("Zalo"));
    }
    if let Some(h) = home_dir() {
        if std::env::consts::OS == "macos" {
            let support = h.join("Library").join("Application Support");
            dirs.push(support.join("ZaloPC"));
            dirs.push(support.join("Zalo"));
            dirs.push(support.join("zalo"));
            dirs.push(h.join("Library").join("Containers").join("tw.zalo.appmac"));
            dirs.push(h.join("Library").join("Containers").join("ZaloPC"));
        }
        dirs.push(h.join("ZaloPC"));
    }
    dirs.retain(|d| d.is_dir());
    dirs
}

fn is_backup(name: &str) -> bool {
    let n = name.to_lowercase();
    n.ends_with(".zl.zip")
        || n.ends_with(".zl")
        || (n.ends_with(".zip") && n.contains("zalo"))
}

/// Dò đệ quy file backup + .zdb, giới hạn độ sâu để không quét quá lâu.
fn walk(
    root: &Path,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
    backups: &mut Vec<PathBuf>,
    zdb: &mut Vec<PathBuf>,
) {
    if depth > 6 {
        return;
    }
    let entries = match fs::read_dir(root) {
        Ok(e) => e,
        Err(_) => return,
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, depth + 1, seen, backups, zdb);
        } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if seen.contains(&p) {
                continue;
            }
            let lower = name.to_lowercase();
            if is_backup(&lower) {
                seen.insert(p.clone());
                backups.push(p);
            } else if lower.ends_with(".zdb") {
                seen.insert(p.clone());
                zdb.push(p);
            }
        }
    }
}

/// Quét toàn bộ: thư mục app Zalo + file backup + file .zdb.
pub fn scan() -> ScanResult {
    let mut res = ScanResult {
        os: std::env::consts::OS,
        ..Default::default()
    };
    res.app_dirs = candidate_dirs();
    let mut seen = HashSet::new();
    let mut roots: Vec<(PathBuf, usize)> = res.app_dirs.iter().map(|d| (d.clone(), 0)).collect();
    if let Some(h) = home_dir() {
        roots.push((h.join("Downloads"), 0));
        // Home chỉ quét ~2 cấp (độ sâu bắt đầu từ 5) cho nhanh
        roots.push((h, 5));
    }
    for (root, start) in roots {
        walk(&root, start, &mut seen, &mut res.backups, &mut res.zdb);
    }
    res
}