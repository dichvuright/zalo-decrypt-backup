// Giải mã file backup Zalo (V1 .zip / V2 .zl.zip) rồi trích TAR bên trong.
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use crate::crypto::{aes_cbc_decrypt, backup_v1_key_iv, backup_v2_key_iv};

/// Tìm vị trí TAR trong stream đã giải mã: magic "ustar" nằm ở offset 257
/// tính từ đầu mỗi khối TAR.
fn find_tar_start(plain: &[u8]) -> Option<usize> {
    if plain.len() < 262 {
        return None;
    }
    for p in 0..=(plain.len() - 262) {
        if &plain[p + 257..p + 262] == b"ustar" {
            return Some(p);
        }
    }
    None
}

fn sanitize_rel(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp.as_os_str().to_str() {
            Some(s) if s != "." && s != ".." && !s.is_empty() => out.push(s),
            _ => {}
        }
    }
    out
}

/// Giải nén 1 entry TAR ra thư mục đích. Trả về số file đã ghi.
fn unpack(plain: &[u8], tar_start: usize, out_dir: &Path) -> Result<usize> {
    fs::create_dir_all(out_dir)?;
    let mut ar = tar::Archive::new(Cursor::new(&plain[tar_start..]));
    let mut count = 0;
    for entry in ar.entries()? {
        let mut entry = match entry {
            Ok(e) => e,
            // Hết TAR hợp lệ (thường gặp byte rác AES padding cuối stream)
            Err(_) => break,
        };
        let rel = match entry.path() {
            Ok(p) => sanitize_rel(&p),
            Err(_) => break,
        };
        if rel.as_os_str().is_empty() {
            break;
        }
        let dest = out_dir.join(&rel);
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            fs::create_dir_all(&dest)?;
            continue;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::File::create(&dest)?;
        std::io::copy(&mut entry, &mut file)?;
        count += 1;
    }
    Ok(count)
}

/// Thử từng cặp khóa theo phiên bản; ưu tiên theo phần mở rộng file.
pub fn decrypt_backup(path: &Path, dkey: &str, out_dir: &Path) -> Result<usize> {
    let ct = fs::read(path).with_context(|| format!("không đọc được {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    let v2_first = name.ends_with(".zl.zip") || name.ends_with(".zl");

    let mut attempts: Vec<(&str, Vec<u8>, Vec<u8>)> = Vec::new();
    if let Ok((k, iv)) = backup_v2_key_iv(dkey) {
        attempts.push(("V2", k, iv));
    }
    let (k1, iv1) = backup_v1_key_iv(dkey);
    attempts.push(("V1", k1, iv1));
    if v2_first {
        attempts.reverse();
    }

    let mut last_err = String::new();
    for (ver, key, iv) in attempts {
        // AES-CBC cần ciphertext bội của 16
        let n = ct.len() - (ct.len() % 16);
        let plain = match aes_cbc_decrypt(&key, &iv, &ct[..n]) {
            Ok(p) => p,
            Err(e) => {
                last_err = format!("{ver}: giải mã lỗi: {e}");
                continue;
            }
        };
        match find_tar_start(&plain) {
            Some(start) => {
                let count = unpack(&plain, start, out_dir)?;
                eprintln!("[+] Khớp backup {ver}: TAR tại offset {start}, trích {count} file");
                return Ok(count);
            }
            None => {
                last_err =
                    format!("{ver}: giải mã chạy nhưng không tìm thấy TAR (sai dkey?)");
            }
        }
    }
    bail!("Không giải được backup: {last_err}");
}

/// Liệt kê file trong thư mục đã trích, kèm kiểm tra còn bị mã hoá không
/// (file nào vẫn còn magic lạ / không đọc được text thì đánh dấu).
pub fn list_extracted(out_dir: &Path) -> Result<()> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        for e in fs::read_dir(dir)? {
            let p = e?.path();
            if p.is_dir() {
                walk(&p, base, out)?;
            } else {
                out.push(p);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(out_dir, out_dir, &mut files)?;
    files.sort();
    println!("[*] Nội dung giải nén tại {} ({} file):", out_dir.display(), files.len());
    let mut still_encrypted = 0;
    for f in &files {
        let rel = f.strip_prefix(out_dir).unwrap_or(f);
        let head = {
            let mut buf = [0u8; 4];
            match fs::File::open(f).and_then(|mut h| {
                h.read(&mut buf)?;
                Ok(buf)
            }) {
                Ok(b) => b,
                Err(_) => [0; 4],
            }
        };
        // magic thông dụng: ZIP/PNG/JPEG/SQLite/text-JSON
        let known = (head[..2] == *b"PK")
            || (head == [0x89, 0x50, 0x4E, 0x47])
            || (head[..2] == [0xFF, 0xD8])
            || (head == [0x53, 0x51, 0x4C, 0x69])
            || (head[0] == b'{')
            || (head[0] == b'[');
        let meta = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        if known {
            println!("    {:>10}  {}", meta, rel.display());
        } else {
            still_encrypted += 1;
            println!(
                "    {:>10}  {}  [magic {:02x?} — có thể vẫn mã hoá/binary]",
                meta,
                rel.display(),
                &head[..2.min(head.len())]
            );
        }
    }
    if still_encrypted == 0 {
        println!("[+] Tất cả file đều ở định dạng chuẩn, không còn lớp mã hoá nào khác.");
    } else {
        println!(
            "[!] {still_encrypted} file có magic lạ (thường là .jxl/.dat nội bộ Zalo — Zalo lưu nguyên bản, không mã hoá thêm)."
        );
    }
    Ok(())
}