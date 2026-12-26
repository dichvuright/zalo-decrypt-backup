// Đọc file .zdb của Zalo: mỗi dòng là 1 object JSON (NDJSON).
use anyhow::Result;
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Các trường hay gặp trong message.zdb / conversation.zdb — ưu tiên hiển thị.
const KEYS: &[&str] = &[
    "tid", "msgId", "id", "clientId", "from", "fromId", "to", "toId", "toid", "type", "msgType",
    "contentType", "content", "content1", "content2", "data", "ts", "createdAt", "createTime",
    "createTimeMs", "date", "time", "ctime", "mss", "uid",
];

fn short_val(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let s = s.replace('\n', " ");
    if s.chars().count() > 120 {
        format!("{}…", s.chars().take(120).collect::<String>())
    } else {
        s
    }
}

fn summarize(v: &Value, raw: bool) -> String {
    if raw {
        return short_val(v);
    }
    let mut parts = Vec::new();
    if let Value::Object(map) = v {
        for k in KEYS {
            if let Some(val) = map.get(*k) {
                let s = short_val(val);
                if !s.is_empty() {
                    parts.push(format!("{k}={s}"));
                }
            }
        }
    }
    if parts.is_empty() {
        short_val(v)
    } else {
        parts.join(" | ")
    }
}

/// Đọc 1 file .zdb, in tóm tắt từng dòng. Trả về số dòng đã đọc.
pub fn read_zdb(path: &Path, limit: Option<usize>, raw: bool) -> Result<usize> {
    let f = File::open(path)?;
    let reader = BufReader::new(f);
    let mut idx = 0usize;
    let mut printed = 0usize;
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        idx += 1;
        if let Some(l) = limit {
            if printed >= l {
                break;
            }
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(v) => {
                println!("#{:<6} {}", idx, summarize(&v, raw));
                printed += 1;
            }
            Err(_) => {
                println!("#{:<6} [không phải JSON] {}", idx, {
                    let s: String = line.chars().take(160).collect();
                    s
                });
                printed += 1;
            }
        }
    }
    Ok(idx)
}

/// Trả về N dòng tóm tắt đầu tiên của file .zdb (dùng cho GUI, không in ra stdout).
pub fn preview_zdb(path: &Path, limit: usize) -> Result<Vec<String>> {
    let f = File::open(path)?;
    let reader = BufReader::new(f);
    let mut out = Vec::new();
    let mut total = 0usize;
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        total += 1;
        if out.len() >= limit {
            break;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(v) => out.push(summarize(&v, false)),
            Err(_) => out.push(line.chars().take(160).collect()),
        }
    }
    out.push(format!("--- {total} dòng ---"));
    Ok(out)
}

/// Đọc 1 hoặc nhiều đường dẫn: file hoặc thư mục (quét đệ quy *.zdb).
pub fn read_paths(paths: &[PathBuf], limit: Option<usize>, raw: bool) -> Result<()> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in paths {
        if p.is_dir() {
            collect_zdb(p, &mut files)?;
        } else {
            files.push(p.clone());
        }
    }
    if files.is_empty() {
        anyhow::bail!("không tìm thấy file .zdb nào");
    }
    for f in files {
        println!("\n=== {} ===", f.display());
        let n = read_zdb(&f, limit, raw)?;
        println!("--- {} dòng ---", n);
    }
    Ok(())
}

fn collect_zdb(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() {
            collect_zdb(&p, out)?;
        } else if p
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_lowercase().ends_with(".zdb"))
            .unwrap_or(false)
        {
            out.push(p);
        }
    }
    Ok(())
}