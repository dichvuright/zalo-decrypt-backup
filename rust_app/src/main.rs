mod crypto;
mod extract;
mod gui;
mod proxy;
mod reader;
mod scan;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

#[derive(Parser)]
#[command(name = "zkc", version, about = "Zalo Key Capture: proxy MITM bắt dkey + giải backup + đọc .zdb")]
struct Cli {
    #[command(subcommand)]
    /// Không truyền gì = mở GUI (quét + bắt dkey + giải mã tự động)
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Chạy proxy MITM, bắt dkey từ traffic Zalo (Zalo phải đi qua proxy này)
    Proxy {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8888)]
        port: u16,
        /// File backup (.zl.zip/.zip) — bắt được dkey xong giải luôn
        #[arg(long)]
        backup: Option<PathBuf>,
        /// Chỉ bắt dkey, không cần CA tin cậy (bỏ qua nếu client không kiểm tra)
        #[arg(long, default_value = "zkc_ca.pem")]
        ca_out: PathBuf,
    },
    /// Giải mã file backup Zalo bằng dkey đã biết
    Decrypt {
        backup: PathBuf,
        dkey: String,
        /// Thư mục đích (mặc định <tên>_extracted cạnh file)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Đọc nội dung file .zdb (NDJSON) — nhận file hoặc thư mục
    Read {
        paths: Vec<PathBuf>,
        /// In tối đa N dòng/file
        #[arg(long)]
        limit: Option<usize>,
        /// In nguyên dòng JSON thay vì tóm tắt
        #[arg(long)]
        raw: bool,
    },
}

fn default_out(backup: &PathBuf) -> PathBuf {
    let stem = backup
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("backup");
    backup
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .join(format!("{stem}_extracted"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        None => gui::start()?,
        Some(Cmd::Proxy {
            host,
            port,
            backup,
            ca_out,
        }) => {
            let (tx, rx) = mpsc::channel::<String>();
            let ca_out2 = ca_out.clone();
            let host2 = host.clone();
            let handle = thread::spawn(move || proxy::run(&host2, port, &ca_out2, tx));
            println!("[*] Đang chờ bắt dkey… (đảm bảo Zalo đi qua proxy {host}:{port})");
            let dkey = match rx.recv() {
                Ok(d) => d,
                Err(_) => {
                    handle.join().unwrap_or_else(|e| {
                        Err(anyhow::anyhow!("proxy thread panic: {e:?}"))
                    })?;
                    unreachable!()
                }
            };
            println!("[+] BẮT ĐƯỢC dkey: {dkey}");
            println!("[*] Đã ghi CA: {}", ca_out.display());
            std::fs::write(
                "captured_dkey.json",
                format!("{{\"dkey\": \"{dkey}\"}}\n"),
            )?;
            println!("[*] Đã lưu captured_dkey.json");
            if let Some(b) = backup {
                let out = default_out(&b);
                let n = extract::decrypt_backup(&b, &dkey, &out)?;
                println!("[+] Đã trích {n} file vào {}", out.display());
                extract::list_extracted(&out)?;
            }
        }
        Some(Cmd::Decrypt { backup, dkey, out }) => {
            let out = out.unwrap_or_else(|| default_out(&backup));
            let n = extract::decrypt_backup(&backup, &dkey, &out)?;
            println!("[+] Đã trích {n} file vào {}", out.display());
            extract::list_extracted(&out)?;
        }
        Some(Cmd::Read { paths, limit, raw }) => {
            reader::read_paths(&paths, limit, raw)?;
        }
    }
    Ok(())
}