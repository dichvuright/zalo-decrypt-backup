// MITM proxy thuần Rust: chặn CONNECT, TLS server-side bằng chứng chỉ tự ký,
// bắt request Zalo và giải response để tìm `dkey`.
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use flate2::read::GzDecoder;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    client::ClientConnection,
    crypto::{
        ring,
        ring::sign::any_supported_type,
        verify_tls12_signature, verify_tls13_signature, CryptoProvider,
    },
    ClientConfig, Connection, SignatureScheme,
};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;

use crate::crypto::{aes_cbc_decrypt, b64_decode_maybe_urlencoded, derive_login_enk};

// ---------------------------------------------------------------------------
// HTTP thô
// ---------------------------------------------------------------------------

pub struct Head {
    pub raw: Vec<u8>, // gồm cả CRLF kết thúc header
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
}

fn read_head<R: BufRead>(r: &mut R) -> Result<Head> {
    let mut raw = Vec::new();
    let mut headers = HashMap::new();
    let mut first = true;
    let mut method = String::new();
    let mut target = String::new();
    loop {
        let mut line = Vec::new();
        let n = r.read_until(b'\n', &mut line)?;
        if n == 0 {
            bail!("socket đóng khi đọc HTTP head");
        }
        raw.extend_from_slice(&line);
        let trimmed = String::from_utf8_lossy(&line);
        let t = trimmed.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if first {
            let mut parts = t.split_whitespace();
            method = parts.next().unwrap_or("").to_string();
            target = parts.next().unwrap_or("").to_string();
            first = false;
        } else if let Some((k, v)) = t.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    Ok(Head {
        raw,
        method,
        target,
        headers,
    })
}

fn read_body<R: BufRead>(
    r: &mut R,
    headers: &HashMap<String, String>,
    is_response: bool,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let te = headers
        .get("transfer-encoding")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if te.contains("chunked") {
        loop {
            let mut line = Vec::new();
            r.read_until(b'\n', &mut line)?;
            let size_str = String::from_utf8_lossy(&line)
                .trim()
                .split(';')
                .next()
                .unwrap_or("")
                .to_string();
            let size = usize::from_str_radix(size_str.trim(), 16)?;
            if size == 0 {
                break;
            }
            let off = body.len();
            body.resize(off + size, 0);
            r.read_exact(&mut body[off..])?;
            let mut cr = [0u8; 2];
            let _ = r.read_exact(&mut cr);
        }
    } else if let Some(cl) = headers.get("content-length") {
        let n: usize = cl.trim().parse()?;
        body.resize(n, 0);
        r.read_exact(&mut body[..])?;
    } else if is_response {
        r.read_to_end(&mut body)?;
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// TLS stream bọc trên TcpStream (chia sẻ Connection qua Arc<Mutex>)
// ---------------------------------------------------------------------------

pub struct TlsStream {
    conn: Arc<Mutex<Connection>>,
    sock: TcpStream,
    plain: Vec<u8>,
}

impl TlsStream {
    fn new(sock: TcpStream, conn: Connection) -> Self {
        Self {
            conn: Arc::new(Mutex::new(conn)),
            sock,
            plain: Vec::new(),
        }
    }

    /// Chia sẻ connection cho luồng đọc/ghi độc lập (BufReader + writer riêng).
    fn split(&mut self) -> Self {
        let mut s = Self {
            conn: self.conn.clone(),
            sock: self.sock.try_clone().expect("clone stream"),
            plain: Vec::new(),
        };
        s.sock
            .set_read_timeout(None)
            .expect("clear read timeout");
        s.sock
            .set_write_timeout(None)
            .expect("clear write timeout");
        s
    }

    /// Chạy bắt tay TLS đến khi hoàn tất.
    fn handshake(&mut self) -> Result<()> {
        self.sock
            .set_read_timeout(Some(std::time::Duration::from_secs(15)))?;
        self.sock
            .set_write_timeout(Some(std::time::Duration::from_secs(15)))?;
        {
            let mut conn = self.conn.lock().unwrap();
            while conn.is_handshaking() {
                // Gửi nốt flight đang chờ (ClientHello / Finished...) TRƯỚC khi đọc
                if conn.wants_write() {
                    conn.write_tls(&mut self.sock)?;
                }
                match conn.read_tls(&mut self.sock) {
                    Ok(0) => bail!("kết nối đóng khi đang bắt tay TLS"),
                    Ok(_) => {
                        if let Err(e) = conn.process_new_packets() {
                            bail!("TLS handshake: {}", e);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                if conn.is_handshaking() || conn.wants_write() {
                    conn.write_tls(&mut self.sock)?;
                }
            }
            // Xử lý nốt record cuối (ví dụ Finished từ client)
            if !conn.is_handshaking() {
                let _ = conn.process_new_packets();
            }
        }
        // Hết bắt tay → trả socket về blocking để phần đọc/ghi sau này chờ bình thường
        self.sock.set_read_timeout(None)?;
        self.sock.set_write_timeout(None)?;
        Ok(())
    }
}

trait TryClone: Sized {
    fn try_clone_stream(&self) -> Option<Self>;
}
impl TryClone for TcpStream {
    fn try_clone_stream(&self) -> Option<Self> {
        TcpStream::try_clone(self).ok()
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if !self.plain.is_empty() {
                let n = self.plain.len().min(buf.len());
                buf[..n].copy_from_slice(&self.plain[..n]);
                self.plain.drain(..n);
                return Ok(n);
            }
            let mut conn = self.conn.lock().unwrap();
            match conn.read_tls(&mut self.sock) {
                Ok(0) => return Ok(0),
                Ok(_) => {
                    if let Err(e) = conn.process_new_packets() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            e.to_string(),
                        ));
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                }
                Err(e) => match e.kind() {
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    }
                    _ => return Err(e),
                },
            }
            let mut tmp = vec![0u8; 16384];
            match conn.reader().read(&mut tmp) {
                Ok(n) if n > 0 => self.plain.extend_from_slice(&tmp[..n]),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock) => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut conn = self.conn.lock().unwrap();
        let n = conn.writer().write(buf)?;
        loop {
            match conn.write_tls(&mut self.sock) {
                Ok(_) => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
        conn.process_new_packets().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::ConnectionAborted, e.to_string())
        })?;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let mut conn = self.conn.lock().unwrap();
        loop {
            match conn.write_tls(&mut self.sock) {
                Ok(_) => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
        conn.process_new_packets().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::ConnectionAborted, e.to_string())
        })?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Chứng chỉ: CA tự ký sinh lúc chạy, lá ký theo hostname
// ---------------------------------------------------------------------------

struct CertStore {
    ca_pem: String,
    cache: HashMap<String, Arc<CertifiedKey>>,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn parse_certified_key(pem: &str) -> Result<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut pem.as_bytes()).collect::<std::result::Result<_, _>>()?;
    let key_pem = rustls_pemfile::private_key(&mut pem.as_bytes())?
        .context("không đọc được private key từ PEM")?;
    let signing_key = any_supported_type(&key_pem)?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

impl CertStore {
    fn new() -> Result<Self> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_pem = format!("{}{}", ca_cert.pem(), ca_key.serialize_pem());
        Ok(Self {
            ca_pem,
            cache: HashMap::new(),
        })
    }

    fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    fn leaf(&mut self, hostname: &str) -> Result<Arc<CertifiedKey>> {
        if let Some(c) = self.cache.get(hostname) {
            return Ok(c.clone());
        }
        let host = hostname.split(':').next().unwrap_or(hostname);
        let host = if host.is_empty() { "localhost" } else { host };

        // SAN: tên miền (nếu không phải IP), wildcard, localhost
        let mut san: Vec<String> = Vec::new();
        if host.parse::<std::net::IpAddr>().is_err() {
            san.push(host.to_string());
            san.push(format!("*.{host}"));
        }
        san.push("localhost".to_string());

        let mut params = CertificateParams::new(san)?;

        // CA tạm để ký lá
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        // KeyPair riêng cho lá (private key dùng để ký khi bắt tay TLS)
        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &ca_cert, &ca_key)?;
        // PEM phải chứa private key của lá để rustls dùng làm signing key
        let pem = format!("{}{}", leaf_cert.pem(), leaf_key.serialize_pem());
        let ck = parse_certified_key(&pem)?;
        self.cache.insert(hostname.to_string(), ck.clone());
        Ok(ck)
    }
}

// ---------------------------------------------------------------------------
// Verifier bỏ qua kiểm tra cert (khi proxy bắt tay lên server thật)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NoVerify;

const NOVERIFY_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
];

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        NOVERIFY_SCHEMES.to_vec()
    }
}

#[derive(Debug)]
struct StaticResolver(Arc<CertifiedKey>);
impl rustls::server::ResolvesServerCert for StaticResolver {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn client_config() -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn server_stream(sock: TcpStream, ck: Arc<CertifiedKey>) -> Result<TlsStream> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(StaticResolver(ck)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut ts = TlsStream::new(
        sock,
        Connection::Server(rustls::server::ServerConnection::new(Arc::new(cfg))?),
    );
    ts.handshake()?;
    Ok(ts)
}

fn client_stream(host: &str, port: u16, cfg: Arc<ClientConfig>) -> Result<TlsStream> {
    let sock = TcpStream::connect((host, port))?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(15)))?;
    sock.set_write_timeout(Some(std::time::Duration::from_secs(15)))?;
    let sni = ServerName::try_from(host.to_string())?;
    let mut ts = TlsStream::new(
        sock.try_clone().unwrap(),
        Connection::Client(ClientConnection::new(cfg, sni)?),
    );
    ts.handshake()?;
    Ok(ts)
}

// ---------------------------------------------------------------------------
// Trích dkey từ request/response
// ---------------------------------------------------------------------------

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(v) => {
                    out.push(v);
                    i += 3;
                }
                Err(_) => {
                    out.push(bytes[i]);
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(target: &str, name: &str) -> String {
    let q = match target.find('?') {
        Some(i) => &target[i + 1..],
        None => return String::new(),
    };
    let q = q.split('#').next().unwrap_or("");
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return url_decode(v);
            }
        }
    }
    String::new()
}

fn find_dkey(v: &Value) -> Option<String> {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k.eq_ignore_ascii_case("dkey") {
                    if let Some(s) = val.as_str() {
                        return Some(s.to_string());
                    }
                    if let Some(n) = val.as_i64() {
                        return Some(n.to_string());
                    }
                }
            }
            map.values().find_map(find_dkey)
        }
        Value::Array(arr) => arr.iter().find_map(find_dkey),
        _ => None,
    }
}

pub fn try_extract_dkey(target: &str, body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    // Bỏ gzip nếu có
    let body = if body.starts_with(&[0x1f, 0x8b]) {
        let mut dec = GzDecoder::new(body);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).ok()?;
        out
    } else {
        body.to_vec()
    };
    let resp: Value = serde_json::from_slice(&body).ok()?;
    if let Some(d) = find_dkey(&resp) {
        return Some(d);
    }
    // Field `data` mã hoá AES: chuỗi trực tiếp hoặc lồng data.data
    let mut candidates: Vec<String> = Vec::new();
    match resp.get("data") {
        Some(Value::String(s)) => candidates.push(s.clone()),
        Some(Value::Object(m)) => {
            if let Some(Value::String(s)) = m.get("data") {
                candidates.push(s.clone());
            }
        }
        _ => {}
    }
    if candidates.is_empty() {
        return None;
    }
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let zcid = query_param(target, "zcid");
    let zcid_ext = query_param(target, "zcid_ext");
    if !zcid.is_empty() && !zcid_ext.is_empty() {
        keys.push(derive_login_enk(&zcid, &zcid_ext).into_bytes());
    }
    // 2 khóa zpw_enk legacy (giá trị đã biết trong Zalo PC)
    for legacy in ["VwEpimQt31H9cWVw", "WwEpimQv31H9cWVw"] {
        if let Ok(k) = B64.decode(legacy) {
            keys.push(k);
        }
    }
    for enc in candidates {
        let ct = b64_decode_maybe_urlencoded(&enc).ok()?;
        for key in &keys {
            let pt = aes_cbc_decrypt(key, &[0u8; 16], &ct);
            let pt = match pt {
                Ok(p) => p,
                Err(_) => continue,
            };
            if let Ok(payload) = serde_json::from_slice::<Value>(&pt) {
                if let Some(d) = find_dkey(&payload) {
                    return Some(d);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Vòng đời proxy
// ---------------------------------------------------------------------------

fn handle_connect(
    mut stream: TcpStream,
    host: &str,
    certs: &Mutex<CertStore>,
    sink: &Sender<String>,
) -> Result<()> {
    stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    stream.flush()?;

    let ck = certs.lock().unwrap().leaf(host)?;
    let mut ts = server_stream(stream, ck)?;
    let mut writer = ts.split();
    let mut reader = ts;
    let mut br = BufReader::new(reader);
    let cfg = client_config();

    loop {
        let head = match read_head(&mut br) {
            Ok(h) => h,
            Err(_) => break,
        };
        eprintln!("[dbg] {} {}", head.method, head.target);
        let body = read_body(&mut br, &head.headers, false)?;
        if let Some(d) = try_extract_dkey(&head.target, &body) {
            let _ = sink.send(d);
        }
        // Forward lên server thật (mỗi request một kết nối mới, như Zalo thường dùng)
        let hostname = host.split(':').next().unwrap_or(host).to_string();
        let port: u16 = host
            .split(':')
            .nth(1)
            .and_then(|p| p.parse().ok())
            .unwrap_or(443);
        let mut up = match client_stream(&hostname, port, cfg.clone()) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("[dbg] upstream TLS lỗi {hostname}: {e}");
                break;
            }
        };
        let mut fwd = head.raw.clone();
        // Thay Content-Length cho khớp body thực tế
        if fwd
            .windows(16)
            .any(|w| w.eq_ignore_ascii_case(b"content-length:"))
        {
            // giữ nguyên — body đã đọc đúng theo chính header này
        }
        up.write_all(&fwd)?;
        up.write_all(&body)?;
        up.flush()?;
        let mut ur = BufReader::new(&mut up);
        let resp_head = match read_head(&mut ur) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[dbg] không đọc được response: {e}");
                break;
            }
        };
        let resp_body = read_body(&mut ur, &resp_head.headers, true)?;
        // Nếu response gốc dùng chunked thì pack lại đúng chuẩn chunked
        let te_chunked = resp_head
            .headers
            .get("transfer-encoding")
            .map(|s| s.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        let out_body: Vec<u8> = if te_chunked {
            let mut packed = Vec::new();
            for chunk in resp_body.chunks(16384) {
                packed.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                packed.extend_from_slice(chunk);
                packed.extend_from_slice(b"\r\n");
            }
            packed.extend_from_slice(b"0\r\n\r\n");
            packed
        } else {
            resp_body.clone()
        };
        writer.write_all(&resp_head.raw)?;
        writer.write_all(&out_body)?;
        writer.flush()?;
        eprintln!("[dbg] resp {} ({} bytes body)", resp_head.target, out_body.len());
        if let Some(d) = try_extract_dkey(&resp_head.target, &resp_body) {
            let _ = sink.send(d);
        }
        if head.headers
            .get("connection")
            .map(|c| c.eq_ignore_ascii_case("close"))
            .unwrap_or(false)
        {
            break;
        }
    }
    Ok(())
}

fn handle_plain_http(
    mut stream: TcpStream,
    host: &str,
    target: &str,
    sink: &Sender<String>,
) -> Result<()> {
    let mut br = BufReader::new(stream.try_clone_stream().unwrap());
    let head = read_head(&mut br)?;
    let body = read_body(&mut br, &head.headers, false)?;
    if let Some(d) = try_extract_dkey(&head.target, &body) {
        let _ = sink.send(d);
    }
    // Bỏ scheme nếu là absolute-form
    let path = if let Some(rest) = target.strip_prefix("http://") {
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        }
    } else {
        &head.target
    };
    let hostname = host.split(':').next().unwrap_or(host);
    let mut up = TcpStream::connect((hostname, 80))?;
    let mut fwd = head.raw.clone();
    // Đặt lại request-line bằng path tương đối
    if let Some(nl) = fwd.iter().position(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(&fwd[..nl]).into_owned();
        let mut parts = line.splitn(3, ' ');
        let method = parts.next().unwrap_or("GET");
        fwd.splice(0..nl, format!("{method} {path} HTTP/1.1").into_bytes());
    }
    up.write_all(&fwd)?;
    up.write_all(&body)?;
    let mut ur = BufReader::new(up.try_clone_stream().unwrap());
    let resp_head = read_head(&mut ur)?;
    let resp_body = read_body(&mut ur, &resp_head.headers, true)?;
    stream.write_all(&resp_head.raw)?;
    stream.write_all(&resp_body)?;
    stream.flush()?;
    if let Some(d) = try_extract_dkey(&head.target, &resp_body) {
        let _ = sink.send(d);
    }
    Ok(())
}

fn handle_client(stream: TcpStream, certs: Arc<Mutex<CertStore>>, sink: Sender<String>) {
    let mut br = BufReader::new(stream.try_clone_stream().unwrap());
    let head = match read_head(&mut br) {
        Ok(h) => h,
        Err(_) => return,
    };
    let host = head
        .headers
        .get("host")
        .cloned()
        .or_else(|| {
            if head.method.eq_ignore_ascii_case("CONNECT") {
                Some(head.target.clone())
            } else {
                None
            }
        })
        .unwrap_or_default();
    let res = if head.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(stream, &host, &certs, &sink)
    } else {
        handle_plain_http(stream, &host, &head.target, &sink)
    };
    if let Err(e) = res {
        eprintln!("[dbg] {host}: {e}");
    }
}

/// Chạy proxy. Ghi CA PEM ra `ca_out` (để client tin cậy TLS nếu cần) và gửi
/// dkey bắt được qua `sink`.
pub fn run(host: &str, port: u16, ca_out: &std::path::Path, sink: Sender<String>) -> Result<()> {
    let certs = Arc::new(Mutex::new(CertStore::new()?));
    let ca_pem = certs.lock().unwrap().ca_pem().to_string();
    std::fs::write(ca_out, &ca_pem).ok();
    let listener = TcpListener::bind((host, port))
        .with_context(|| format!("không bind được {host}:{port}"))?;
    eprintln!(
        "[*] Proxy MITM {host}:{port} — CA PEM lưu tại {}",
        ca_out.display()
    );
    for stream in listener.incoming() {
        let stream = stream?;
        let certs = certs.clone();
        let sink = sink.clone();
        thread::spawn(move || {
            let _ = handle_client(stream, certs, sink);
        });
    }
    Ok(())
}