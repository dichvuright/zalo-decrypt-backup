// Mã hoá / giải mã đối chiếu với Zalo PC (app.asar) & zca-js.
use anyhow::{bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use cipher::BlockDecrypt as _;
use sha2::{Digest as Sha256Digest, Sha256};

/// Khóa tĩnh giải tham số `zcid` (khớp ZCID_STATIC_KEY trong Zalo).
pub const ZCID_STATIC_KEY: [u8; 32] = [
    0x3F, 0xC4, 0xF0, 0xD2, 0xAB, 0x50, 0x05, 0x7B, 0xCE, 0x0D, 0x90, 0xD9, 0x18, 0x7A, 0x22,
    0xB1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
];

pub fn md5_hex_upper(data: &[u8]) -> String {
    let d = md5::compute(data);
    format!("{:X}", d)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Giải AES-CBC từng khối tại chỗ (không tự bỏ padding).
fn cbc_decrypt_blocks<T: cipher::BlockDecryptMut>(dec: &mut T, buf: &mut [u8]) {
    for chunk in buf.chunks_mut(16) {
        dec.decrypt_block_mut(chunk.into());
    }
}

/// AES-CBC giải, tự chọn 128/192/256 theo độ dài khóa, bỏ PKCS#7 padding.
pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 16 {
        bail!("IV phải 16 bytes (nhận {})", iv.len());
    }
    if data.is_empty() || !data.len().is_multiple_of(16) {
        bail!("Dữ liệu mã hoá phải bội số 16 bytes (nhận {})", data.len());
    }
    fn strip_pkcs7(mut out: Vec<u8>) -> Vec<u8> {
        if let Some(&pad) = out.last() {
            let pad = pad as usize;
            if pad >= 1 && pad <= 16 && pad <= out.len() {
                out.truncate(out.len() - pad);
            }
        }
        out
    }
    let mut out = match key.len() {
        16 => {
            let mut dec =
                <cbc::Decryptor::<aes::Aes128> as cipher::KeyIvInit>::new_from_slices(key, iv)?;
            let mut buf = data.to_vec();
            cbc_decrypt_blocks(&mut dec, &mut buf);
            buf
        }
        24 => {
            let mut dec =
                <cbc::Decryptor::<aes::Aes192> as cipher::KeyIvInit>::new_from_slices(key, iv)?;
            let mut buf = data.to_vec();
            cbc_decrypt_blocks(&mut dec, &mut buf);
            buf
        }
        32 => {
            let mut dec =
                <cbc::Decryptor::<aes::Aes256> as cipher::KeyIvInit>::new_from_slices(key, iv)?;
            let mut buf = data.to_vec();
            cbc_decrypt_blocks(&mut dec, &mut buf);
            buf
        }
        n => bail!("Độ dài khóa không hợp lệ: {} bytes", n),
    };
    // Bỏ PKCS#7 padding
    out.truncate(out.len() / 16 * 16);
    Ok(strip_pkcs7(out))
}

/// OpenSSL EVP_BytesToKey không salt (MD5 lặp) — dùng cho backup V1.
pub fn evp_bytes_to_key_md5(data: &[u8], key_len: usize, iv_len: usize) -> (Vec<u8>, Vec<u8>) {
    let mut derived = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while derived.len() < key_len + iv_len {
        let mut ctx = md5::Context::new();
        ctx.consume(&prev);
        ctx.consume(data);
        prev = ctx.compute().to_vec();
        derived.extend_from_slice(&prev);
    }
    (derived[..key_len].to_vec(), derived[key_len..key_len + iv_len].to_vec())
}

/// Khóa `enk` cho API login: suy ra từ zcid + zcid_ext.
/// n = MD5(zcid_ext).upper(); enk = even(n)[:8] + even(zcid)[:12] + reverse(odd(zcid))[:12]
pub fn derive_login_enk(zcid: &str, zcid_ext: &str) -> String {
    let n = md5_hex_upper(zcid_ext.as_bytes());
    let n_even: String = n
        .char_indices()
        .filter(|(i, _)| i % 2 == 0)
        .take(8)
        .map(|(_, c)| c)
        .collect();
    let z_even: String = zcid
        .char_indices()
        .filter(|(i, _)| i % 2 == 0)
        .take(12)
        .map(|(_, c)| c)
        .collect();
    let mut z_odd: Vec<char> = zcid
        .char_indices()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, c)| c)
        .collect();
    z_odd.reverse();
    let z_odd: String = z_odd.into_iter().take(12).collect();
    format!("{}{}{}", n_even, z_even, z_odd)
}

/// Khóa + IV cho backup V2 (.zl.zip): key=SHA256(dkey), iv="zie"+dkey[:13].
pub fn backup_v2_key_iv(dkey: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    if dkey.len() < 13 {
        bail!("dkey phải >= 13 ký tự để tạo IV V2");
    }
    let key = sha256(dkey.as_bytes()).to_vec();
    let iv = format!("zie{}", &dkey[..13]).into_bytes();
    Ok((key, iv))
}

/// Khóa + IV cho backup V1 (.zip): seed=SHA256(dkey), rồi EVP_BytesToKey MD5.
pub fn backup_v1_key_iv(dkey: &str) -> (Vec<u8>, Vec<u8>) {
    let seed = sha256(dkey.as_bytes());
    evp_bytes_to_key_md5(&seed, 32, 16)
}

/// Giải base64 (chuỗi có thể bị URL-encode một phần).
pub fn b64_decode_maybe_urlencoded(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    Ok(B64.decode(cleaned.as_bytes())?)
}