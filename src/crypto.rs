use aes::Aes128;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use serde_json::Value;

/// AES-128-CBC 密钥与 IV，与网页端一致
const KEY_IV: &[u8; 16] = b"1234567890000000";

type Enc = cbc::Encryptor<Aes128>;
type Dec = cbc::Decryptor<Aes128>;

/// 将 JSON Value 序列化（无空格）后 AES-CBC 加密，返回 hex 字符串
pub fn encrypt_value(data: &Value) -> String {
    let json_str = serde_json::to_string(data).expect("JSON 序列化失败");
    encrypt_str(&json_str)
}

/// 将字符串 AES-CBC 加密，返回 hex 字符串
pub fn encrypt_str(plaintext: &str) -> String {
    let enc = Enc::new(KEY_IV.into(), KEY_IV.into());
    let ciphertext = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
    hex::encode(ciphertext)
}

/// 将 hex 字符串 AES-CBC 解密，返回 UTF-8 字符串
///
/// 服务器响应可能带有外层 JSON 引号（如 `"abcdef..."`），会自动去除。
pub fn decrypt(hex_str: &str) -> anyhow::Result<String> {
    // 去掉两侧空白和可能存在的 JSON 双引号包裹
    let cleaned = hex_str.trim().trim_matches('"');
    let bytes = hex::decode(cleaned)?;
    let dec = Dec::new(KEY_IV.into(), KEY_IV.into());
    let plaintext = dec
        .decrypt_padded_vec_mut::<Pkcs7>(&bytes)
        .map_err(|e| anyhow::anyhow!("解密失败: {:?}", e))?;
    Ok(String::from_utf8(plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let original = r#"{"deviceType":"PC","webAuthUser":"test@xjtu"}"#;
        let enc = encrypt_str(original);
        let dec = decrypt(&enc).expect("解密应成功");
        assert_eq!(original, dec);
    }
}
