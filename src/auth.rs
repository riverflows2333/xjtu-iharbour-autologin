use crate::crypto;
use anyhow::Result;
use serde_json::json;

pub const PORTAL_URL: &str = "http://10.184.6.32/portal-conversion/api/v3/portal/connect";
pub const REDIRECT_BASE: &str = "http://10.184.6.32:80/";
pub const DEFAULT_NASIP: &str = "10.6.33.9";
pub const DEFAULT_DEVICE_TYPE: &str = "pc";

pub struct AuthConfig {
    pub username: String,
    pub password: String,
    pub device_type: String,
    pub user_ip: String,
    pub mac: String,
    pub nasip: String,
    pub portal_url: String,
}

impl AuthConfig {
    /// 构造明文 JSON payload
    pub fn build_payload(&self) -> serde_json::Value {
        let redirect_url = format!(
            "{}?userip={}&nasip={}&usermac={}",
            REDIRECT_BASE, self.user_ip, self.nasip, self.mac
        );
        json!({
            "deviceType": self.device_type,
            "redirectUrl": redirect_url,
            "webAuthUser": format!("{}@xjtu", self.username),
            "webAuthPassword": self.password
        })
    }
}

/// 执行认证，返回服务器响应（已尝试解密）
pub fn do_auth(cfg: &AuthConfig) -> Result<String> {
    let payload = cfg.build_payload();
    let encrypted = crypto::encrypt_value(&payload);

    println!("  → 正在连接 {} ...", cfg.portal_url);

    let response = ureq::post(&cfg.portal_url)
        .set("Content-Type", "application/json")
        .send_string(&encrypted)?;

    let status = response.status();
    let body = response.into_string().unwrap_or_default();

    // 尝试解密响应体
    let decoded = if !body.trim().is_empty() {
        crypto::decrypt(body.trim()).unwrap_or_else(|_| body.clone())
    } else {
        "(空响应)".to_string()
    };

    if status == 200 {
        Ok(decoded)
    } else {
        anyhow::bail!("HTTP {} — {}", status, decoded)
    }
}
