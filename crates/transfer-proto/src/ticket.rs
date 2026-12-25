//! 离线签发的一次性 HMAC-SHA256 门票。
//!
//! 发起端持有节点 `master_key`，无需提前联网即可签发短期门票；
//! 现场端只需持有这张门票与节点指纹即可上传/下载，全程零长期密钥落盘。

use crate::{bytes_to_hex, hex_to_bytes};
use anyhow::{Context, bail};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// 门票允许的操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketOp {
    /// 仅探活节点状态。
    Probe,
    /// 上传单个文件。
    Upload,
    /// 下载单个文件。
    Download,
}

/// 门票载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketPayload {
    /// 目标节点 ID（防跨节点重放）。
    pub node_id: String,
    /// 文件唯一 ID（探活场景固定为 `"__probe__"`）。
    pub file_id: String,
    /// 允许的操作。
    pub op: TicketOp,
    /// 最大允许字节数（探活场景为 0）。
    pub max_bytes: u64,
    /// 过期时间（Unix 秒级时间戳）。
    pub expires_at: u64,
    /// 一次性随机标识（防重放）。
    pub nonce: String,
}

/// 获取当前 Unix 秒级时间戳。
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 校验 `file_id` 仅包含安全的 ASCII 字符，防止目录穿越或日志注入。
pub fn validate_file_id(file_id: &str) -> anyhow::Result<()> {
    if file_id.is_empty() || file_id.len() > 80 {
        bail!("file_id 长度必须在 1..=80 之间");
    }
    if !file_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("file_id 只能包含字母、数字、'-' 与 '_'");
    }
    Ok(())
}

/// 使用 `master_key` 离线签发一张门票字符串，格式为 `<payload_hex>.<sig_hex>`。
pub fn sign_ticket(master_key: &str, payload: &TicketPayload) -> anyhow::Result<String> {
    if master_key.trim().is_empty() {
        bail!("签发密钥 master_key 不能为空");
    }
    validate_file_id(&payload.file_id)?;
    let raw = serde_json::to_vec(payload).context("序列化门票失败")?;
    let mut mac =
        HmacSha256::new_from_slice(master_key.as_bytes()).context("初始化 HMAC 密钥失败")?;
    mac.update(&raw);
    let sig = mac.finalize().into_bytes();
    Ok(format!("{}.{}", bytes_to_hex(&raw), bytes_to_hex(&sig)))
}

/// 验签并校验门票的节点归属、操作类型与有效期。
pub fn verify_ticket(
    master_key: &str,
    expected_node_id: &str,
    expected_op: TicketOp,
    token: &str,
    now_secs: u64,
) -> anyhow::Result<TicketPayload> {
    let (payload_hex, sig_hex) = token
        .trim()
        .split_once('.')
        .ok_or_else(|| anyhow::anyhow!("门票格式非法"))?;
    let raw = hex_to_bytes(payload_hex).context("门票载荷解码失败")?;
    let sig = hex_to_bytes(sig_hex).context("门票签名解码失败")?;

    let mut mac =
        HmacSha256::new_from_slice(master_key.as_bytes()).context("初始化 HMAC 密钥失败")?;
    mac.update(&raw);
    mac.verify_slice(&sig)
        .map_err(|_| anyhow::anyhow!("门票签名校验失败"))?;

    let payload: TicketPayload = serde_json::from_slice(&raw).context("解析门票载荷失败")?;
    validate_file_id(&payload.file_id)?;
    if payload.node_id != expected_node_id {
        bail!(
            "门票目标节点不匹配：期望 {expected_node_id}，实际 {}",
            payload.node_id
        );
    }
    if payload.op != expected_op {
        bail!("门票操作权限不匹配");
    }
    if now_secs > payload.expires_at {
        bail!("门票已过期");
    }
    if payload.nonce.trim().is_empty() {
        bail!("门票缺少一次性 nonce");
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(op: TicketOp, expires_at: u64) -> TicketPayload {
        TicketPayload {
            node_id: "node-01".to_owned(),
            file_id: "job_20261223_abc".to_owned(),
            op,
            max_bytes: 1024 * 1024,
            expires_at,
            nonce: "n12345".to_owned(),
        }
    }

    #[test]
    fn ticket_sign_and_verify_ok() {
        let p = sample_payload(TicketOp::Upload, 2000);
        let token = sign_ticket("super-secret", &p).unwrap();
        let got = verify_ticket("super-secret", "node-01", TicketOp::Upload, &token, 1500).unwrap();
        assert_eq!(got, p);
    }

    #[test]
    fn ticket_rejects_expired_tampered_and_wrong_op() {
        let p = sample_payload(TicketOp::Upload, 2000);
        let token = sign_ticket("super-secret", &p).unwrap();
        assert!(verify_ticket("super-secret", "node-01", TicketOp::Upload, &token, 2001).is_err());
        assert!(
            verify_ticket("super-secret", "node-01", TicketOp::Download, &token, 1500).is_err()
        );
        assert!(verify_ticket("other-secret", "node-01", TicketOp::Upload, &token, 1500).is_err());
        assert!(verify_ticket("super-secret", "node-02", TicketOp::Upload, &token, 1500).is_err());
        let tampered = format!("{token}00");
        assert!(
            verify_ticket("super-secret", "node-01", TicketOp::Upload, &tampered, 1500).is_err()
        );
    }

    #[test]
    fn file_id_blocks_path_traversal() {
        assert!(validate_file_id("../etc/passwd").is_err());
        assert!(validate_file_id("a/b").is_err());
        assert!(validate_file_id("ok_file-123").is_ok());
    }
}
