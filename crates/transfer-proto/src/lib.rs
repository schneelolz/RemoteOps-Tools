//! RemoteOps 文件快传共用核心库。
//!
//! 同时服务于服务端节点（`fast-transfer-node`）与客户端工具（`fast-transfer`），
//! 确保双方使用完全一致的二进制帧格式、HMAC 门票校验、TLS 证书指纹锁定与分块缓存语义。

pub mod frame;
pub mod pool;
pub mod registry;
pub mod ticket;
pub mod tls;

/// 默认单块大小（1 MiB）。
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

/// 允许的单帧最大负载（16 MiB），用于防止异常包耗尽内存。
pub const MAX_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;

/// 默认单个文件在节点侧的内存缓存上限（64 MiB）。
pub const DEFAULT_MAX_FILE_MEM_BYTES: u64 = 64 * 1024 * 1024;

/// 默认节点侧临时磁盘缓存总上限（2 GiB）。
pub const DEFAULT_MAX_DISK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// 默认未完成或未被取走任务的过期时间（30 分钟）。
pub const DEFAULT_TRANSFER_TTL_SECS: u64 = 1800;

/// 将字节数组编码为小写十六进制字符串。
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 将十六进制字符串解析为字节数组（忽略大小写）。
pub fn hex_to_bytes(hex: &str) -> anyhow::Result<Vec<u8>> {
    let trimmed = hex.trim();
    if !trimmed.len().is_multiple_of(2) {
        anyhow::bail!("十六进制字符串长度必须是偶数");
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let raw = trimmed.as_bytes();
    for i in (0..raw.len()).step_by(2) {
        let hi = from_hex_digit(raw[i])?;
        let lo = from_hex_digit(raw[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_digit(b: u8) -> anyhow::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => anyhow::bail!("包含非法十六进制字符"),
    }
}
