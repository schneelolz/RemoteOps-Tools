//! 极简二进制帧编解码与协议消息结构。
//!
//! 帧格式：`MAGIC(4B = "RTF1") + CMD(1B) + LEN(4B BE) + PAYLOAD(LEN B)`。

use crate::MAX_FRAME_PAYLOAD;
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 协议魔数，用于快速识别合法帧并拒绝扫描探测垃圾流量。
pub const FRAME_MAGIC: &[u8; 4] = b"RTF1";

/// 帧头部固定字节数：`4 + 1 + 4 = 9`。
pub const FRAME_HEADER_LEN: usize = 9;

/// 协议指令码定义。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameCmd {
    /// 节点探活请求。
    ProbeReq = 0x01,
    /// 节点探活响应。
    ProbeResp = 0x02,
    /// 上传初始化请求。
    UploadInit = 0x10,
    /// 上传初始化确认。
    UploadInitAck = 0x11,
    /// 上传单个数据块。
    UploadChunk = 0x12,
    /// 上传完成通知。
    UploadFinish = 0x13,
    /// 上传完成确认。
    UploadFinishAck = 0x14,
    /// 下载初始化请求。
    DownloadInit = 0x20,
    /// 下载初始化确认。
    DownloadInitAck = 0x21,
    /// 下载单个数据块。
    DownloadChunk = 0x22,
    /// 下载结束汇总。
    DownloadDone = 0x23,
    /// 通用错误响应。
    Error = 0x7F,
}

impl FrameCmd {
    /// 从原始字节解析指令码。
    pub fn from_u8(v: u8) -> anyhow::Result<Self> {
        match v {
            0x01 => Ok(Self::ProbeReq),
            0x02 => Ok(Self::ProbeResp),
            0x10 => Ok(Self::UploadInit),
            0x11 => Ok(Self::UploadInitAck),
            0x12 => Ok(Self::UploadChunk),
            0x13 => Ok(Self::UploadFinish),
            0x14 => Ok(Self::UploadFinishAck),
            0x20 => Ok(Self::DownloadInit),
            0x21 => Ok(Self::DownloadInitAck),
            0x22 => Ok(Self::DownloadChunk),
            0x23 => Ok(Self::DownloadDone),
            0x7F => Ok(Self::Error),
            other => bail!("未知协议指令码：0x{other:02x}"),
        }
    }
}

/// 探活请求负载。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReq {
    /// 探活一次性门票。
    pub ticket: String,
}

/// 探活响应负载。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResp {
    /// 节点 ID。
    pub node_id: String,
    /// 节点程序版本号。
    pub version: String,
    /// 当前活跃传输任务数。
    pub active_transfers: usize,
    /// 当前内存缓存已用字节数。
    pub mem_used_bytes: u64,
    /// 节点内存缓存总上限字节数。
    pub mem_limit_bytes: u64,
    /// 当前临时盘缓存已用字节数。
    pub disk_used_bytes: u64,
    /// 节点临时盘缓存总上限字节数。
    pub disk_limit_bytes: u64,
    /// 服务端当前 Unix 秒级时间戳（便于排查时钟偏差）。
    pub server_time: u64,
}

/// 上传初始化请求。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadInitReq {
    /// 上传一次性门票。
    pub ticket: String,
    /// 原始文件名（仅作元数据展示，节点不会用其拼接磁盘路径）。
    pub file_name: String,
    /// 预期总字节数（若未知流式上传可为 None）。
    pub total_size: Option<u64>,
    /// 建议分块大小。
    pub chunk_size: usize,
    /// 预期文件 SHA-256（若上传结束再提交可为 None）。
    pub sha256: Option<String>,
}

/// 上传初始化响应。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadInitAck {
    /// 接受的文件 ID。
    pub file_id: String,
    /// 实际协商的分块大小。
    pub chunk_size: usize,
}

/// 上传完成通知。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadFinishReq {
    /// 实际上传的总字节数。
    pub total_bytes: u64,
    /// 本地计算的完整文件 SHA-256（小写十六进制）。
    pub sha256: String,
}

/// 上传完成确认。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadFinishAck {
    /// 文件 ID。
    pub file_id: String,
    /// 节点累计接收的字节数。
    pub total_bytes: u64,
    /// 节点计算的完整文件 SHA-256（小写十六进制）。
    pub sha256: String,
}

/// 下载初始化请求。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadInitReq {
    /// 下载一次性门票。
    pub ticket: String,
}

/// 下载初始化响应。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadInitAck {
    /// 文件 ID。
    pub file_id: String,
    /// 文件名元数据。
    pub file_name: String,
    /// 预期总字节数（边传边取场景下若上传端未报则可能为 None）。
    pub total_size: Option<u64>,
    /// 分块大小。
    pub chunk_size: usize,
}

/// 下载结束汇总。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadDone {
    /// 文件 ID。
    pub file_id: String,
    /// 实际下发的总字节数。
    pub total_bytes: u64,
    /// 完整文件 SHA-256（小写十六进制）。
    pub sha256: String,
}

/// 错误响应负载。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorPayload {
    /// 机器可读错误码。
    pub code: String,
    /// 中文可读错误信息。
    pub message: String,
}

/// 写入一帧原始二进制负载。
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd: FrameCmd,
    payload: &[u8],
) -> anyhow::Result<()> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        bail!(
            "单帧负载超过上限：{} > {}",
            payload.len(),
            MAX_FRAME_PAYLOAD
        );
    }
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(FRAME_MAGIC);
    header[4] = cmd as u8;
    header[5..9].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header).await.context("写入帧头失败")?;
    if !payload.is_empty() {
        writer.write_all(payload).await.context("写入帧体失败")?;
    }
    writer.flush().await.context("刷新发送缓冲失败")?;
    Ok(())
}

/// 写入一帧 JSON 负载。
pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    cmd: FrameCmd,
    value: &T,
) -> anyhow::Result<()> {
    let payload = serde_json::to_vec(value).context("序列化协议消息失败")?;
    write_frame(writer, cmd, &payload).await
}

/// 读取一帧原始二进制负载。
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> anyhow::Result<(FrameCmd, Vec<u8>)> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .await
        .context("读取帧头失败")?;
    if &header[0..4] != FRAME_MAGIC {
        bail!("非法协议魔数，连接可能不是快传节点");
    }
    let cmd = FrameCmd::from_u8(header[4])?;
    let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if len > MAX_FRAME_PAYLOAD {
        bail!("接收帧负载超过上限：{len} > {MAX_FRAME_PAYLOAD}");
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .context("读取帧体失败")?;
    }
    Ok((cmd, payload))
}

/// 打包一个分块帧体（4 字节块序号 + 原始字节）。
pub fn encode_chunk(index: u32, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(data);
    buf
}

/// 解包一个分块帧体（4 字节块序号 + 原始字节）。
pub fn decode_chunk(payload: &[u8]) -> anyhow::Result<(u32, &[u8])> {
    if payload.len() < 4 {
        bail!("分块帧体过短，缺少块序号");
    }
    let index = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    Ok((index, &payload[4..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_roundtrip_and_chunk_codec() {
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let chunk_payload = encode_chunk(7, b"hello-fast-transfer");
        write_frame(&mut tx, FrameCmd::UploadChunk, &chunk_payload)
            .await
            .unwrap();
        let (cmd, got) = read_frame(&mut rx).await.unwrap();
        assert_eq!(cmd, FrameCmd::UploadChunk);
        let (idx, data) = decode_chunk(&got).unwrap();
        assert_eq!(idx, 7);
        assert_eq!(data, b"hello-fast-transfer");
    }

    #[tokio::test]
    async fn bad_magic_rejected() {
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_all(b"HTTP/1.1 ").await.unwrap();
        let err = read_frame(&mut rx).await.unwrap_err();
        assert!(err.to_string().contains("魔数"));
    }
}
