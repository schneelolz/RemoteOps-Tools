//! `remoteops-transfer-tool` 客户端核心逻辑。
//!
//! 暴露为库函数便于在端到端集成测试中直接调用并与 `remoteops-transfer-node` 联调。

use anyhow::{Context, bail};
use rustls::pki_types::ServerName;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use transfer_proto::frame::{
    DownloadDone, DownloadInitAck, DownloadInitReq, ErrorPayload, FrameCmd, ProbeReq, ProbeResp,
    UploadFinishAck, UploadFinishReq, UploadInitAck, UploadInitReq, decode_chunk, encode_chunk,
    read_frame, write_frame, write_json_frame,
};
use transfer_proto::registry::NodeEntry;
use transfer_proto::ticket::{TicketOp, TicketPayload, now_unix_secs, sign_ticket};
use transfer_proto::tls::build_pinned_client_config;
use transfer_proto::{DEFAULT_CHUNK_SIZE, bytes_to_hex};

/// 单个节点的探活结果。
#[derive(Debug, Clone, Serialize)]
pub struct NodeProbeResult {
    /// 节点 ID。
    pub id: String,
    /// 节点名称。
    pub name: String,
    /// 节点地址。
    pub addr: String,
    /// 优先级。
    pub priority: i32,
    /// 标签。
    pub tags: Vec<String>,
    /// 是否在线。
    pub online: bool,
    /// 探活耗时（毫秒）。
    pub latency_ms: Option<u64>,
    /// 节点服务端版本号。
    pub version: Option<String>,
    /// 当前活跃任务数。
    pub active_transfers: Option<usize>,
    /// 内存缓存已用 / 上限字节数。
    pub mem_used_bytes: Option<u64>,
    pub mem_limit_bytes: Option<u64>,
    /// 临时盘缓存已用 / 上限字节数。
    pub disk_used_bytes: Option<u64>,
    pub disk_limit_bytes: Option<u64>,
    /// 失败原因（仅离线时有值）。
    pub error: Option<String>,
}

/// 离线签发结果。
#[derive(Debug, Clone, Serialize)]
pub struct IssuedTickets {
    /// 目标节点 ID。
    pub node_id: String,
    /// 目标节点地址。
    pub addr: String,
    /// 目标节点证书指纹。
    pub cert_pin: String,
    /// 文件唯一 ID。
    pub file_id: String,
    /// 最大允许字节数。
    pub max_bytes: u64,
    /// 过期 Unix 时间戳。
    pub expires_at: u64,
    /// 上传一次性门票。
    pub upload_ticket: String,
    /// 下载一次性门票。
    pub download_ticket: String,
}

/// 上传结果摘要。
#[derive(Debug, Clone, Serialize)]
pub struct UploadResult {
    /// 文件 ID。
    pub file_id: String,
    /// 总字节数。
    pub total_bytes: u64,
    /// 文件 SHA-256。
    pub sha256: String,
    /// 耗时毫秒。
    pub elapsed_ms: u64,
}

/// 下载结果摘要。
#[derive(Debug, Clone, Serialize)]
pub struct DownloadResult {
    /// 文件 ID。
    pub file_id: String,
    /// 原始文件名元数据。
    pub file_name: String,
    /// 本地保存路径。
    pub output_path: String,
    /// 总字节数。
    pub total_bytes: u64,
    /// 文件 SHA-256。
    pub sha256: String,
    /// 耗时毫秒。
    pub elapsed_ms: u64,
}

/// 建立锁定 `cert_pin` 指纹的 TLS 连接到节点。
pub async fn connect_node(
    addr: &str,
    cert_pin: &str,
) -> anyhow::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tls_cfg = build_pinned_client_config(cert_pin)?;
    let tcp = TcpStream::connect(addr)
        .await
        .with_context(|| format!("连接节点失败：{addr}"))?;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from("remoteops-transfer-node")
        .map_err(|_| anyhow::anyhow!("构造 TLS ServerName 失败"))?
        .to_owned();
    let connector = TlsConnector::from(tls_cfg);
    connector
        .connect(server_name, tcp)
        .await
        .context("与节点建立 TLS 加密连接失败（请核对 cert_pin 指纹）")
}

/// 生成在进程内与跨时间均尽量唯一的随机标识（零额外依赖）。
pub fn make_unique_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    let digest = bytes_to_hex(&hasher.finalize());
    format!("{prefix}_{}", &digest[..16])
}

/// 对单个节点发起探活。
pub async fn probe_one_node(node: &NodeEntry) -> NodeProbeResult {
    let start = Instant::now();
    let res: anyhow::Result<ProbeResp> = async {
        let master_key = node.resolve_master_key()?;
        let now = now_unix_secs();
        let ticket = sign_ticket(
            &master_key,
            &TicketPayload {
                node_id: node.id.clone(),
                file_id: "__probe__".to_owned(),
                op: TicketOp::Probe,
                max_bytes: 0,
                expires_at: now + 60,
                nonce: make_unique_id("prb"),
            },
        )?;
        let mut tls = connect_node(&node.addr, &node.cert_pin).await?;
        write_json_frame(&mut tls, FrameCmd::ProbeReq, &ProbeReq { ticket }).await?;
        let (cmd, body) = read_frame(&mut tls).await?;
        match cmd {
            FrameCmd::ProbeResp => serde_json::from_slice(&body).context("解析探活响应失败"),
            FrameCmd::Error => {
                let err: ErrorPayload = serde_json::from_slice(&body).unwrap_or(ErrorPayload {
                    code: "node_error".to_owned(),
                    message: "节点返回未知错误".to_owned(),
                });
                bail!("[{}] {}", err.code, err.message)
            }
            other => bail!("探活收到意外响应：{other:?}"),
        }
    }
    .await;

    let latency_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(info) => NodeProbeResult {
            id: node.id.clone(),
            name: node.name.clone(),
            addr: node.addr.clone(),
            priority: node.priority,
            tags: node.tags.clone(),
            online: true,
            latency_ms: Some(latency_ms),
            version: Some(info.version),
            active_transfers: Some(info.active_transfers),
            mem_used_bytes: Some(info.mem_used_bytes),
            mem_limit_bytes: Some(info.mem_limit_bytes),
            disk_used_bytes: Some(info.disk_used_bytes),
            disk_limit_bytes: Some(info.disk_limit_bytes),
            error: None,
        },
        Err(err) => NodeProbeResult {
            id: node.id.clone(),
            name: node.name.clone(),
            addr: node.addr.clone(),
            priority: node.priority,
            tags: node.tags.clone(),
            online: false,
            latency_ms: None,
            version: None,
            active_transfers: None,
            mem_used_bytes: None,
            mem_limit_bytes: None,
            disk_used_bytes: None,
            disk_limit_bytes: None,
            error: Some(err.to_string()),
        },
    }
}

/// 离线为指定节点签发一对上传/下载门票。
pub fn issue_ticket_pair(
    node: &NodeEntry,
    file_id: Option<String>,
    max_bytes: u64,
    ttl_secs: u64,
) -> anyhow::Result<IssuedTickets> {
    let master_key = node.resolve_master_key()?;
    let now = now_unix_secs();
    let expires_at = now + ttl_secs.clamp(30, 86_400);
    let fid = file_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| make_unique_id("job"));

    let upload_ticket = sign_ticket(
        &master_key,
        &TicketPayload {
            node_id: node.id.clone(),
            file_id: fid.clone(),
            op: TicketOp::Upload,
            max_bytes,
            expires_at,
            nonce: make_unique_id("up"),
        },
    )?;
    let download_ticket = sign_ticket(
        &master_key,
        &TicketPayload {
            node_id: node.id.clone(),
            file_id: fid.clone(),
            op: TicketOp::Download,
            max_bytes,
            expires_at,
            nonce: make_unique_id("dn"),
        },
    )?;

    Ok(IssuedTickets {
        node_id: node.id.clone(),
        addr: node.addr.clone(),
        cert_pin: node.cert_pin.clone(),
        file_id: fid,
        max_bytes,
        expires_at,
        upload_ticket,
        download_ticket,
    })
}

/// 使用一次性上传门票将本地文件加密分块上传至节点。
pub async fn upload_local_file(
    addr: &str,
    cert_pin: &str,
    ticket: &str,
    file_path: impl AsRef<Path>,
    chunk_size: Option<usize>,
) -> anyhow::Result<UploadResult> {
    let start = Instant::now();
    let path = file_path.as_ref();
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("无法读取本地文件信息：{}", path.display()))?;
    if !meta.is_file() {
        bail!("目标路径不是普通文件：{}", path.display());
    }
    let file_size = meta.len();
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".to_owned());
    let req_chunk_size = chunk_size
        .unwrap_or(DEFAULT_CHUNK_SIZE)
        .clamp(64 * 1024, 8 * 1024 * 1024);

    let mut tls = connect_node(addr, cert_pin).await?;
    write_json_frame(
        &mut tls,
        FrameCmd::UploadInit,
        &UploadInitReq {
            ticket: ticket.to_owned(),
            file_name,
            total_size: Some(file_size),
            chunk_size: req_chunk_size,
            sha256: None,
        },
    )
    .await?;

    let (cmd, body) = read_frame(&mut tls).await?;
    let ack: UploadInitAck = match cmd {
        FrameCmd::UploadInitAck => {
            serde_json::from_slice(&body).context("解析上传初始化响应失败")?
        }
        FrameCmd::Error => return Err(parse_node_error(&body)),
        other => bail!("上传初始化收到意外响应：{other:?}"),
    };

    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("打开本地文件失败：{}", path.display()))?;
    let mut buf = vec![0u8; ack.chunk_size];
    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut chunk_index = 0u32;

    loop {
        let n = file.read(&mut buf).await.context("读取本地文件失败")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes += n as u64;
        let frame = encode_chunk(chunk_index, &buf[..n]);
        write_frame(&mut tls, FrameCmd::UploadChunk, &frame).await?;
        chunk_index += 1;
    }

    let sha256 = bytes_to_hex(&hasher.finalize());
    write_json_frame(
        &mut tls,
        FrameCmd::UploadFinish,
        &UploadFinishReq {
            total_bytes,
            sha256: sha256.clone(),
        },
    )
    .await?;

    let (cmd, body) = read_frame(&mut tls).await?;
    let finish_ack: UploadFinishAck = match cmd {
        FrameCmd::UploadFinishAck => {
            serde_json::from_slice(&body).context("解析上传完成响应失败")?
        }
        FrameCmd::Error => return Err(parse_node_error(&body)),
        other => bail!("上传结束收到意外响应：{other:?}"),
    };
    if !finish_ack.sha256.eq_ignore_ascii_case(&sha256) {
        bail!("节点回传 SHA-256 与本地不一致");
    }

    Ok(UploadResult {
        file_id: finish_ack.file_id,
        total_bytes: finish_ack.total_bytes,
        sha256: finish_ack.sha256,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

/// 使用一次性下载门票从节点拉取文件到本地（先写 `.part`，校验 SHA-256 后再落盘）。
pub async fn download_remote_file(
    addr: &str,
    cert_pin: &str,
    ticket: &str,
    output_path: impl AsRef<Path>,
) -> anyhow::Result<DownloadResult> {
    let start = Instant::now();
    let out_path = output_path.as_ref();
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("创建输出目录失败：{}", parent.display()))?;
    }
    let part_path = out_path.with_extension(format!(
        "{}.part",
        out_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("bin")
    ));

    let mut tls = connect_node(addr, cert_pin).await?;
    write_json_frame(
        &mut tls,
        FrameCmd::DownloadInit,
        &DownloadInitReq {
            ticket: ticket.to_owned(),
        },
    )
    .await?;

    let (cmd, body) = read_frame(&mut tls).await?;
    let init: DownloadInitAck = match cmd {
        FrameCmd::DownloadInitAck => {
            serde_json::from_slice(&body).context("解析下载初始化响应失败")?
        }
        FrameCmd::Error => return Err(parse_node_error(&body)),
        other => bail!("下载初始化收到意外响应：{other:?}"),
    };

    let mut out_file = tokio::fs::File::create(&part_path)
        .await
        .with_context(|| format!("创建临时下载文件失败：{}", part_path.display()))?;
    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;

    let done: DownloadDone = loop {
        let (cmd, body) = read_frame(&mut tls).await?;
        match cmd {
            FrameCmd::DownloadChunk => {
                let (_idx, data) = decode_chunk(&body)?;
                hasher.update(data);
                total_bytes += data.len() as u64;
                out_file
                    .write_all(data)
                    .await
                    .context("写入临时下载文件失败")?;
            }
            FrameCmd::DownloadDone => {
                break serde_json::from_slice(&body).context("解析下载结束响应失败")?;
            }
            FrameCmd::Error => {
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err(parse_node_error(&body));
            }
            other => {
                let _ = tokio::fs::remove_file(&part_path).await;
                bail!("下载过程中收到意外指令：{other:?}");
            }
        }
    };

    out_file.flush().await.context("刷新下载文件失败")?;
    drop(out_file);

    let actual_sha = bytes_to_hex(&hasher.finalize());
    if done.total_bytes != total_bytes || !done.sha256.eq_ignore_ascii_case(&actual_sha) {
        let _ = tokio::fs::remove_file(&part_path).await;
        bail!(
            "下载文件校验失败：期望 {} ({}B)，实际 {actual_sha} ({total_bytes}B)",
            done.sha256,
            done.total_bytes
        );
    }

    if out_path.exists() {
        let _ = tokio::fs::remove_file(out_path).await;
    }
    tokio::fs::rename(&part_path, out_path)
        .await
        .with_context(|| format!("落盘重命名失败：{}", out_path.display()))?;

    Ok(DownloadResult {
        file_id: init.file_id,
        file_name: init.file_name,
        output_path: out_path.to_string_lossy().into_owned(),
        total_bytes,
        sha256: actual_sha,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

fn parse_node_error(body: &[u8]) -> anyhow::Error {
    match serde_json::from_slice::<ErrorPayload>(body) {
        Ok(err) => anyhow::anyhow!("[{}] {}", err.code, err.message),
        Err(_) => anyhow::anyhow!("节点返回无法解析的错误帧"),
    }
}
