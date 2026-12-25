//! `remoteops-transfer-node` 服务端核心逻辑。
//!
//! 暴露为库函数以便在单元测试和集成测试中直接绑定 `127.0.0.1:0` 启动真实 TLS 节点。

use anyhow::{Context, bail};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use transfer_proto::bytes_to_hex;
use transfer_proto::frame::{
    DownloadDone, DownloadInitAck, DownloadInitReq, ErrorPayload, FrameCmd, ProbeReq, ProbeResp,
    UploadFinishAck, UploadFinishReq, UploadInitAck, UploadInitReq, decode_chunk, encode_chunk,
    read_frame, write_frame, write_json_frame,
};
use transfer_proto::pool::{ChunkPool, PoolConfig};
use transfer_proto::ticket::{TicketOp, now_unix_secs, verify_ticket};
use transfer_proto::tls::cert_fingerprint_hex;

/// 节点运行参数。
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// 节点唯一 ID。
    pub node_id: String,
    /// 与发起端共享的主密钥（仅保存在节点与发起端，绝不下发给现场）。
    pub master_key: String,
    /// 证书 DER 文件路径（不存在则自动生成）。
    pub cert_file: PathBuf,
    /// 私钥 PKCS#8 DER 文件路径（不存在则自动生成）。
    pub key_file: PathBuf,
    /// 蓄水池缓存配置。
    pub pool: PoolConfig,
}

/// 运行态共享上下文。
struct NodeState {
    node_id: String,
    master_key: String,
    pool: ChunkPool,
    mem_limit_bytes: u64,
    disk_limit_bytes: u64,
    used_nonces: Mutex<HashMap<String, u64>>,
}

impl NodeState {
    async fn check_and_burn_nonce(
        &self,
        nonce: &str,
        expires_at: u64,
        now: u64,
    ) -> anyhow::Result<()> {
        let mut guard = self.used_nonces.lock().await;
        guard.retain(|_, &mut exp| exp >= now);
        if guard.contains_key(nonce) {
            bail!("门票已被使用过（防重放拦截）");
        }
        guard.insert(nonce.to_owned(), expires_at);
        Ok(())
    }
}

/// 加载或自动生成节点自签名 TLS 证书与私钥，并返回 `(ServerConfig, cert_pin_sha256)`。
pub fn load_or_generate_tls_config(
    cert_file: &PathBuf,
    key_file: &PathBuf,
    node_id: &str,
) -> anyhow::Result<(Arc<ServerConfig>, String)> {
    let (cert_der, key_der) = if cert_file.exists() && key_file.exists() {
        let c = std::fs::read(cert_file)
            .with_context(|| format!("读取证书文件失败：{}", cert_file.display()))?;
        let k = std::fs::read(key_file)
            .with_context(|| format!("读取私钥文件失败：{}", key_file.display()))?;
        (c, k)
    } else {
        if let Some(parent) = cert_file.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).ok();
        }
        if let Some(parent) = key_file.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).ok();
        }
        let generated = rcgen::generate_simple_self_signed(vec![node_id.to_owned()])
            .context("生成自签名 TLS 证书失败")?;
        let c = generated.cert.der().to_vec();
        let k = generated.key_pair.serialize_der();
        std::fs::write(cert_file, &c)
            .with_context(|| format!("写入证书文件失败：{}", cert_file.display()))?;
        std::fs::write(key_file, &k)
            .with_context(|| format!("写入私钥文件失败：{}", key_file.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_file, std::fs::Permissions::from_mode(0o600));
        }
        (c, k)
    };

    let cert_pin = cert_fingerprint_hex(&cert_der);
    let cert_chain = vec![CertificateDer::from(cert_der)];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    // 显式锁定 ring 加密后端，以维持静态链接与零外部 C 依赖兼容。
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .context("构建 TLS 服务端配置失败")?;
    Ok((Arc::new(server_cfg), cert_pin))
}

/// 在给定监听器上持续接收并处理快传连接。
pub async fn serve_listener(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    config: NodeConfig,
) -> anyhow::Result<()> {
    let mem_limit_bytes = config.pool.max_global_mem_bytes;
    let disk_limit_bytes = config.pool.max_disk_bytes;
    let pool = ChunkPool::new(config.pool)?;
    let state = Arc::new(NodeState {
        node_id: config.node_id,
        master_key: config.master_key,
        pool: pool.clone(),
        mem_limit_bytes,
        disk_limit_bytes,
        used_nonces: Mutex::new(HashMap::new()),
    });

    // 后台定时回收已完成或超时的任务与过期 nonce。
    let cleanup_pool = pool.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        loop {
            ticker.tick().await;
            let _ = cleanup_pool.cleanup_expired().await;
        }
    });

    let acceptor = TlsAcceptor::from(tls_config);
    loop {
        let (tcp, _peer) = listener.accept().await.context("accept TCP 连接失败")?;
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = handle_connection(tcp, acceptor, state).await {
                eprintln!("[transfer-node] 连接处理异常：{err}");
            }
        });
    }
}

async fn handle_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<NodeState>,
) -> anyhow::Result<()> {
    let _ = tcp.set_nodelay(true);
    let mut tls = acceptor.accept(tcp).await.context("TLS 握手失败")?;

    let (cmd, payload) = read_frame(&mut tls).await?;
    let result = match cmd {
        FrameCmd::ProbeReq => handle_probe(&mut tls, &payload, &state).await,
        FrameCmd::UploadInit => handle_upload(&mut tls, &payload, &state).await,
        FrameCmd::DownloadInit => handle_download(&mut tls, &payload, &state).await,
        other => {
            let _ = send_error(
                &mut tls,
                "unexpected_cmd",
                format!("不支持的首帧指令：{other:?}"),
            )
            .await;
            Ok(())
        }
    };

    if let Err(err) = result {
        let _ = send_error(&mut tls, "request_failed", err.to_string()).await;
    }
    Ok(())
}

async fn send_error(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    code: &str,
    message: String,
) -> anyhow::Result<()> {
    write_json_frame(
        tls,
        FrameCmd::Error,
        &ErrorPayload {
            code: code.to_owned(),
            message,
        },
    )
    .await
}

async fn handle_probe(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    payload: &[u8],
    state: &NodeState,
) -> anyhow::Result<()> {
    let req: ProbeReq = serde_json::from_slice(payload).context("解析探活请求失败")?;
    let now = now_unix_secs();
    verify_ticket(
        &state.master_key,
        &state.node_id,
        TicketOp::Probe,
        &req.ticket,
        now,
    )?;
    let st = state.pool.stats().await;
    let resp = ProbeResp {
        node_id: state.node_id.clone(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        active_transfers: st.active_transfers,
        mem_used_bytes: st.mem_used_bytes,
        mem_limit_bytes: state.mem_limit_bytes,
        disk_used_bytes: st.disk_used_bytes,
        disk_limit_bytes: state.disk_limit_bytes,
        server_time: now,
    };
    write_json_frame(tls, FrameCmd::ProbeResp, &resp).await
}

async fn handle_upload(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    payload: &[u8],
    state: &NodeState,
) -> anyhow::Result<()> {
    let req: UploadInitReq = serde_json::from_slice(payload).context("解析上传初始化请求失败")?;
    let now = now_unix_secs();
    let ticket = verify_ticket(
        &state.master_key,
        &state.node_id,
        TicketOp::Upload,
        &req.ticket,
        now,
    )?;
    state
        .check_and_burn_nonce(&ticket.nonce, ticket.expires_at, now)
        .await?;

    if let Some(declared) = req.total_size
        && declared > ticket.max_bytes
    {
        bail!("文件大小超过门票上限：{} > {}", declared, ticket.max_bytes);
    }
    let chunk_size = req.chunk_size.clamp(64 * 1024, 8 * 1024 * 1024);
    state
        .pool
        .create_upload(
            ticket.file_id.clone(),
            req.file_name,
            req.total_size,
            chunk_size,
        )
        .await?;

    write_json_frame(
        tls,
        FrameCmd::UploadInitAck,
        &UploadInitAck {
            file_id: ticket.file_id.clone(),
            chunk_size,
        },
    )
    .await?;

    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;

    loop {
        let (cmd, body) = match read_frame(tls).await {
            Ok(v) => v,
            Err(err) => {
                state
                    .pool
                    .fail_upload(&ticket.file_id, format!("上传连接中断：{err}"))
                    .await;
                return Err(err);
            }
        };

        match cmd {
            FrameCmd::UploadChunk => {
                let (index, data) = match decode_chunk(&body) {
                    Ok(v) => v,
                    Err(err) => {
                        state
                            .pool
                            .fail_upload(&ticket.file_id, err.to_string())
                            .await;
                        return Err(err);
                    }
                };
                total_bytes += data.len() as u64;
                if total_bytes > ticket.max_bytes {
                    let msg = format!(
                        "上传实际字节数超过门票上限：{} > {}",
                        total_bytes, ticket.max_bytes
                    );
                    state.pool.fail_upload(&ticket.file_id, msg.clone()).await;
                    bail!(msg);
                }
                hasher.update(data);
                if let Err(err) = state
                    .pool
                    .push_chunk(&ticket.file_id, index, data.to_vec())
                    .await
                {
                    state
                        .pool
                        .fail_upload(&ticket.file_id, err.to_string())
                        .await;
                    return Err(err);
                }
            }
            FrameCmd::UploadFinish => {
                let finish: UploadFinishReq =
                    serde_json::from_slice(&body).context("解析上传完成消息失败")?;
                let actual_sha = bytes_to_hex(&hasher.finalize());
                if finish.total_bytes != total_bytes {
                    let msg = format!(
                        "上传总字节数不一致：发送端报 {}，节点实收 {total_bytes}",
                        finish.total_bytes
                    );
                    state.pool.fail_upload(&ticket.file_id, msg.clone()).await;
                    bail!(msg);
                }
                if !finish.sha256.eq_ignore_ascii_case(&actual_sha) {
                    let msg = format!(
                        "上传 SHA-256 校验失败：期望 {}，实收 {actual_sha}",
                        finish.sha256
                    );
                    state.pool.fail_upload(&ticket.file_id, msg.clone()).await;
                    bail!(msg);
                }
                state
                    .pool
                    .finish_upload(&ticket.file_id, actual_sha.clone())
                    .await?;
                write_json_frame(
                    tls,
                    FrameCmd::UploadFinishAck,
                    &UploadFinishAck {
                        file_id: ticket.file_id,
                        total_bytes,
                        sha256: actual_sha,
                    },
                )
                .await?;
                return Ok(());
            }
            other => {
                let msg = format!("上传过程中收到非法指令：{other:?}");
                state.pool.fail_upload(&ticket.file_id, msg.clone()).await;
                bail!(msg);
            }
        }
    }
}

async fn handle_download(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    payload: &[u8],
    state: &NodeState,
) -> anyhow::Result<()> {
    let req: DownloadInitReq = serde_json::from_slice(payload).context("解析下载初始化请求失败")?;
    let now = now_unix_secs();
    let ticket = verify_ticket(
        &state.master_key,
        &state.node_id,
        TicketOp::Download,
        &req.ticket,
        now,
    )?;
    state
        .check_and_burn_nonce(&ticket.nonce, ticket.expires_at, now)
        .await?;

    let (file_name, total_size, chunk_size) = state.pool.begin_download(&ticket.file_id).await?;
    write_json_frame(
        tls,
        FrameCmd::DownloadInitAck,
        &DownloadInitAck {
            file_id: ticket.file_id.clone(),
            file_name,
            total_size,
            chunk_size,
        },
    )
    .await?;

    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    while let Some((index, bytes)) = state.pool.pop_chunk(&ticket.file_id).await? {
        total_bytes += bytes.len() as u64;
        if total_bytes > ticket.max_bytes {
            bail!(
                "下载字节数超过门票上限：{} > {}",
                total_bytes,
                ticket.max_bytes
            );
        }
        hasher.update(&bytes);
        let frame = encode_chunk(index, &bytes);
        write_frame(tls, FrameCmd::DownloadChunk, &frame).await?;
    }

    let sha256 = bytes_to_hex(&hasher.finalize());
    write_json_frame(
        tls,
        FrameCmd::DownloadDone,
        &DownloadDone {
            file_id: ticket.file_id,
            total_bytes,
            sha256,
        },
    )
    .await
}
