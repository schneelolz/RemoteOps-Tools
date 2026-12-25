use remoteops_transfer_tool::{
    download_remote_file, issue_ticket_pair, probe_one_node, upload_local_file,
};
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use tool_common::{clamp_timeout_secs, err_result, ok_json, run_with_timeout};
use transfer_proto::registry::NodeRegistry;

/// `probe_nodes` 入参。
#[derive(Debug, Deserialize, JsonSchema)]
struct ProbeNodesInput {
    /// 节点登记表 JSON 文件路径。
    registry_path: String,
    /// 可选超时秒数（默认 15 秒）。
    timeout_secs: Option<u64>,
}

/// `issue_ticket` 入参。
#[derive(Debug, Deserialize, JsonSchema)]
struct IssueTicketInput {
    /// 节点登记表 JSON 文件路径。
    registry_path: String,
    /// 指定节点 ID（留空时取优先级最高的已启用节点）。
    node_id: Option<String>,
    /// 自定义文件 ID（留空自动生成）。
    file_id: Option<String>,
    /// 允许传输的最大字节数（默认 10 GiB）。
    max_bytes: Option<u64>,
    /// 门票有效秒数（默认 600 秒，范围 30..=86400）。
    ttl_secs: Option<u64>,
}

/// `upload_file` 入参。
#[derive(Debug, Deserialize, JsonSchema)]
struct UploadFileInput {
    /// 目标节点地址（`ip:port`）。
    addr: String,
    /// 目标节点证书 SHA-256 指纹。
    cert_pin: String,
    /// 一次性上传门票。
    ticket: String,
    /// 本地待上传文件路径。
    file_path: String,
    /// 可选分块大小（字节，默认 1 MiB）。
    chunk_size: Option<usize>,
    /// 可选超时秒数（默认 120 秒）。
    timeout_secs: Option<u64>,
}

/// `download_file` 入参。
#[derive(Debug, Deserialize, JsonSchema)]
struct DownloadFileInput {
    /// 目标节点地址（`ip:port`）。
    addr: String,
    /// 目标节点证书 SHA-256 指纹。
    cert_pin: String,
    /// 一次性下载门票。
    ticket: String,
    /// 本地保存路径。
    output_path: String,
    /// 可选超时秒数（默认 120 秒）。
    timeout_secs: Option<u64>,
}

#[derive(Clone, Default)]
struct FastTransferServer {
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl FastTransferServer {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "probe_nodes",
        description = "读取节点登记表 JSON，并发探活所有已启用快传节点，返回在线状态、延迟、活跃任务与缓存水位，并推荐最优节点。"
    )]
    async fn probe_nodes(&self, Parameters(input): Parameters<ProbeNodesInput>) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        let res = run_with_timeout(timeout, async move {
            let reg = NodeRegistry::load_from_path(&input.registry_path)
                .map_err(|e| ("registry_error", e.to_string()))?;
            let enabled = reg.enabled_nodes();
            let mut tasks = Vec::with_capacity(enabled.len());
            for node in enabled {
                let cloned = node.clone();
                tasks.push(tokio::spawn(async move { probe_one_node(&cloned).await }));
            }
            let mut results = Vec::with_capacity(tasks.len());
            for t in tasks {
                if let Ok(r) = t.await {
                    results.push(r);
                }
            }
            let recommended = results
                .iter()
                .filter(|r| r.online)
                .min_by_key(|r| (r.priority, r.latency_ms.unwrap_or(u64::MAX)))
                .map(|r| r.id.clone());
            Ok(json!({
                "ok": true,
                "node_count": results.len(),
                "online_count": results.iter().filter(|r| r.online).count(),
                "recommended_node_id": recommended,
                "nodes": results,
            }))
        })
        .await;
        match res {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "issue_ticket",
        description = "在控制端离线签发一对 HMAC 一次性上传/下载门票（无需提前连服务器，现场端只需拿门票与节点指纹即可传输）。"
    )]
    async fn issue_ticket(
        &self,
        Parameters(input): Parameters<IssueTicketInput>,
    ) -> CallToolResult {
        let res = (|| -> anyhow::Result<_> {
            let reg = NodeRegistry::load_from_path(&input.registry_path)?;
            let node = match input
                .node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(id) => reg
                    .find_enabled(id)
                    .ok_or_else(|| anyhow::anyhow!("未找到已启用的节点：{id}"))?,
                None => reg
                    .enabled_nodes()
                    .into_iter()
                    .min_by_key(|n| n.priority)
                    .ok_or_else(|| anyhow::anyhow!("登记表中没有已启用的节点"))?,
            };
            let max_bytes = input.max_bytes.unwrap_or(10 * 1024 * 1024 * 1024);
            let ttl_secs = input.ttl_secs.unwrap_or(600);
            issue_ticket_pair(node, input.file_id, max_bytes, ttl_secs)
        })();
        match res {
            Ok(v) => ok_json(&json!({ "ok": true, "ticket": v })),
            Err(err) => err_result("issue_ticket_failed", err.to_string()),
        }
    }

    #[tool(
        name = "upload_file",
        description = "使用一次性上传门票将本地文件通过 TLS 非标端口分块加密上传到快传节点，支持边传边取与 SHA-256 校验。"
    )]
    async fn upload_file(&self, Parameters(input): Parameters<UploadFileInput>) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 120);
        let res = run_with_timeout(timeout, async move {
            upload_local_file(
                &input.addr,
                &input.cert_pin,
                &input.ticket,
                &input.file_path,
                input.chunk_size,
            )
            .await
            .map(|r| json!({ "ok": true, "result": r }))
            .map_err(|e| ("upload_failed", e.to_string()))
        })
        .await;
        match res {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "download_file",
        description = "使用一次性下载门票从快传节点分块加密拉取文件到本地，节点读完即删块，本地校验 SHA-256 后落盘。"
    )]
    async fn download_file(
        &self,
        Parameters(input): Parameters<DownloadFileInput>,
    ) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 120);
        let res = run_with_timeout(timeout, async move {
            download_remote_file(
                &input.addr,
                &input.cert_pin,
                &input.ticket,
                &input.output_path,
            )
            .await
            .map(|r| json!({ "ok": true, "result": r }))
            .map_err(|e| ("download_failed", e.to_string()))
        })
        .await;
        match res {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for FastTransferServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "remoteops-transfer-tool",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "RemoteOps 高带宽文件快传工具：支持登记式多节点探活、离线签发 HMAC 一次性门票、以及基于 TLS+指纹锁定的分块上传与下载（失败时可回退 RemoteOps 原中继）。",
            )
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("remoteops-transfer-tool {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let server = FastTransferServer::new();
    if args.iter().any(|a| a == "--check-self") {
        let tools = server.tool_router.list_all();
        println!(
            "{}",
            json!({
                "ok": true,
                "name": "remoteops-transfer-tool",
                "version": env!("CARGO_PKG_VERSION"),
                "tool_count": tools.len(),
                "tools": tools.iter().map(|t| t.name.as_ref()).collect::<Vec<_>>(),
            })
        );
        return Ok(());
    }

    let service = server
        .serve(rmcp::transport::io::stdio())
        .await
        .map_err(|err| anyhow::anyhow!("启动 MCP STDIO 服务失败：{err}"))?;
    service.waiting().await?;
    Ok(())
}
