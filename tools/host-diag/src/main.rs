mod log_tail;
mod models;
mod net_probe;
mod proc_diag;
mod sys_info;

use crate::models::{
    HostSummaryInput, InspectProcessesInput, ListPortsInput, ListServicesInput, ProbeNetworkInput,
    TailLogInput,
};
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use tool_common::{clamp_timeout_secs, err_result, ok_json, run_with_timeout};

#[derive(Clone, Default)]
struct HostDiagServer {
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl HostDiagServer {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "host_summary",
        description = "一次性采集本机系统体检摘要：OS 版本、开机时长、CPU 核数与使用率、内存占用、各磁盘分区剩余空间及网卡 IP。"
    )]
    async fn host_summary(
        &self,
        Parameters(input): Parameters<HostSummaryInput>,
    ) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        match run_with_timeout(timeout, sys_info::host_summary(input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "list_services",
        description = "列出 Windows 系统服务状态（运行中/已停止、PID、启动类型及可执行路径），支持按名称关键字与状态过滤。"
    )]
    async fn list_services(
        &self,
        Parameters(input): Parameters<ListServicesInput>,
    ) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        match run_with_timeout(timeout, sys_info::list_services(input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "list_ports",
        description = "列出本机 TCP/UDP 监听端口及对应的 PID、进程名与可执行路径，可按协议或指定端口号过滤。"
    )]
    async fn list_ports(&self, Parameters(input): Parameters<ListPortsInput>) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        match run_with_timeout(timeout, sys_info::list_ports(input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "inspect_processes",
        description = "查看进程列表（PID、PPID、内存、CPU、exe 路径、完整命令行）；若传入 locked_path，则直接定位正在占用该文件的进程。"
    )]
    async fn inspect_processes(
        &self,
        Parameters(input): Parameters<InspectProcessesInput>,
    ) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        match run_with_timeout(timeout, proc_diag::inspect_processes(input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "tail_log",
        description = "从大日志文件末尾倒序高效读取最后 N 行，支持关键词/正则过滤、上下文行、自动识别 UTF-8/GBK 编码并脱敏敏感字段。"
    )]
    async fn tail_log(&self, Parameters(input): Parameters<TailLogInput>) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 20);
        match run_with_timeout(timeout, log_tail::tail_log(input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "probe_network",
        description = "纯净网络与证书探测工具，支持 tcp（端口连通）、dns（域名解析）、tls（证书信息与过期天数）、http（只读 GET/HEAD 探测，绕过系统代理）。"
    )]
    async fn probe_network(
        &self,
        Parameters(input): Parameters<ProbeNetworkInput>,
    ) -> CallToolResult {
        let timeout = clamp_timeout_secs(input.timeout_secs, 10).min(60);
        match run_with_timeout(timeout, net_probe::probe_network(input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for HostDiagServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "remoteops-host-tool",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "RemoteOps 轻量主机综合诊断工具（全只读）：支持系统体检、Windows 服务与监听端口查看、进程及文件占用定位、大日志尾部检索、以及 TCP/DNS/TLS/HTTP 探测。",
            )
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("remoteops-host-tool {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let server = HostDiagServer::new();
    if args.iter().any(|a| a == "--check-self") {
        let tools = server.tool_router.list_all();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "name": "remoteops-host-tool",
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
