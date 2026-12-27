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
        description = "Collect a single-call host health summary: OS version, uptime, logical CPU cores & usage, memory usage, per-volume disk space, and NIC IP addresses."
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
        description = "List system services (Windows SCM / Linux systemd units) with state, PID, startup type, and sanitized binary path; supports name and state filters."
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
        description = "List local listening TCP/UDP ports with owning PID, process name, and executable path; supports protocol and port filters."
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
        description = "Inspect running processes (PID, PPID, memory, CPU, exe, sanitized command line). Pass locked_path to identify processes holding an open handle to that file."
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
        description = "Read the last N lines from a bounded 4 MiB tail window of a log file with keyword/regex filtering, context lines, UTF-8/GB18030/UTF-16 auto-detection, and secret redaction."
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
        description = "Clean network and certificate probe supporting tcp (port reachability), dns (name resolution), tls (certificate subject & expiry), and http (read-only GET/HEAD bypassing system proxy)."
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
                "RemoteOps lightweight read-only host diagnostic tool (native Windows & Linux collectors): host health summary, system services, listening ports, process/file-lock inspection, large log tailing, and TCP/DNS/TLS/HTTP probes.",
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
