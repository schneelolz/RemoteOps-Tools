use schemars::JsonSchema;
use serde::Deserialize;

/// `host_summary` 请求参数。
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct HostSummaryInput {
    /// 是否包含网络接口与 IP 列表（默认 true）
    pub include_networks: Option<bool>,
    /// 超时秒数（默认 15 秒）
    pub timeout_secs: Option<u64>,
}

/// `list_services` 请求参数。
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct ListServicesInput {
    /// 按服务名或显示名关键字过滤（不区分大小写）
    pub name_filter: Option<String>,
    /// 按状态过滤：`running`、`stopped` 或 `all`（默认 `all`）
    pub state_filter: Option<String>,
    /// 返回数量上限（默认 200，最高 1000）
    pub limit: Option<usize>,
    /// 超时秒数（默认 15 秒）
    pub timeout_secs: Option<u64>,
}

/// `list_ports` 请求参数。
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct ListPortsInput {
    /// 协议过滤：`tcp`、`udp` 或 `all`（默认 `all`）
    pub protocol: Option<String>,
    /// 仅查看指定端口
    pub port: Option<u16>,
    /// 返回数量上限（默认 200，最高 1000）
    pub limit: Option<usize>,
    /// 超时秒数（默认 15 秒）
    pub timeout_secs: Option<u64>,
}

/// `inspect_processes` 请求参数。
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct InspectProcessesInput {
    /// 按进程名关键字过滤（不区分大小写）
    pub name_filter: Option<String>,
    /// 按指定 PID 过滤
    pub pid: Option<u32>,
    /// 检查是谁占用了指定文件（通过 Windows Restart Manager 定位锁文件进程）
    pub locked_path: Option<String>,
    /// 排序字段：`memory`（默认）、`cpu`、`pid`
    pub sort_by: Option<String>,
    /// 返回数量上限（默认 50，最高 500）
    pub limit: Option<usize>,
    /// 超时秒数（默认 15 秒）
    pub timeout_secs: Option<u64>,
}

/// `tail_log` 请求参数。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TailLogInput {
    /// 日志文件路径
    pub path: String,
    /// 返回最多行数（默认 100，最高 500）
    pub lines: Option<usize>,
    /// 可选关键词或正则表达式过滤
    pub pattern: Option<String>,
    /// 是否将 `pattern` 视为正则表达式（默认 false，按普通子串匹配）
    #[serde(default)]
    pub regex: bool,
    /// 匹配是否区分大小写（默认 false）
    #[serde(default)]
    pub case_sensitive: bool,
    /// 过滤命中时附带前后上下文行数（默认 1，最高 10）
    pub context_lines: Option<usize>,
    /// 文件编码：`auto`（默认，自动识别 UTF-8 / GBK）、`utf8`、`gbk`
    pub encoding: Option<String>,
    /// 超时秒数（默认 20 秒）
    pub timeout_secs: Option<u64>,
}

/// 网络探测模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProbeMode {
    /// TCP 端口连通性与耗时探测
    Tcp,
    /// DNS 域名解析
    Dns,
    /// TLS 握手与证书过期时间检查
    Tls,
    /// HTTP/HTTPS 接口请求探测
    Http,
}

/// `probe_network` 请求参数。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ProbeNetworkInput {
    /// 探测模式：`tcp`、`dns`、`tls`、`http`
    pub mode: ProbeMode,
    /// 目标主机名、IP 或完整 URL（`http` 模式传 URL 如 `https://127.0.0.1:5445/health/live`）
    pub target: String,
    /// 目标端口（`tcp`/`tls` 必填或从 `http` URL 解析）
    pub port: Option<u16>,
    /// `http` 模式下的请求方法（默认 `GET`，仅支持只读 `GET`/`HEAD`）
    pub method: Option<String>,
    /// TLS 校验时是否信任自签名或内网证书（默认 true）
    #[serde(default = "default_true")]
    pub trust_server_certificate: bool,
    /// 超时秒数（默认 10 秒，最高 60 秒）
    pub timeout_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}
