use schemars::JsonSchema;
use serde::Deserialize;

/// Parameters for `host_summary`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct HostSummaryInput {
    /// Include network interfaces and IP addresses (default true)
    pub include_networks: Option<bool>,
    /// Timeout in seconds (default 15s)
    pub timeout_secs: Option<u64>,
}

/// Parameters for `list_services`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct ListServicesInput {
    /// Case-insensitive substring filter on service name or display name
    pub name_filter: Option<String>,
    /// State filter: `running`, `stopped`, or `all` (default `all`)
    pub state_filter: Option<String>,
    /// Maximum services to return (default 200, max 1000)
    pub limit: Option<usize>,
    /// Timeout in seconds (default 15s)
    pub timeout_secs: Option<u64>,
}

/// Parameters for `list_ports`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct ListPortsInput {
    /// Protocol filter: `tcp`, `udp`, or `all` (default `all`)
    pub protocol: Option<String>,
    /// Filter by exact listening port number
    pub port: Option<u16>,
    /// Maximum entries to return (default 200, max 1000)
    pub limit: Option<usize>,
    /// Timeout in seconds (default 15s)
    pub timeout_secs: Option<u64>,
}

/// Parameters for `inspect_processes`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct InspectProcessesInput {
    /// Case-insensitive process name substring filter
    pub name_filter: Option<String>,
    /// Filter by exact PID
    pub pid: Option<u32>,
    /// Identify processes locking/holding this file path (Windows Restart Manager / Linux `/proc/<pid>/fd`)
    pub locked_path: Option<String>,
    /// Sort field: `memory` (default), `cpu`, or `pid`
    pub sort_by: Option<String>,
    /// Maximum processes to return (default 50, max 500)
    pub limit: Option<usize>,
    /// Timeout in seconds (default 15s)
    pub timeout_secs: Option<u64>,
}

/// Parameters for `tail_log`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TailLogInput {
    /// Log file path
    pub path: String,
    /// Maximum lines to return (default 100, max 500)
    pub lines: Option<usize>,
    /// Optional keyword or regex filter
    pub pattern: Option<String>,
    /// Treat `pattern` as a regular expression (default false, plain substring match)
    #[serde(default)]
    pub regex: bool,
    /// Case-sensitive matching (default false)
    #[serde(default)]
    pub case_sensitive: bool,
    /// Context lines before/after each matched line (default 1, max 10)
    pub context_lines: Option<usize>,
    /// Text encoding: `auto` (default: UTF-8 / GB18030 / UTF-16LE / UTF-16BE), `utf8`, `gbk`/`gb18030`, `utf16le`, `utf16be`
    pub encoding: Option<String>,
    /// Timeout in seconds (default 20s)
    pub timeout_secs: Option<u64>,
}

/// Network probe mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProbeMode {
    /// TCP port reachability and latency probe
    Tcp,
    /// DNS resolution probe
    Dns,
    /// TLS handshake and certificate expiry probe
    Tls,
    /// Read-only HTTP/HTTPS GET/HEAD probe
    Http,
}

/// Parameters for `probe_network`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ProbeNetworkInput {
    /// Probe mode: `tcp`, `dns`, `tls`, or `http`
    pub mode: ProbeMode,
    /// Target hostname, IP address, or full URL (for `http` mode, e.g. `https://127.0.0.1:5445/health/live`)
    pub target: String,
    /// Target port (required for `tcp`/`tls`, or inferred from `http` URL)
    pub port: Option<u16>,
    /// HTTP request method (default `GET`; read-only `GET`/`HEAD` only)
    pub method: Option<String>,
    /// Trust self-signed or internal certificates during TLS probe (default true)
    #[serde(default = "default_true")]
    pub trust_server_certificate: bool,
    /// Timeout in seconds (default 10s, max 60s)
    pub timeout_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}
