<div align="center">

# RemoteOps Tools

<img src="assets/remoteops-tools-hero.jpg" alt="RemoteOps Tools：免 Shell 转义、免 ODBC 驱动的原生轻量工具集" width="100%" />

**专为 [RemoteOps](https://github.com/schneelolz/RemoteOps) 工具中心（Tool Center）打造的单文件原生小工具集合。**
**免安装、零外部依赖、免 Shell 转义，让 AI 在受控现场主机上更稳地完成数据库诊断与专项运维。**

[English](README.md) · [简体中文](README.zh-CN.md) · [RemoteOps](https://github.com/schneelolz/RemoteOps)

[![License: MIT](https://img.shields.io/badge/license-MIT-10b981)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-f97316)](Cargo.toml)
[![Release](https://img.shields.io/github/v/release/schneelolz/RemoteOps-Tools?label=release&color=7387ff)](https://github.com/schneelolz/RemoteOps-Tools/releases)
[![Glama MCP Server](https://glama.ai/mcp/servers/schneelolz/RemoteOps-Tools/badges/score.svg)](https://glama.ai/mcp/servers/schneelolz/RemoteOps-Tools)
[![Target](https://img.shields.io/badge/target-Windows%20x64%20%26%20Linux%20x86__64-0ea5e9)](#快速构建与打包)
[![RemoteOps](https://img.shields.io/badge/RemoteOps-Tool%20Center-6366f1)](https://github.com/schneelolz/RemoteOps)

</div>

---

## 为什么需要 RemoteOps Tools？

在 Windows 现场排查 PostgreSQL、SQL Server 等服务时，直接通过 PowerShell / CMD 拼接 SQL 或调用命令行客户端，往往会遇到**引号转义错乱、`$` 变量被吞、多行 SQL 报错、中文乱码或缺少 ODBC/客户端驱动**等问题。

`RemoteOps Tools` 将高频排障能力封装为**纯静态原生可执行程序（STDIO MCP）**，由 Relay 工具中心统一下发并在现场直接拉起：

| 对比维度 | 传统 PowerShell / CMD 拼接 | RemoteOps Tools（如 `db-query`） |
|---|---|---|
| **参数与 SQL 传递** | 经过 Shell 解析，易受引号、换行、`$` 符号影响 | 直接通过 `STDIO JSON-RPC` 传入结构化参数，**零 Shell 转义** |
| **现场环境依赖** | 依赖本机预装 `psql`、`sqlcmd` 或 ODBC 驱动 | 单文件纯静态原生程序（Windows `.exe` / Linux ELF），**免装驱动、不改系统 PATH** |
| **凭据安全** | 命令行或临时脚本易留痕 | 账号密码仅在**内存中当次使用**，绝不落盘 |
| **失败回退** | 报错格式不统一，AI 容易卡住 | 统一通过 `isError: true` 返回可读中文报错，**失败可无缝回退 PowerShell** |

---

## 工作链路与兜底机制

```mermaid
flowchart LR
    AI[AI 客户端 / MCP] -->|1. list_resource_tools| Relay[RemoteOps Relay 工具中心]
    Relay -->|2. 下发校验通过的静态包| Agent[现场 RemoteOps Agent]
    Agent -->|3. STDIO JSON-RPC| Tool[remoteops-db-tool.exe]
    Tool -->|原生 TCP / TLS / 文件| DB[(PG / SQL Server / MySQL / SQLite / Redis)]
    Tool -.->|未兼容或连接异常时| Fallback[AI 立即回退 PowerShell / 原生 CLI 继续排查]
```

> **核心设计原则：工具失败 ≠ 放弃任务。**
> 所有工具统一复用 `crates/tool-common` 的错误包装，按 MCP 规范通过 `result.isError: true` 透传具体失败原因（网络不可达、认证方式不匹配、老版本协议差异等），确保 AI 能看懂原因并立即回退到 `sqlcmd` / `psql` / PowerShell 继续处理。

---

## 已收录工具

### `db-query`（`remoteops-db-tool` / `remoteops-db-tool.exe`）

单文件轻量数据库诊断与执行工具，内置 **PostgreSQL**（`tokio-postgres`）、**SQL Server 2008+**（`tiberius`，支持 `tds73` 与 SQL Browser 命名实例）、**MySQL / MariaDB**（`mysql_async`，纯 Rust `rustls` + `ring` TLS）、**SQLite 3**（`rusqlite` 静态内置最新引擎）与 **Redis**（`redis`）原生驱动，无需现场安装 ODBC 或数据库客户端。

#### 提供能力

| 工具名 | 风险属性 | 用途说明 |
|---|---|---|
| `test_connection` | 只读 | 测试数据库连通性，返回服务端版本、当前库名与实际登录身份 |
| `list_tables` | 只读 | 列出数据库中的表与视图，支持按 Schema 过滤与条数限制 |
| `describe_table` | 只读 | 查询指定表的字段名、数据类型、是否可空及默认值定义 |
| `query_readonly` | 只读 | 执行单条只读 SQL（`SELECT` / `WITH` / `SHOW` / `EXPLAIN` / `VALUES`），默认限 200 行（上限 1000 行）与 30 秒超时 |
| `execute_sql` | 写入 | 显式执行 `INSERT` / `UPDATE` / `DELETE` / `DDL` 等变更 SQL，返回 `rows_affected` |
| `redis_ping` | 只读 | 测试 Redis 连通性并切换逻辑库，返回版本、内存占用与 Key 总数 |
| `redis_scan_keys` | 只读 | 使用安全 `SCAN` 游标按 pattern 分页扫描 Key、类型与 TTL |
| `redis_get_value` | 只读 | 只读查看指定 Key 内容（String / Hash / List / Set / ZSet） |
| `redis_exec` | 写入/通用 | 显式执行任意 Redis 命令（结构化传参，免 Shell 转义） |

#### 认证、命名实例与 TLS 支持

- **认证模式（`auth_mode`）**：
  - `password`（默认）：PostgreSQL / SQL Server / MySQL 账号密码认证
  - `windows_integrated`：SQL Server Windows 集成身份验证（使用当前进程登录凭据，免密连接，仅 Windows 主机支持）
  - `windows`：指定 Windows 域/本地账号密码认证（SQL Server，仅 Windows 主机支持）
  - SQLite 本地文件模式无需填写 `host`、`port`、`username`、`password`，只需在 `database` 传入本地 `.db`/`.sqlite` 文件路径即可。
- **SQL Server 兼容性与命名实例**：
  - 基于 TDS 7.3（`tds73`）支持 **SQL Server 2008+**。
  - `host` 支持命名实例格式（如 `127.0.0.1\SQLEXPRESS` 或 `SERVER\INST`），未显式传非默认端口时自动通过 **SQL Browser**（UDP 1434）解析实例端口。
- **TLS 模式（`tls_mode`）**：
  - 支持 `disable`、`prefer`（优先 TLS，失败时按驱动能力降级明文）、`require`，并支持 `trust_server_certificate`（默认 `true`，便于内网自签名证书排障）。
  - PostgreSQL、SQL Server、MySQL / MariaDB 与 Redis 均内置纯 Rust **TLS 1.2+**（`rustls` + `ring`，零 OpenSSL 依赖）。
  - **老版 SQL Server TLS 边界**：若目标为仅支持 TLS 1.0/1.1 的老版 SQL Server，可将 `tls_mode` 设为 `disable`（服务端允许明文时）或回退 `sqlcmd`。

#### 调用示例

```json
// 1. SQL Server Windows 集成认证测试连通性
{
  "tool_name": "test_connection",
  "arguments": {
    "db_type": "sqlserver",
    "host": "127.0.0.1",
    "port": 1433,
    "database": "master",
    "auth_mode": "windows_integrated",
    "tls_mode": "prefer",
    "trust_server_certificate": true
  }
}
```

```json
// 2. PostgreSQL 只读查询
{
  "tool_name": "query_readonly",
  "arguments": {
    "db_type": "postgres",
    "host": "127.0.0.1",
    "port": 5432,
    "database": "app_db",
    "username": "reader",
    "password": "your-password",
    "sql": "SELECT id, name FROM users ORDER BY id DESC LIMIT 20"
  }
}
```

### `host-diag`（`remoteops-host-tool` / `remoteops-host-tool.exe`）

单文件纯只读跨平台主机综合诊断工具，支持 **Windows x64**（原生 Win32 API）与 **Linux x86_64**（纯原生 `/proc` 与 systemd unit 文件解析，零外部命令，不调用 `systemctl`/`ss`/`netstat`/`lsof`），解决现场 Shell 乱码、表格截断、代理干扰与大日志读取慢等问题。

| 工具名 | 风险属性 | 用途说明 |
|---|---|---|
| `host_summary` | 只读 | 一次性采集 OS 版本、开机时长、CPU、内存、各磁盘分区剩余空间与网卡 IP |
| `list_services` | 只读 | 列出系统服务状态、PID、启动类型与二进制路径（Windows SCM API / Linux systemd `.service` unit 与 `/proc/<pid>/cgroup`），支持名称/状态过滤与脱敏 |
| `list_ports` | 只读 | 列出本机 TCP/UDP 监听端口及对应 PID、进程名与可执行路径（Win32 IP Helper / Linux `/proc/net/*` + `/proc/<pid>/fd`） |
| `inspect_processes` | 只读 | 查进程列表（PID/PPID/内存/CPU/命令行）；传入 `locked_path` 可定位占用指定文件的进程（Windows Restart Manager / Linux `/proc/<pid>/fd`） |
| `tail_log` | 只读 | 从大日志末尾 **4 MiB 尾部窗口** 倒序读取最后 N 行，支持关键词/正则、上下文、**UTF-8 / GB18030 / UTF-16LE / UTF-16BE** 自动识别与脱敏 |
| `probe_network` | 只读 | 纯净网络探测：TCP 端口连通、DNS 解析、TLS 证书与过期天数、只读 HTTP GET/HEAD |

---

## 快速构建与打包

本仓库采用 Cargo Workspace 管理，提供 Windows x64 与 Linux x86_64 一键编译及工具中心标准 ZIP 打包脚本。Tool Center 下发与加载全程强制校验包内 **SHA-256** 摘要；Windows EV Authenticode 代码签名为可选发布加固项。

### Windows x64（`Build-ToolPackage.ps1`）

```powershell
# 1. 编译并打包（显式面向 x86_64-pc-windows-msvc 静态 CRT 构建，生成 dist/ 下工具中心标准 ZIP 与 SHA-256）
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName db-query
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName host-diag

# 2. 可选发布加固：若本机已安装 EV 代码签名证书，可附带签名
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName db-query -SignThumbprint <YOUR_CERT_THUMBPRINT>
```

### Linux x86_64（`Build-ToolPackage.sh`）

```bash
# 编译并打包（生成带 0755 可执行权限位的 Tool Center ZIP 与 package-manifest.json）
./scripts/Build-ToolPackage.sh db-query
./scripts/Build-ToolPackage.sh host-diag
```

打包完成后会生成 `dist/<tool>-<version>-<os>-x86_64/<tool>-<version>-<os>-x86_64.zip` 及 `package-manifest.json`（含字节大小与 `SHA-256`），可直接通过 RemoteOps Relay 管理台或 `upload_relay_tool_package` + `manage_relay_tools` 上架启用。

### 质量检查

```powershell
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

---

## 仓库结构与扩展新工具

```text
RemoteOps-Tools/
├── Cargo.toml                  # Workspace 统一依赖与版本管理
├── crates/
│   ├── tool-common/            # 共用 MCP STDIO 封装、isError 错误透传、超时与脱敏辅助
│   └── transfer-proto/         # 独立实验原型传输协议库（未进入正式发布包）
├── tools/
│   ├── db-query/               # PostgreSQL / SQL Server / MySQL / SQLite / Redis 诊断与查询工具
│   ├── host-diag/              # 跨平台（Windows x64 / Linux x86_64）主机综合诊断工具
│   └── fast-transfer*/         # 独立实验原型高速传输工具（未进入正式发布包）
└── scripts/
    ├── Build-ToolPackage.ps1   # Windows x64 静态 CRT 编译、可选 EV 签名与工具中心 ZIP 打包脚本
    └── Build-ToolPackage.sh    # Linux x86_64 编译与工具中心 ZIP 打包脚本（显式保留 0755 权限位）
```

新增小工具时，只需在 `tools/<tool-name>/` 下新建 crate 并依赖 `tool-common`，保持**纯静态单文件、UTF-8 输出、只写临时运行目录、凭据不落盘**即可直接接入工具中心。

---

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
