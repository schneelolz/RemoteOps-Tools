<div align="center">

# RemoteOps Tools

<img src="assets/remoteops-tools-hero.jpg" alt="RemoteOps Tools: Zero-Shell-Escape, Zero-ODBC Native Utilities for AI Operations" width="100%" />

**Single-binary, zero-dependency native utilities built for the [RemoteOps](https://github.com/schneelolz/RemoteOps) Tool Center.**
**No ODBC drivers, no Shell escaping bugs — reliable database and host diagnostics for AI agents on controlled field machines.**

[English](README.md) · [简体中文](README.zh-CN.md) · [RemoteOps](https://github.com/schneelolz/RemoteOps)

[![License: MIT](https://img.shields.io/badge/license-MIT-10b981)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-f97316)](Cargo.toml)
[![Target](https://img.shields.io/badge/target-Windows%20x64%20%28Static%20EXE%29-0ea5e9)](#build--package)
[![RemoteOps](https://img.shields.io/badge/RemoteOps-Tool%20Center-6366f1)](https://github.com/schneelolz/RemoteOps)

</div>

---

## Why RemoteOps Tools?

When AI agents troubleshoot PostgreSQL, SQL Server, MySQL, Redis, or Windows services via raw PowerShell / CMD strings, they constantly hit **quote escaping bugs, swallowed `$` variables, multiline SQL errors, console encoding garbling, or missing ODBC/CLI clients**.

`RemoteOps Tools` packages high-frequency diagnostic primitives into **pure static native executables (STDIO MCP)** distributed on demand by the RemoteOps Relay Tool Center:

| Dimension | Raw PowerShell / CMD | RemoteOps Tools (`db-query` / `host-diag`) |
|---|---|---|
| **Parameters & SQL** | Parsed by Shell; fragile with quotes, newlines, `$` | Structured `STDIO JSON-RPC` arguments — **zero Shell escaping** |
| **Host Dependencies** | Requires `psql`, `sqlcmd`, or ODBC drivers on target | Single static `.exe` — **no installers, no PATH changes** |
| **Credential Safety** | Easy to leak in command history or temp scripts | Credentials live **in memory for one call only** — never written to disk |
| **Graceful Fallback** | Inconsistent CLI errors stall AI agents | Standardized MCP `isError: true` reasons — **clean fallback to PowerShell/CLI** |

---

## Architecture & Fallback Design

```mermaid
flowchart LR
    AI[AI Client / MCP] -->|1. list_resource_tools| Relay[RemoteOps Relay Tool Center]
    Relay -->|2. Signed static package| Agent[Field RemoteOps Agent]
    Agent -->|3. STDIO JSON-RPC| Tool[remoteops-db-tool.exe / host-tool.exe]
    Tool -->|Native TCP / TLS / Win32 API| Target[(PG / SQL Server / MySQL / SQLite / Redis / OS)]
    Tool -.->|Incompatible or unreachable| Fallback[AI falls back to PowerShell / native CLI]
```

> **Core design rule: tool failure ≠ failed investigation.**
> Every binary shares `crates/tool-common` error wrapping and surfaces structured MCP `result.isError: true` details (network unreachable, auth mismatch, legacy protocol, etc.) so the AI can immediately fall back to `sqlcmd`, `psql`, or PowerShell.

---

## Included Tools

### 1. `db-query` (`remoteops-db-tool.exe`)

Single-file database diagnostics & query runner with native Rust drivers compiled in: **PostgreSQL** (`tokio-postgres`), **SQL Server** (`tiberius`), **MySQL / MariaDB** (`mysql_async`), **SQLite 3** (`rusqlite` bundled), and **Redis** (`redis`).

| Tool | Risk | Description |
|---|---|---|
| `test_connection` | Read-only | Verify connectivity, server version, active database, and effective login identity |
| `list_tables` | Read-only | List tables and views with optional schema filtering and row limit |
| `describe_table` | Read-only | Inspect columns, data types, nullability, and default values |
| `query_readonly` | Read-only | Execute single read-only SQL (`SELECT` / `WITH` / `SHOW` / `EXPLAIN` / `VALUES`), default 200 rows (max 1,000), 30s timeout |
| `execute_sql` | Write | Explicitly run `INSERT` / `UPDATE` / `DELETE` / `DDL` statements and return `rows_affected` |
| `redis_ping` | Read-only | Check Redis connectivity, logical DB selection, version, memory usage, and key count |
| `redis_scan_keys` | Read-only | Cursor-based `SCAN` pagination by pattern with key types and TTLs |
| `redis_get_value` | Read-only | Read-only inspection of String / Hash / List / Set / ZSet keys |
| `redis_exec` | Write / General | Execute structured Redis commands with zero Shell escaping |

#### Auth & TLS Support

- **Authentication (`auth_mode`)**:
  - `password` (default): PostgreSQL / SQL Server / MySQL username & password
  - `windows_integrated`: SQL Server Windows Integrated Auth (uses current process identity, passwordless)
  - `windows`: Explicit Windows domain/local credentials (SQL Server)
  - SQLite mode only requires the local `.db` / `.sqlite` path in `database` (no `host`/`port`/`username`/`password`).
- **TLS (`tls_mode`)**: `disable`, `prefer`, `require`, plus `trust_server_certificate` (default `true` for internal self-signed certs).

#### Example Payloads

```json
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

---

### 2. `host-diag` (`remoteops-host-tool.exe`)

Single-file read-only Windows host diagnostics utility using native Win32 APIs and an async network stack — eliminating PowerShell encoding issues, truncated tables, proxy interference, and slow large-log reads.

| Tool | Risk | Description |
|---|---|---|
| `host_summary` | Read-only | OS version, uptime, CPU, memory, per-volume free disk space, and NIC IP addresses in one call |
| `list_services` | Read-only | Windows services with status, PID, start type, binary path, and name/status filtering |
| `list_ports` | Read-only | Listening TCP/UDP ports mapped to PID, process name, and executable path |
| `inspect_processes` | Read-only | Process list (PID/PPID/memory/CPU/command line); pass `locked_path` to identify processes locking a file |
| `tail_log` | Read-only | Reverse-read last N lines from large log files with keyword/regex match, context, UTF-8/GBK auto-detection, and redaction |
| `probe_network` | Read-only | Clean TCP port check, DNS lookup, TLS certificate expiry check, and read-only HTTP GET/HEAD |

---

## Build & Package

Managed as a Cargo workspace with one-command release builds, optional EV Authenticode signing, and Tool Center ZIP packaging:

```powershell
# 1. Build & package (release build -> Tool Center ZIP + SHA-256 under dist/)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName db-query

# 2. Optional: sign with local EV code-signing certificate
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName db-query -SignThumbprint <YOUR_CERT_THUMBPRINT>
```

Outputs `dist/db-query-<version>-windows-x86_64/db-query-<version>-windows-x86_64.zip` along with byte size and `SHA256`, ready to upload via the RemoteOps Relay Admin UI or `upload_relay_tool_package` + `manage_relay_tools`.

### Quality Checks

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Repository Layout & Adding Tools

```text
RemoteOps-Tools/
├── Cargo.toml                  # Shared workspace dependencies and versioning
├── crates/
│   └── tool-common/            # Shared STDIO MCP framing, isError passthrough, timeout & redaction helpers
├── tools/
│   ├── db-query/               # PostgreSQL / SQL Server / MySQL / SQLite / Redis diagnostics
│   ├── host-diag/              # Host summary / services / ports / locked-file processes / log tail / network probe
│   └── fast-transfer*/         # Experimental high-speed transfer crates (not yet in stable release bundles)
└── scripts/
    └── Build-ToolPackage.ps1   # Build, optional EV sign, and Tool Center ZIP packager
```

To add a new tool, create a crate under `tools/<tool-name>/` depending on `tool-common`, keep it **static single-file, UTF-8 output, temp-dir only, zero credentials on disk**, and package with `Build-ToolPackage.ps1`.

---

## License

Released under the [MIT License](LICENSE).

---

<sub>**Sponsor:** Built and maintained by the creator of <a href="https://coderplant.com">CoderPlant</a> — a pay-as-you-go AI API gateway for Claude Code, Codex CLI, Cline, and Gemini built for solo devs & small teams (no per-seat fees, non-expiring credits, crypto accepted).</sub>
