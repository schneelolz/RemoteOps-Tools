<div align="center">

# RemoteOps Tools

<img src="assets/remoteops-tools-hero.jpg" alt="RemoteOps Tools: Zero-Shell-Escape, Zero-ODBC Native Utilities for AI Operations" width="100%" />

**Single-binary, zero-dependency native utilities built for the [RemoteOps](https://github.com/schneelolz/RemoteOps) Tool Center.**
**No ODBC drivers, no Shell escaping bugs — reliable database and host diagnostics for AI agents on controlled field machines.**

[English](README.md) · [简体中文](README.zh-CN.md) · [RemoteOps](https://github.com/schneelolz/RemoteOps)

[![License: MIT](https://img.shields.io/badge/license-MIT-10b981)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-f97316)](Cargo.toml)
[![Release](https://img.shields.io/github/v/release/schneelolz/RemoteOps-Tools?label=release&color=7387ff)](https://github.com/schneelolz/RemoteOps-Tools/releases)
[![Glama MCP Server](https://glama.ai/mcp/servers/schneelolz/RemoteOps-Tools/badges/score.svg)](https://glama.ai/mcp/servers/schneelolz/RemoteOps-Tools)
[![Target](https://img.shields.io/badge/target-Windows%20x64%20%26%20Linux%20x86__64-0ea5e9)](#build--package)
[![RemoteOps](https://img.shields.io/badge/RemoteOps-Tool%20Center-6366f1)](https://github.com/schneelolz/RemoteOps)

</div>

---

## Why RemoteOps Tools?

When AI agents troubleshoot PostgreSQL, SQL Server, MySQL, Redis, or Windows services via raw PowerShell / CMD strings, they constantly hit **quote escaping bugs, swallowed `$` variables, multiline SQL errors, console encoding garbling, or missing ODBC/CLI clients**.

`RemoteOps Tools` packages high-frequency diagnostic primitives into **pure static native executables (STDIO MCP)** distributed on demand by the RemoteOps Relay Tool Center:

| Dimension | Raw PowerShell / CMD | RemoteOps Tools (`db-query` / `host-diag`) |
|---|---|---|
| **Parameters & SQL** | Parsed by Shell; fragile with quotes, newlines, `$` | Structured `STDIO JSON-RPC` arguments — **zero Shell escaping** |
| **Host Dependencies** | Requires `psql`, `sqlcmd`, or ODBC drivers on target | Single static native binary (Windows `.exe` / Linux ELF) — **no installers, no PATH changes** |
| **Credential Safety** | Easy to leak in command history or temp scripts | Credentials live **in memory for one call only** — never written to disk |
| **Graceful Fallback** | Inconsistent CLI errors stall AI agents | Standardized MCP `isError: true` reasons — **clean fallback to PowerShell/CLI** |

---

## Architecture & Fallback Design

> **Core design rule: tool failure ≠ failed investigation.**
> Every binary shares `crates/tool-common` error wrapping and surfaces structured MCP `result.isError: true` details (network unreachable, auth mismatch, legacy protocol, etc.) so the AI can immediately fall back to `sqlcmd`, `psql`, or PowerShell.

---

## Included Tools

### 1. `db-query` (`remoteops-db-tool` / `remoteops-db-tool.exe`)

Single-file database diagnostics & query runner with native Rust drivers compiled in: **PostgreSQL** (`tokio-postgres`), **SQL Server 2008+** (`tiberius` with `tds73` & `sql-browser-tokio` named instances), **MySQL / MariaDB** (`mysql_async` with pure-Rust `rustls` + `ring` TLS), **SQLite 3** (`rusqlite` bundled), and **Redis** (`redis`).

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

#### Auth, Named Instances & TLS Support

- **Authentication (`auth_mode`)**:
  - `password` (default): PostgreSQL / SQL Server / MySQL username & password
  - `windows_integrated`: SQL Server Windows Integrated Auth (uses current process identity, passwordless, Windows hosts only)
  - `windows`: Explicit Windows domain/local credentials (SQL Server, Windows hosts only)
  - SQLite mode only requires the local `.db` / `.sqlite` path in `database` (no `host`/`port`/`username`/`password`).
- **SQL Server Compatibility & Named Instances**:
  - Supports **SQL Server 2008+** via TDS 7.3 (`tds73`).
  - Supports named instances in `host` (e.g. `127.0.0.1\SQLEXPRESS` or `SERVER\INST`), automatically resolved via **SQL Browser** (UDP 1434) when no custom non-default port is passed.
- **TLS (`tls_mode`)**:
  - Supports `disable`, `prefer` (auto-fallback to plaintext where supported), and `require`, plus `trust_server_certificate` (default `true` for internal self-signed certs).
  - MySQL / MariaDB, PostgreSQL, SQL Server, and Redis all use pure-Rust **TLS 1.2+** (`rustls` + `ring`, zero OpenSSL dependency).
  - **Legacy SQL Server TLS boundary**: If a target SQL Server only supports legacy TLS 1.0/1.1, set `tls_mode: "disable"` (if plaintext login is allowed) or fall back to `sqlcmd`.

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

### 2. `host-diag` (`remoteops-host-tool` / `remoteops-host-tool.exe`)

Single-file read-only cross-platform host diagnostics utility supporting **Windows x64** (native Win32 APIs) and **Linux x86_64** (native `/proc` & systemd unit parsing, zero external commands such as `systemctl`/`ss`/`netstat`/`lsof`) — eliminating shell encoding issues, truncated tables, proxy interference, and slow large-log reads.

| Tool | Risk | Description |
|---|---|---|
| `host_summary` | Read-only | OS version, uptime, CPU, memory, per-volume free disk space, and NIC IP addresses in one call |
| `list_services` | Read-only | Windows services (SCM API) or Linux systemd `.service` units & `/proc/<pid>/cgroup` state/PID with name/status filtering and redaction |
| `list_ports` | Read-only | Listening TCP/UDP ports mapped to PID, process name, and executable path (Win32 IP Helper / Linux `/proc/net/*` + `/proc/<pid>/fd`) |
| `inspect_processes` | Read-only | Process list (PID/PPID/memory/CPU/command line); pass `locked_path` to identify processes locking a file (Windows Restart Manager / Linux `/proc/<pid>/fd`) |
| `tail_log` | Read-only | Reverse-read last N lines within a bounded **4 MiB** tail window with keyword/regex match, context, **UTF-8 / GB18030 / UTF-16LE / UTF-16BE** auto-detection, and redaction |
| `probe_network` | Read-only | Clean TCP port check, DNS lookup, TLS certificate expiry check, and read-only HTTP GET/HEAD |

---

## Build & Package

Managed as a Cargo workspace with one-command release builds and Tool Center ZIP packaging for both Windows x64 and Linux x86_64. The RemoteOps Tool Center always verifies package **SHA-256** integrity; Windows EV Authenticode signing is an optional release hardening step.

### Windows x64 (`Build-ToolPackage.ps1`)

```powershell
# 1. Build & package (static CRT release build for x86_64-pc-windows-msvc -> Tool Center ZIP + SHA-256 under dist/)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName db-query
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName host-diag

# 2. Optional release hardening: sign with local EV code-signing certificate
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName db-query -SignThumbprint <YOUR_CERT_THUMBPRINT>
```

### Linux x86_64 (`Build-ToolPackage.sh`)

```bash
# Build & package (release build -> Tool Center ZIP with 0755 executable bit + package-manifest.json under dist/)
./scripts/Build-ToolPackage.sh db-query
./scripts/Build-ToolPackage.sh host-diag
```

Outputs `dist/<tool>-<version>-<os>-x86_64/<tool>-<version>-<os>-x86_64.zip` and `package-manifest.json` (with byte size and `SHA-256`), ready to upload via the RemoteOps Relay Admin UI or `upload_relay_tool_package` + `manage_relay_tools`.

### Quality Checks

```powershell
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

---

## Repository Layout & Adding Tools

```text
RemoteOps-Tools/
├── Cargo.toml                  # Shared workspace dependencies and versioning
├── crates/
│   ├── tool-common/            # Shared STDIO MCP framing, isError passthrough, timeout & redaction helpers
│   └── transfer-proto/         # Standalone experimental protocol prototype (not included in stable release bundles)
├── tools/
│   ├── db-query/               # PostgreSQL / SQL Server / MySQL / SQLite / Redis diagnostics
│   ├── host-diag/              # Cross-platform (Windows x64 / Linux x86_64) host diagnostics
│   └── fast-transfer*/         # Standalone experimental high-speed transfer prototypes (not included in stable release bundles)
└── scripts/
    ├── Build-ToolPackage.ps1   # Windows x64 static CRT build, optional EV sign, and Tool Center ZIP packager
    └── Build-ToolPackage.sh    # Linux x86_64 release build and Tool Center ZIP packager (preserves 0755 bit)
```

To add a new tool, create a crate under `tools/<tool-name>/` depending on `tool-common`, keep it **static single-file, UTF-8 output, temp-dir only, zero credentials on disk**, and package with `Build-ToolPackage.ps1` (Windows) or `Build-ToolPackage.sh` (Linux).

---

## License

Released under the [MIT License](LICENSE).
