# RemoteOps Tools

独立的 [RemoteOps](https://github.com/schneelolz/RemoteOps) 工具中心（Tool Center）轻量小工具仓库。每个工具均编译为单文件、零外部依赖的原生可执行程序，可直接上传至 Relay 工具中心或通过外部 HTTPS 直链下发。

## 目录结构

- `crates/tool-common`：共用的 MCP STDIO 返回包装（强制通过 `isError: true` 返回可读错误，确保失败后 AI 可顺畅回退）、凭据脱敏与统一超时控制。
- `tools/db-query`（`remoteops-db-tool`）：轻量数据库诊断与执行工具，支持 **PostgreSQL** 与 **SQL Server**（免 ODBC / 免 PowerShell 转义），提供：
  - `test_connection`：测试连通性与版本信息
  - `list_tables`：列出 Schema 与表名
  - `describe_table`：查看表字段、类型、可空性与默认值
  - `query_readonly`：单条只读查询（强制只读拦截 + 行数上限 + 超时控制）
  - `execute_sql`：显式写入/变更 SQL（返回受影响行数）
- `scripts/Build-ToolPackage.ps1`：一键编译、可选 EV 签名并打包为工具中心标准 ZIP（生成 `SHA256` 与精确字节大小）。

## 构建与打包

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ToolPackage.ps1 -ToolName db-query
```
