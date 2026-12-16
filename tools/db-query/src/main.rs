mod models;
mod mssql;
mod pg;
mod sql_guard;

use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteSqlInput, ListTablesInput,
    QueryReadonlyInput,
};
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use tool_common::{clamp_timeout_secs, err_result, ok_json, run_with_timeout};

#[derive(Clone, Default)]
struct DbQueryServer {
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl DbQueryServer {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "test_connection",
        description = "测试 PostgreSQL 或 SQL Server 数据库连接，返回服务端版本、当前库名和登录用户。凭据仅在内存中本次调用使用，不落盘。"
    )]
    async fn test_connection(&self, Parameters(input): Parameters<DbConnectionInput>) -> CallToolResult {
        if let Err((code, msg)) = input.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        let fut = async {
            match input.db_type {
                DbType::Postgres => pg::test_connection(&input).await,
                DbType::Sqlserver => mssql::test_connection(&input).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "list_tables",
        description = "列出 PostgreSQL 或 SQL Server 数据库中的表与视图，可按 schema 过滤并限制返回条数。"
    )]
    async fn list_tables(&self, Parameters(input): Parameters<ListTablesInput>) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 20);
        let fut = async {
            match input.conn.db_type {
                DbType::Postgres => pg::list_tables(&input).await,
                DbType::Sqlserver => mssql::list_tables(&input).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "describe_table",
        description = "查询指定数据表的字段名、数据类型、是否可空及默认值定义。"
    )]
    async fn describe_table(
        &self,
        Parameters(input): Parameters<DescribeTableInput>,
    ) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        if input.table.trim().is_empty() {
            return err_result("invalid_input", "table 不能为空");
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 20);
        let fut = async {
            match input.conn.db_type {
                DbType::Postgres => pg::describe_table(&input).await,
                DbType::Sqlserver => mssql::describe_table(&input).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "query_readonly",
        description = "执行单条只读 SQL 查询（仅允许 SELECT / WITH / SHOW / EXPLAIN / VALUES），默认限制最多返回 200 行和 30 秒超时；返回 columns 与 rows JSON。"
    )]
    async fn query_readonly(
        &self,
        Parameters(input): Parameters<QueryReadonlyInput>,
    ) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        if let Err(reason) = sql_guard::validate_readonly_sql(&input.sql) {
            return err_result("readonly_rejected", reason);
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 30);
        let fut = async {
            match input.conn.db_type {
                DbType::Postgres => pg::query_readonly(&input, timeout).await,
                DbType::Sqlserver => mssql::query_readonly(&input).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "execute_sql",
        description = "显式执行写入或变更 SQL（INSERT / UPDATE / DELETE / DDL 等），返回受影响行数 rows_affected。仅在用户明确要求修改数据库时使用。"
    )]
    async fn execute_sql(&self, Parameters(input): Parameters<ExecuteSqlInput>) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        if input.sql.trim().is_empty() {
            return err_result("invalid_input", "sql 不能为空");
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 30);
        let fut = async {
            match input.conn.db_type {
                DbType::Postgres => pg::execute_sql(&input.conn, &input.sql).await,
                DbType::Sqlserver => mssql::execute_sql(&input.conn, &input.sql).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for DbQueryServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "remoteops-db-tool",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "RemoteOps 轻量数据库排障工具：支持 PostgreSQL 与 SQL Server 的连接测试、表结构查看、只读查询（query_readonly）及显式写入（execute_sql）。排障优先使用只读工具。",
            )
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("remoteops-db-tool {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let server = DbQueryServer::new();
    if args.iter().any(|a| a == "--check-self") {
        let tools = server.tool_router.list_all();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "name": "remoteops-db-tool",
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
