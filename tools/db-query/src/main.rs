mod limits;
mod models;
mod mssql;
mod mysql;
mod pg;
mod redis_db;
mod sql_guard;
mod sqlite;

use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteSqlInput, ListTablesInput,
    QueryReadonlyInput, RedisConnectionInput, RedisExecInput, RedisGetValueInput,
    RedisScanKeysInput,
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
        description = "Test PostgreSQL, SQL Server, MySQL/MariaDB, or SQLite connectivity and return server version, active database, and login user. Credentials stay in memory for this call only."
    )]
    async fn test_connection(
        &self,
        Parameters(input): Parameters<DbConnectionInput>,
    ) -> CallToolResult {
        if let Err((code, msg)) = input.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        let fut = async {
            match input.db_type {
                DbType::Postgres => pg::test_connection(&input, timeout).await,
                DbType::Sqlserver => mssql::test_connection(&input, timeout).await,
                DbType::Mysql => mysql::test_connection(&input, timeout).await,
                DbType::Sqlite => sqlite::test_connection(&input, timeout).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "list_tables",
        description = "List tables and views in PostgreSQL, SQL Server, MySQL/MariaDB, or SQLite with optional schema filter and row limit."
    )]
    async fn list_tables(&self, Parameters(input): Parameters<ListTablesInput>) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 20);
        let fut = async {
            match input.conn.db_type {
                DbType::Postgres => pg::list_tables(&input, timeout).await,
                DbType::Sqlserver => mssql::list_tables(&input, timeout).await,
                DbType::Mysql => mysql::list_tables(&input, timeout).await,
                DbType::Sqlite => sqlite::list_tables(&input, timeout).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "describe_table",
        description = "Inspect column names, data types, nullability, and default values for a target table."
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
                DbType::Postgres => pg::describe_table(&input, timeout).await,
                DbType::Sqlserver => mssql::describe_table(&input, timeout).await,
                DbType::Mysql => mysql::describe_table(&input, timeout).await,
                DbType::Sqlite => sqlite::describe_table(&input, timeout).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "query_readonly",
        description = "Execute a single read-only SQL query (SELECT / WITH / SHOW / EXPLAIN / VALUES only). Defaults to 200 rows (max 1000) and 30s timeout; returns JSON columns and rows."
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
                DbType::Sqlserver => mssql::query_readonly(&input, timeout).await,
                DbType::Mysql => mysql::query_readonly(&input, timeout).await,
                DbType::Sqlite => sqlite::query_readonly(&input, timeout).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "execute_sql",
        description = "Explicitly execute a mutating or DDL SQL statement (INSERT / UPDATE / DELETE / DDL) and return rows_affected. Use only when the user explicitly requests database modifications."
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
                DbType::Postgres => pg::execute_sql(&input.conn, &input.sql, timeout).await,
                DbType::Sqlserver => mssql::execute_sql(&input.conn, &input.sql, timeout).await,
                DbType::Mysql => mysql::execute_sql(&input.conn, &input.sql, timeout).await,
                DbType::Sqlite => sqlite::execute_sql(&input.conn, &input.sql, timeout).await,
            }
        };
        match run_with_timeout(timeout, fut).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "redis_ping",
        description = "Test Redis connectivity on the selected logical DB and return version, memory usage, and key count."
    )]
    async fn redis_ping(
        &self,
        Parameters(input): Parameters<RedisConnectionInput>,
    ) -> CallToolResult {
        if let Err((code, msg)) = input.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.timeout_secs, 15);
        match run_with_timeout(timeout, redis_db::ping(&input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "redis_scan_keys",
        description = "Paginate Redis keys using non-blocking SCAN by pattern, returning key names, types, and TTLs (never uses blocking KEYS *)."
    )]
    async fn redis_scan_keys(
        &self,
        Parameters(input): Parameters<RedisScanKeysInput>,
    ) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 20);
        match run_with_timeout(timeout, redis_db::scan_keys(&input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "redis_get_value",
        description = "Read-only inspection of a Redis key value and TTL for String, Hash, List, Set, or ZSet with bounded item and payload limits."
    )]
    async fn redis_get_value(
        &self,
        Parameters(input): Parameters<RedisGetValueInput>,
    ) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 20);
        match run_with_timeout(timeout, redis_db::get_value(&input)).await {
            Ok(v) => ok_json(&v),
            Err((code, msg)) => err_result(code, msg),
        }
    }

    #[tool(
        name = "redis_exec",
        description = "Explicitly execute any structured Redis command (e.g. SET / DEL / EXPIRE / HSET) with array arguments and zero shell escaping."
    )]
    async fn redis_exec(&self, Parameters(input): Parameters<RedisExecInput>) -> CallToolResult {
        if let Err((code, msg)) = input.conn.validate() {
            return err_result(code, msg);
        }
        let timeout = clamp_timeout_secs(input.conn.timeout_secs, 20);
        match run_with_timeout(timeout, redis_db::exec_command(&input)).await {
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
                "RemoteOps lightweight database diagnostic tool supporting PostgreSQL, SQL Server, MySQL/MariaDB, SQLite, and Redis (connectivity, schema/key inspection, read-only queries, and explicit writes). Prefer read-only tools for investigation.",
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
