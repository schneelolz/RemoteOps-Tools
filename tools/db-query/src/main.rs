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
        description = "测试 PostgreSQL、SQL Server、MySQL 或 SQLite 数据库连接，返回服务端版本、当前库名和登录用户。凭据仅在内存中本次调用使用，不落盘。"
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
        description = "列出 PostgreSQL、SQL Server、MySQL 或 SQLite 数据库中的表与视图，可按 schema 过滤并限制返回条数。"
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
        description = "测试 Redis 连通性并切换逻辑库，返回版本、内存占用与当前 DB Key 总数。"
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
        description = "使用安全的 SCAN 游标按 pattern 分页扫描 Redis Key，返回名称、类型与 TTL 过期时间（不使用会阻塞服务的 KEYS *）。"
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
        description = "只读查看指定 Redis Key 的内容与 TTL，支持 String、Hash、List、Set、ZSet，自动限制大集合返回条数。"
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
        description = "显式执行任意 Redis 命令（如 SET / DEL / EXPIRE / HSET 等），结构化传参，无需 Shell 转义。"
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
                "RemoteOps 轻量数据库排障工具：支持 PostgreSQL、SQL Server、MySQL、SQLite 与 Redis 的连接测试、结构/键查看、只读查询及显式写入。排障优先使用只读工具。",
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
