use anyhow::{Context, bail};
use remoteops_transfer_node::{NodeConfig, load_or_generate_tls_config, serve_listener};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;
use transfer_proto::pool::PoolConfig;
use transfer_proto::{
    DEFAULT_MAX_DISK_BYTES, DEFAULT_MAX_FILE_MEM_BYTES, DEFAULT_TRANSFER_TTL_SECS,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("remoteops-transfer-node {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }

    let listen = get_arg(&args, "--listen").unwrap_or_else(|| "0.0.0.0:19443".to_owned());
    let node_id = get_arg(&args, "--node-id").unwrap_or_else(|| "node-01".to_owned());
    let master_key = get_arg(&args, "--master-key")
        .or_else(|| std::env::var("TRANSFER_NODE_MASTER_KEY").ok())
        .unwrap_or_default();
    if master_key.trim().is_empty() {
        bail!("必须通过 --master-key 或环境变量 TRANSFER_NODE_MASTER_KEY 提供节点主密钥");
    }

    let cert_file = PathBuf::from(
        get_arg(&args, "--cert-file").unwrap_or_else(|| "./node-cert.der".to_owned()),
    );
    let key_file =
        PathBuf::from(get_arg(&args, "--key-file").unwrap_or_else(|| "./node-key.der".to_owned()));
    let spill_dir = PathBuf::from(get_arg(&args, "--spill-dir").unwrap_or_else(|| {
        std::env::temp_dir()
            .join("remoteops-transfer-cache")
            .to_string_lossy()
            .into_owned()
    }));

    let max_file_mem_bytes = parse_mb(&args, "--max-file-mem-mb")?
        .unwrap_or(DEFAULT_MAX_FILE_MEM_BYTES / (1024 * 1024))
        * 1024
        * 1024;
    let max_global_mem_bytes = parse_mb(&args, "--max-global-mem-mb")?.unwrap_or(256) * 1024 * 1024;
    let max_disk_bytes = parse_mb(&args, "--max-disk-mb")?
        .unwrap_or(DEFAULT_MAX_DISK_BYTES / (1024 * 1024))
        * 1024
        * 1024;
    let ttl_secs = parse_u64(&args, "--ttl-secs")?.unwrap_or(DEFAULT_TRANSFER_TTL_SECS);

    let (tls_cfg, cert_pin) = load_or_generate_tls_config(&cert_file, &key_file, &node_id)?;
    let listener = TcpListener::bind(&listen)
        .await
        .with_context(|| format!("监听地址失败：{listen}"))?;

    println!(
        "remoteops-transfer-node {} 已启动",
        env!("CARGO_PKG_VERSION")
    );
    println!("  node_id   : {node_id}");
    println!("  listen    : {listen}");
    println!("  cert_pin  : {cert_pin}");
    println!("  spill_dir : {}", spill_dir.display());
    println!(
        "  cache     : 单文件内存 {} MB / 全局内存 {} MB / 临时盘 {} MB / TTL {}s",
        max_file_mem_bytes / (1024 * 1024),
        max_global_mem_bytes / (1024 * 1024),
        max_disk_bytes / (1024 * 1024),
        ttl_secs
    );

    let cfg = NodeConfig {
        node_id,
        master_key,
        cert_file,
        key_file,
        pool: PoolConfig {
            max_file_mem_bytes,
            max_global_mem_bytes,
            max_disk_bytes,
            spill_dir,
            ttl: Duration::from_secs(ttl_secs),
        },
    };
    serve_listener(listener, tls_cfg, cfg).await
}

fn get_arg(args: &[String], flag: &str) -> Option<String> {
    let mut i = 1;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn parse_u64(args: &[String], flag: &str) -> anyhow::Result<Option<u64>> {
    match get_arg(args, flag) {
        Some(v) => {
            Ok(Some(v.parse::<u64>().with_context(|| {
                format!("参数 {flag} 必须是正整数，当前：{v}")
            })?))
        }
        None => Ok(None),
    }
}

fn parse_mb(args: &[String], flag: &str) -> anyhow::Result<Option<u64>> {
    parse_u64(args, flag)
}

fn print_help() {
    println!(
        "remoteops-transfer-node - RemoteOps 文件快传中转节点

用法：
  remoteops-transfer-node --listen 0.0.0.0:19443 --node-id node-01 --master-key <密钥>

参数：
  --listen <ip:port>          监听地址（默认 0.0.0.0:19443）
  --node-id <id>              节点唯一标识（默认 node-01）
  --master-key <key>          主密钥（也可通过环境变量 TRANSFER_NODE_MASTER_KEY 传入）
  --cert-file <path>          自签名证书 DER 文件（默认 ./node-cert.der，不存在则自动生成）
  --key-file <path>           私钥 DER 文件（默认 ./node-key.der，不存在则自动生成）
  --spill-dir <path>          临时分块缓存目录
  --max-file-mem-mb <MB>      单文件内存缓存上限（默认 64）
  --max-global-mem-mb <MB>    全局内存缓存上限（默认 256）
  --max-disk-mb <MB>          临时盘缓存总上限（默认 2048）
  --ttl-secs <sec>            任务空闲过期时长（默认 1800）
  --version / -V              输出版本号"
    );
}
