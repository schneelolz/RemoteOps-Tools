use remoteops_transfer_node::{NodeConfig, load_or_generate_tls_config, serve_listener};
use remoteops_transfer_tool::{
    download_remote_file, issue_ticket_pair, probe_one_node, upload_local_file,
};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;
use transfer_proto::pool::PoolConfig;
use transfer_proto::registry::NodeEntry;
use transfer_proto::ticket::{TicketOp, TicketPayload, now_unix_secs, sign_ticket};

async fn spawn_test_node(max_file_mem_bytes: u64) -> (NodeEntry, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "remoteops-e2e-{}-{}",
        std::process::id(),
        remoteops_transfer_tool::make_unique_id("node")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_file = dir.join("node-cert.der");
    let key_file = dir.join("node-key.der");
    let spill_dir = dir.join("spill");
    let node_id = "test-node-01".to_owned();
    let master_key = "test-master-secret-key".to_owned();

    let (tls_cfg, cert_pin) = load_or_generate_tls_config(&cert_file, &key_file, &node_id).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let cfg = NodeConfig {
        node_id: node_id.clone(),
        master_key: master_key.clone(),
        cert_file,
        key_file,
        pool: PoolConfig {
            max_file_mem_bytes,
            max_global_mem_bytes: max_file_mem_bytes * 2,
            max_disk_bytes: 20 * 1024 * 1024,
            spill_dir,
            ttl: Duration::from_secs(60),
        },
    };
    tokio::spawn(async move {
        let _ = serve_listener(listener, tls_cfg, cfg).await;
    });

    let entry = NodeEntry {
        id: node_id,
        name: "测试节点".to_owned(),
        addr,
        cert_pin,
        enabled: true,
        priority: 10,
        tags: vec!["test".to_owned()],
        master_key: Some(master_key),
        master_key_env: None,
    };
    (entry, dir)
}

#[tokio::test]
async fn e2e_probe_and_store_and_forward() {
    let (node, dir) = spawn_test_node(2 * 1024 * 1024).await;

    let probe = probe_one_node(&node).await;
    assert!(probe.online, "探活应在线：{:?}", probe.error);
    assert_eq!(probe.active_transfers, Some(0));

    let src = dir.join("source.bin");
    let dst = dir.join("downloaded.bin");
    let payload: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &payload).unwrap();

    let pair = issue_ticket_pair(&node, None, 10 * 1024 * 1024, 300).unwrap();
    let up = upload_local_file(
        &pair.addr,
        &pair.cert_pin,
        &pair.upload_ticket,
        &src,
        Some(64 * 1024),
    )
    .await
    .unwrap();
    assert_eq!(up.total_bytes, payload.len() as u64);

    // 上传完成后未下载前，节点应暂存该任务。
    let probe_mid = probe_one_node(&node).await;
    assert_eq!(probe_mid.active_transfers, Some(1));

    let dn = download_remote_file(&pair.addr, &pair.cert_pin, &pair.download_ticket, &dst)
        .await
        .unwrap();
    assert_eq!(dn.total_bytes, payload.len() as u64);
    assert_eq!(dn.sha256, up.sha256);
    assert_eq!(std::fs::read(&dst).unwrap(), payload);

    // 下载完成后节点应自动清零缓存。
    let probe_end = probe_one_node(&node).await;
    assert_eq!(probe_end.active_transfers, Some(0));
    assert_eq!(probe_end.mem_used_bytes, Some(0));
    assert_eq!(probe_end.disk_used_bytes, Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_concurrent_stream_with_disk_spill() {
    // 故意把单文件内存池压到 64 KiB，迫使超出部分落到临时磁盘分块并读完即删。
    let (node, dir) = spawn_test_node(64 * 1024).await;

    let src = dir.join("big.bin");
    let dst = dir.join("big-out.bin");
    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 31) % 256) as u8).collect();
    std::fs::write(&src, &payload).unwrap();

    let pair = issue_ticket_pair(&node, None, 10 * 1024 * 1024, 300).unwrap();
    let up_addr = pair.addr.clone();
    let up_pin = pair.cert_pin.clone();
    let up_ticket = pair.upload_ticket.clone();
    let src_clone = src.clone();

    let dn_addr = pair.addr.clone();
    let dn_pin = pair.cert_pin.clone();
    let dn_ticket = pair.download_ticket.clone();
    let dst_clone = dst.clone();

    // 边传边取（同时启动下载和上传）。
    let up_task = tokio::spawn(async move {
        upload_local_file(&up_addr, &up_pin, &up_ticket, &src_clone, Some(64 * 1024)).await
    });
    let dn_task = tokio::spawn(async move {
        download_remote_file(&dn_addr, &dn_pin, &dn_ticket, &dst_clone).await
    });

    let (up_res, dn_res) = tokio::join!(up_task, dn_task);
    let up = up_res.unwrap().unwrap();
    let dn = dn_res.unwrap().unwrap();
    assert_eq!(up.sha256, dn.sha256);
    assert_eq!(std::fs::read(&dst).unwrap(), payload);

    let probe_end = probe_one_node(&node).await;
    assert_eq!(probe_end.active_transfers, Some(0));
    assert_eq!(probe_end.mem_used_bytes, Some(0));
    assert_eq!(probe_end.disk_used_bytes, Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_security_rejects_bad_pin_expired_and_replay() {
    let (node, dir) = spawn_test_node(1024 * 1024).await;
    let src = dir.join("tiny.bin");
    std::fs::write(&src, b"secret-data").unwrap();

    // 1. 错证书指纹拦截
    let mut bad_node = node.clone();
    bad_node.cert_pin = "00".repeat(32);
    let bad_probe = probe_one_node(&bad_node).await;
    assert!(!bad_probe.online);

    // 2. 过期门票拦截
    let expired_ticket = sign_ticket(
        node.master_key.as_deref().unwrap(),
        &TicketPayload {
            node_id: node.id.clone(),
            file_id: "exp_job".to_owned(),
            op: TicketOp::Upload,
            max_bytes: 1024,
            expires_at: now_unix_secs().saturating_sub(10),
            nonce: "expired-nonce".to_owned(),
        },
    )
    .unwrap();
    let err = upload_local_file(&node.addr, &node.cert_pin, &expired_ticket, &src, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("过期"), "实际报错：{err}");

    // 3. 同一张上传门票二次使用必须被防重放拦截
    let pair = issue_ticket_pair(&node, None, 1024 * 1024, 300).unwrap();
    upload_local_file(&pair.addr, &pair.cert_pin, &pair.upload_ticket, &src, None)
        .await
        .unwrap();
    let replay_err = upload_local_file(&pair.addr, &pair.cert_pin, &pair.upload_ticket, &src, None)
        .await
        .unwrap_err();
    assert!(
        replay_err.to_string().contains("重放") || replay_err.to_string().contains("使用过"),
        "实际报错：{replay_err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
