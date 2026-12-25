//! 分块蓄水池缓存（ChunkPool）。
//!
//! 统一支持两种传输节奏：
//! - 边传边取：上传与下载速度接近时，数据仅短暂经过内存队列，硬盘 0 占用；
//! - 速度有差或错开时间：超出单文件内存上限的块自动落到临时磁盘，
//!   **下载方每读走一块就立即释放/删除**，传输结束自动清零。

use anyhow::{Context, bail};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};

/// 蓄水池缓存配置。
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// 单个文件允许占用的内存缓存上限（字节）。
    pub max_file_mem_bytes: u64,
    /// 节点全局允许占用的内存缓存上限（字节）。
    pub max_global_mem_bytes: u64,
    /// 节点允许占用的临时磁盘缓存总上限（字节）。
    pub max_disk_bytes: u64,
    /// 临时磁盘分块存放目录。
    pub spill_dir: PathBuf,
    /// 任务空闲过期时长。
    pub ttl: Duration,
}

/// 缓存统计快照（用于探活响应）。
#[derive(Debug, Clone, Default)]
pub struct PoolStats {
    /// 当前活跃任务数。
    pub active_transfers: usize,
    /// 当前内存已用字节数。
    pub mem_used_bytes: u64,
    /// 当前临时盘已用字节数。
    pub disk_used_bytes: u64,
}

enum ChunkStorage {
    Memory(Vec<u8>),
    Disk { path: PathBuf, len: usize },
}

struct StoredChunk {
    index: u32,
    storage: ChunkStorage,
}

impl StoredChunk {
    fn len(&self) -> usize {
        match &self.storage {
            ChunkStorage::Memory(v) => v.len(),
            ChunkStorage::Disk { len, .. } => *len,
        }
    }
}

struct TransferSlot {
    file_id: String,
    file_name: String,
    expected_total_size: Option<u64>,
    chunk_size: usize,
    chunks: VecDeque<StoredChunk>,
    next_upload_index: u32,
    next_download_index: u32,
    mem_bytes: u64,
    disk_bytes: u64,
    uploaded_bytes: u64,
    upload_done: bool,
    upload_sha256: Option<String>,
    download_started: bool,
    download_done: bool,
    failed: Option<String>,
    last_active: Instant,
    notify: Arc<Notify>,
}

struct PoolInner {
    slots: HashMap<String, TransferSlot>,
    mem_used_bytes: u64,
    disk_used_bytes: u64,
}

/// 可在多线程任务间共享的分块蓄水池。
#[derive(Clone)]
pub struct ChunkPool {
    config: PoolConfig,
    inner: Arc<Mutex<PoolInner>>,
}

impl ChunkPool {
    /// 创建新的分块蓄水池，并确保临时目录存在。
    pub fn new(config: PoolConfig) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&config.spill_dir)
            .with_context(|| format!("创建缓存目录失败：{}", config.spill_dir.display()))?;
        Ok(Self {
            config,
            inner: Arc::new(Mutex::new(PoolInner {
                slots: HashMap::new(),
                mem_used_bytes: 0,
                disk_used_bytes: 0,
            })),
        })
    }

    /// 返回当前缓存使用快照。
    pub async fn stats(&self) -> PoolStats {
        let guard = self.inner.lock().await;
        PoolStats {
            active_transfers: guard.slots.len(),
            mem_used_bytes: guard.mem_used_bytes,
            disk_used_bytes: guard.disk_used_bytes,
        }
    }

    /// 为一个新的上传任务创建缓存槽位。
    pub async fn create_upload(
        &self,
        file_id: String,
        file_name: String,
        expected_total_size: Option<u64>,
        chunk_size: usize,
    ) -> anyhow::Result<()> {
        let mut guard = self.inner.lock().await;
        if guard.slots.contains_key(&file_id) {
            bail!("文件任务 '{file_id}' 已存在，请更换 file_id");
        }
        guard.slots.insert(
            file_id.clone(),
            TransferSlot {
                file_id,
                file_name,
                expected_total_size,
                chunk_size,
                chunks: VecDeque::new(),
                next_upload_index: 0,
                next_download_index: 0,
                mem_bytes: 0,
                disk_bytes: 0,
                uploaded_bytes: 0,
                upload_done: false,
                upload_sha256: None,
                download_started: false,
                download_done: false,
                failed: None,
                last_active: Instant::now(),
                notify: Arc::new(Notify::new()),
            },
        );
        Ok(())
    }

    /// 写入下一个顺序分块；若内存达到上限则自动溢出到临时磁盘。
    pub async fn push_chunk(&self, file_id: &str, index: u32, data: Vec<u8>) -> anyhow::Result<()> {
        let chunk_len = data.len() as u64;
        let wait_deadline = Instant::now() + Duration::from_secs(60);

        loop {
            let notify = {
                let mut guard = self.inner.lock().await;
                let mem_used_global = guard.mem_used_bytes;
                let disk_used_global = guard.disk_used_bytes;

                let slot = guard
                    .slots
                    .get_mut(file_id)
                    .ok_or_else(|| anyhow::anyhow!("文件任务 '{file_id}' 不存在或已过期"))?;
                if let Some(err) = &slot.failed {
                    bail!("文件任务已失败：{err}");
                }
                if index != slot.next_upload_index {
                    bail!(
                        "分块序号不连续：期望 {}，实际 {index}",
                        slot.next_upload_index
                    );
                }

                let can_use_mem = slot.mem_bytes + chunk_len <= self.config.max_file_mem_bytes
                    && mem_used_global + chunk_len <= self.config.max_global_mem_bytes;
                let can_use_disk = disk_used_global + chunk_len <= self.config.max_disk_bytes;

                if can_use_mem {
                    slot.chunks.push_back(StoredChunk {
                        index,
                        storage: ChunkStorage::Memory(data),
                    });
                    slot.mem_bytes += chunk_len;
                    slot.uploaded_bytes += chunk_len;
                    slot.next_upload_index += 1;
                    slot.last_active = Instant::now();
                    let n = Arc::clone(&slot.notify);
                    guard.mem_used_bytes += chunk_len;
                    drop(guard);
                    n.notify_waiters();
                    return Ok(());
                }

                if can_use_disk {
                    let dir = self.config.spill_dir.join(file_id);
                    tokio::fs::create_dir_all(&dir)
                        .await
                        .with_context(|| format!("创建分块临时目录失败：{}", dir.display()))?;
                    let path = dir.join(format!("{index:08}.blk"));
                    tokio::fs::write(&path, &data)
                        .await
                        .with_context(|| format!("写入临时分块失败：{}", path.display()))?;
                    slot.chunks.push_back(StoredChunk {
                        index,
                        storage: ChunkStorage::Disk {
                            path,
                            len: data.len(),
                        },
                    });
                    slot.disk_bytes += chunk_len;
                    slot.uploaded_bytes += chunk_len;
                    slot.next_upload_index += 1;
                    slot.last_active = Instant::now();
                    let n = Arc::clone(&slot.notify);
                    guard.disk_used_bytes += chunk_len;
                    drop(guard);
                    n.notify_waiters();
                    return Ok(());
                }

                Arc::clone(&slot.notify)
            };

            if Instant::now() >= wait_deadline {
                bail!("节点缓存已满且下载端长时间未消费，上传等待超时");
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), notify.notified()).await;
        }
    }

    /// 标记上传已完成，并记录上传端汇总的 SHA-256。
    pub async fn finish_upload(&self, file_id: &str, sha256: String) -> anyhow::Result<u64> {
        let mut guard = self.inner.lock().await;
        let slot = guard
            .slots
            .get_mut(file_id)
            .ok_or_else(|| anyhow::anyhow!("文件任务 '{file_id}' 不存在或已过期"))?;
        slot.upload_done = true;
        slot.upload_sha256 = Some(sha256);
        slot.last_active = Instant::now();
        let total = slot.uploaded_bytes;
        let n = Arc::clone(&slot.notify);
        drop(guard);
        n.notify_waiters();
        Ok(total)
    }

    /// 标记上传异常失败，唤醒可能正在等待数据的下载端。
    pub async fn fail_upload(&self, file_id: &str, reason: String) {
        let mut guard = self.inner.lock().await;
        if let Some(slot) = guard.slots.get_mut(file_id) {
            slot.failed = Some(reason);
            slot.last_active = Instant::now();
            let n = Arc::clone(&slot.notify);
            drop(guard);
            n.notify_waiters();
        }
    }

    /// 等待任务出现并开始下载（支持“下载方比上传方先连上”或“边传边取”）。
    pub async fn begin_download(
        &self,
        file_id: &str,
    ) -> anyhow::Result<(String, Option<u64>, usize)> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            {
                let mut guard = self.inner.lock().await;
                if let Some(slot) = guard.slots.get_mut(file_id) {
                    if let Some(err) = &slot.failed {
                        bail!("文件任务已失败：{err}");
                    }
                    if slot.download_started {
                        bail!("文件任务 '{file_id}' 已被其他下载连接占用");
                    }
                    slot.download_started = true;
                    slot.last_active = Instant::now();
                    return Ok((
                        slot.file_name.clone(),
                        slot.expected_total_size,
                        slot.chunk_size,
                    ));
                }
            }
            if Instant::now() >= deadline {
                bail!("等待上传开始超时：未找到文件任务 '{file_id}'");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// 弹出下一块数据并立即释放内存或删除临时磁盘文件。
    /// 返回 `Ok(None)` 表示已全部读完且上传已结束。
    pub async fn pop_chunk(&self, file_id: &str) -> anyhow::Result<Option<(u32, Vec<u8>)>> {
        let wait_deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let (maybe_chunk, notify, done, expected_sha) = {
                let mut guard = self.inner.lock().await;
                let mut popped_mem = 0u64;
                let mut popped_disk = 0u64;

                let (res_chunk, n, is_done, sha_opt) = {
                    let slot = guard
                        .slots
                        .get_mut(file_id)
                        .ok_or_else(|| anyhow::anyhow!("文件任务 '{file_id}' 不存在或已过期"))?;
                    if let Some(err) = &slot.failed {
                        bail!("文件任务已失败：{err}");
                    }
                    if let Some(chunk) = slot.chunks.pop_front() {
                        let len = chunk.len() as u64;
                        match &chunk.storage {
                            ChunkStorage::Memory(_) => {
                                slot.mem_bytes = slot.mem_bytes.saturating_sub(len);
                                popped_mem = len;
                            }
                            ChunkStorage::Disk { .. } => {
                                slot.disk_bytes = slot.disk_bytes.saturating_sub(len);
                                popped_disk = len;
                            }
                        }
                        slot.next_download_index = chunk.index + 1;
                        slot.last_active = Instant::now();
                        (Some(chunk), Arc::clone(&slot.notify), false, None)
                    } else if slot.upload_done {
                        slot.download_done = true;
                        slot.last_active = Instant::now();
                        (
                            None,
                            Arc::clone(&slot.notify),
                            true,
                            slot.upload_sha256.clone(),
                        )
                    } else {
                        (None, Arc::clone(&slot.notify), false, None)
                    }
                };

                guard.mem_used_bytes = guard.mem_used_bytes.saturating_sub(popped_mem);
                guard.disk_used_bytes = guard.disk_used_bytes.saturating_sub(popped_disk);
                (res_chunk, n, is_done, sha_opt)
            };

            if let Some(chunk) = maybe_chunk {
                let idx = chunk.index;
                let bytes = match chunk.storage {
                    ChunkStorage::Memory(v) => v,
                    ChunkStorage::Disk { path, .. } => {
                        let data = tokio::fs::read(&path)
                            .await
                            .with_context(|| format!("读取临时分块失败：{}", path.display()))?;
                        let _ = tokio::fs::remove_file(&path).await;
                        data
                    }
                };
                notify.notify_waiters();
                return Ok(Some((idx, bytes)));
            }

            if done {
                let _ = expected_sha;
                self.remove_slot(file_id).await;
                return Ok(None);
            }

            if Instant::now() >= wait_deadline {
                bail!("等待上传端下一块数据超时");
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), notify.notified()).await;
        }
    }

    /// 主动移除指定槽位并回收其所有内存与磁盘分块。
    pub async fn remove_slot(&self, file_id: &str) {
        let mut guard = self.inner.lock().await;
        if let Some(slot) = guard.slots.remove(file_id) {
            guard.mem_used_bytes = guard.mem_used_bytes.saturating_sub(slot.mem_bytes);
            guard.disk_used_bytes = guard.disk_used_bytes.saturating_sub(slot.disk_bytes);
            drop(guard);
            let dir = self.config.spill_dir.join(file_id);
            let _ = tokio::fs::remove_dir_all(&dir).await;
        }
    }

    /// 清理所有已完成或空闲超时的槽位。
    pub async fn cleanup_expired(&self) -> usize {
        let now = Instant::now();
        let expired_ids: Vec<String> = {
            let guard = self.inner.lock().await;
            guard
                .slots
                .values()
                .filter(|s| s.download_done || now.duration_since(s.last_active) > self.config.ttl)
                .map(|s| s.file_id.clone())
                .collect()
        };
        let count = expired_ids.len();
        for id in expired_ids {
            self.remove_slot(&id).await;
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pool(max_file_mem: u64, ttl: Duration) -> ChunkPool {
        let unique = format!(
            "remoteops-transfer-test-{}-{}",
            std::process::id(),
            crate::ticket::now_unix_secs()
        );
        let dir = std::env::temp_dir().join(unique);
        ChunkPool::new(PoolConfig {
            max_file_mem_bytes: max_file_mem,
            max_global_mem_bytes: 1024 * 1024,
            max_disk_bytes: 10 * 1024 * 1024,
            spill_dir: dir,
            ttl,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn memory_passthrough_and_auto_release() {
        let pool = test_pool(1024 * 1024, Duration::from_secs(60));
        pool.create_upload("f1".into(), "demo.bin".into(), Some(10), 5)
            .await
            .unwrap();
        pool.push_chunk("f1", 0, b"hello".to_vec()).await.unwrap();
        pool.push_chunk("f1", 1, b"world".to_vec()).await.unwrap();
        pool.finish_upload("f1", "abc".into()).await.unwrap();

        let st = pool.stats().await;
        assert_eq!(st.mem_used_bytes, 10);
        assert_eq!(st.disk_used_bytes, 0);

        pool.begin_download("f1").await.unwrap();
        assert_eq!(pool.pop_chunk("f1").await.unwrap().unwrap().1, b"hello");
        assert_eq!(pool.stats().await.mem_used_bytes, 5);
        assert_eq!(pool.pop_chunk("f1").await.unwrap().unwrap().1, b"world");
        assert_eq!(pool.stats().await.mem_used_bytes, 0);
        assert!(pool.pop_chunk("f1").await.unwrap().is_none());
        assert_eq!(pool.stats().await.active_transfers, 0);
    }

    #[tokio::test]
    async fn spill_to_disk_and_delete_on_read() {
        let pool = test_pool(4, Duration::from_secs(60));
        pool.create_upload("spill1".into(), "big.bin".into(), Some(12), 4)
            .await
            .unwrap();
        pool.push_chunk("spill1", 0, b"aaaa".to_vec())
            .await
            .unwrap();
        pool.push_chunk("spill1", 1, b"bbbb".to_vec())
            .await
            .unwrap();
        pool.push_chunk("spill1", 2, b"cccc".to_vec())
            .await
            .unwrap();
        pool.finish_upload("spill1", "xyz".into()).await.unwrap();

        let st = pool.stats().await;
        assert_eq!(st.mem_used_bytes, 4);
        assert_eq!(st.disk_used_bytes, 8);

        pool.begin_download("spill1").await.unwrap();
        assert_eq!(pool.pop_chunk("spill1").await.unwrap().unwrap().1, b"aaaa");
        assert_eq!(pool.pop_chunk("spill1").await.unwrap().unwrap().1, b"bbbb");
        assert_eq!(pool.pop_chunk("spill1").await.unwrap().unwrap().1, b"cccc");
        assert!(pool.pop_chunk("spill1").await.unwrap().is_none());
        let st_after = pool.stats().await;
        assert_eq!(st_after.mem_used_bytes, 0);
        assert_eq!(st_after.disk_used_bytes, 0);
    }

    #[tokio::test]
    async fn cleanup_removes_expired_slots() {
        let pool = test_pool(1024, Duration::from_millis(10));
        pool.create_upload("exp1".into(), "old.bin".into(), Some(3), 3)
            .await
            .unwrap();
        pool.push_chunk("exp1", 0, b"old".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let removed = pool.cleanup_expired().await;
        assert_eq!(removed, 1);
        assert_eq!(pool.stats().await.mem_used_bytes, 0);
    }
}
