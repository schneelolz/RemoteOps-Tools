//! 登记式多节点清单与节点选取逻辑。

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// 单个登记节点的配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeEntry {
    /// 节点唯一 ID（例如 `gz-01`、`hk-fast`）。
    pub id: String,
    /// 节点展示名称。
    #[serde(default)]
    pub name: String,
    /// 节点公网/内网地址（`ip:port` 或 `host:port`）。
    pub addr: String,
    /// 节点自签名 TLS 证书的 SHA-256 指纹（小写十六进制，可带 `sha256:` 或冒号）。
    pub cert_pin: String,
    /// 是否启用该节点。
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 优先级（数值越小越优先）。
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// 自由标签（如 `linux`、`high-bw`、`backup`）。
    #[serde(default)]
    pub tags: Vec<String>,
    /// 直接配置的签发密钥（建议仅放在本机受限文件中，不要进 Git）。
    #[serde(default)]
    pub master_key: Option<String>,
    /// 从环境变量读取签发密钥的变量名（推荐）。
    #[serde(default)]
    pub master_key_env: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_priority() -> i32 {
    100
}

impl NodeEntry {
    /// 解析该节点的签发密钥（优先 `master_key_env`，其次 `master_key`）。
    pub fn resolve_master_key(&self) -> anyhow::Result<String> {
        if let Some(env_name) = &self.master_key_env {
            let env_name = env_name.trim();
            if !env_name.is_empty() {
                if let Ok(val) = std::env::var(env_name) {
                    if !val.trim().is_empty() {
                        return Ok(val);
                    }
                }
            }
        }
        if let Some(key) = &self.master_key {
            if !key.trim().is_empty() {
                return Ok(key.clone());
            }
        }
        bail!(
            "节点 '{}' 未配置可用的 master_key 或环境变量 {:?}",
            self.id,
            self.master_key_env
        )
    }
}

/// 节点登记表文件格式（JSON）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeRegistry {
    /// 已登记节点列表（1 台到 100 台均按同一结构管理）。
    pub nodes: Vec<NodeEntry>,
}

impl NodeRegistry {
    /// 从 JSON 文件读取节点登记表。
    pub fn load_from_path(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path_ref = path.as_ref();
        let text = std::fs::read_to_string(path_ref)
            .with_context(|| format!("读取节点登记表失败：{}", path_ref.display()))?;
        let reg: Self = serde_json::from_str(&text)
            .with_context(|| format!("解析节点登记表 JSON 失败：{}", path_ref.display()))?;
        Ok(reg)
    }

    /// 查找指定 ID 的已启用节点。
    pub fn find_enabled(&self, id: &str) -> Option<&NodeEntry> {
        self.nodes.iter().find(|n| n.enabled && n.id == id)
    }

    /// 返回所有已启用节点。
    pub fn enabled_nodes(&self) -> Vec<&NodeEntry> {
        self.nodes.iter().filter(|n| n.enabled).collect()
    }
}
