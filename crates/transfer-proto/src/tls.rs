//! TLS 证书指纹校验（SHA-256 Pinning）。
//!
//! 针对未备案、纯 IP、自签名证书的节点：不依赖公网域名与 CA 根证书，
//! 客户端仅接受叶证书 DER 字节 SHA-256 指纹与登记值完全一致的服务端。

use crate::{bytes_to_hex, hex_to_bytes};
use anyhow::bail;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// 计算叶证书 DER 的 SHA-256 指纹（64 位小写十六进制）。
pub fn cert_fingerprint_hex(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    bytes_to_hex(&hasher.finalize())
}

/// 标准化用户输入的证书指纹（去除可选 `sha256:` 前缀、冒号与空格）。
pub fn normalize_fingerprint(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let compact: String = without_prefix
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-' | '\t'))
        .collect();
    let bytes = hex_to_bytes(&compact)?;
    if bytes.len() != 32 {
        bail!("证书指纹必须是 32 字节（64 位十六进制）SHA-256 摘要");
    }
    Ok(bytes_to_hex(&bytes))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let mut hasher = Sha256::new();
        hasher.update(end_entity.as_ref());
        let actual: [u8; 32] = hasher.finalize().into();
        if actual == self.expected_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "TLS 证书指纹不匹配：期望 {}，实际 {}",
                bytes_to_hex(&self.expected_sha256),
                bytes_to_hex(&actual)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 构建锁定指定叶证书 SHA-256 指纹的 `rustls::ClientConfig`。
pub fn build_pinned_client_config(cert_pin: &str) -> anyhow::Result<Arc<ClientConfig>> {
    let normalized = normalize_fingerprint(cert_pin)?;
    let bytes = hex_to_bytes(&normalized)?;
    let expected: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("证书指纹长度不是 32 字节"))?;
    // 显式锁定 ring 加密后端，以维持静态链接与零外部 C 依赖兼容。
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_sha256: expected,
        provider: Arc::clone(&provider),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_accepts_colons_and_prefix() {
        let hex = "aa".repeat(32);
        assert_eq!(
            normalize_fingerprint(&format!("SHA256:{hex}")).unwrap(),
            hex
        );
        let with_colon = vec!["AA"; 32].join(":");
        assert_eq!(normalize_fingerprint(&with_colon).unwrap(), hex);
        assert!(normalize_fingerprint("deadbeef").is_err());
    }
}
