//! 自签名 RSA-2048 证书生成/持久化、SHA-256 指纹计算以及 rustls 自定义证书校验器。
//!
//! 严格对齐官方 LocalSend v1.18/v1.19：
//! - RSA-2048 密钥对 + 自签名 X.509 证书（`CN=LocalSend User`，无 SAN）
//! - `fingerprint` 为证书 DER 字节的 **大写十六进制 SHA-256**
//! - 显式使用 `rustls::crypto::ring::default_provider()`，禁用 `aws-lc-rs` 与 OpenSSL

use anyhow::Context;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, RootCertStore,
    SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{Debug, Display, Formatter};
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Once};
use x509_parser::asn1_rs::FromDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::nom::AsBytes;
use x509_parser::pem::Pem;
use x509_parser::x509::SubjectPublicKeyInfo;

static CRYPTO_PROVIDER_INIT: Once = Once::new();

/// 安装全局 `rustls` ring 加密提供者（幂等，可重复调用）。
pub fn install_crypto_provider() {
    CRYPTO_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// 设备 TLS 身份（RSA-2048 私钥、公钥、自签名证书与 DER SHA-256 大写指纹）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SelfSignedCert {
    pub private_key_pem: String,
    pub public_key_pem: String,
    pub certificate_pem: String,
    pub fingerprint: String,
}

/// 生成新的 RSA-2048 自签名设备证书，与官方 LocalSend 行为完全一致。
pub fn generate_self_signed() -> anyhow::Result<SelfSignedCert> {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    install_crypto_provider();

    let mut rng = rsa::rand_core::OsRng;
    let private_key = rsa::RsaPrivateKey::new(&mut rng, 2048)?;
    let private_key_pem = private_key.to_pkcs8_pem(LineEnding::LF)?.to_string();
    let public_key_pem = private_key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)?;

    let key_pair = rcgen::KeyPair::try_from(private_key.to_pkcs8_der()?.as_bytes())?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "LocalSend User");
    let certificate = params.self_signed(&key_pair)?;

    let fingerprint = fingerprint_from_cert_der(certificate.der());

    Ok(SelfSignedCert {
        private_key_pem,
        public_key_pem,
        certificate_pem: certificate.pem(),
        fingerprint,
    })
}

/// 从本地文件加载已持久化的证书；不存在或校验失败时重新生成并持久化保存。
pub fn load_or_generate_cert(path: &Path) -> anyhow::Result<SelfSignedCert> {
    install_crypto_provider();

    if path.is_file()
        && let Ok(raw) = std::fs::read_to_string(path)
        && let Ok(cert) = serde_json::from_str::<SelfSignedCert>(&raw)
        && verify_cert_from_pem(&cert.certificate_pem, Some(&cert.public_key_pem)).is_ok()
    {
        return Ok(cert);
    }

    let cert = generate_self_signed()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建证书目录失败: {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(&cert)?;
    std::fs::write(path, json)
        .with_context(|| format!("持久化证书失败: {}", path.display()))?;
    Ok(cert)
}

/// 计算字节切片的 SHA-256 原始摘要。
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// 计算证书 DER 字节的 SHA-256 指纹（大写十六进制，与 LocalSend Dart/Rust 完全一致）。
pub fn fingerprint_from_cert_der(cert_der: &[u8]) -> String {
    hex::encode_upper(sha256_bytes(cert_der))
}

/// 校验 PEM 格式证书的有效期、自签名合法性及可选公钥匹配。
pub fn verify_cert_from_pem(cert_pem: &str, public_key_pem: Option<&str>) -> anyhow::Result<()> {
    let (pem_block, _) = Pem::read(Cursor::new(cert_pem.as_bytes()))?;
    let parsed_cert = pem_block.parse_x509()?;
    verify_cert(&parsed_cert, public_key_pem)
}

/// 校验 DER 格式证书的有效期、自签名合法性及可选公钥匹配。
pub fn verify_cert_from_der(cert_der: &[u8], public_key_pem: Option<&str>) -> anyhow::Result<()> {
    let (_, parsed_cert) = X509Certificate::from_der(cert_der)?;
    verify_cert(&parsed_cert, public_key_pem)
}

fn verify_cert(cert: &X509Certificate<'_>, public_key_pem: Option<&str>) -> anyhow::Result<()> {
    if !cert.validity.is_valid() {
        anyhow::bail!("Time validity error");
    }

    if let Some(public_key_pem) = public_key_pem {
        let cert_public_key = cert.tbs_certificate.subject_pki.parsed()?;
        let (pk_pem, _) = Pem::read(Cursor::new(public_key_pem.as_bytes()))?;
        let (_, spki) = SubjectPublicKeyInfo::from_der(&pk_pem.contents)?;
        let expected_public_key = spki.parsed()?;

        if cert_public_key != expected_public_key {
            anyhow::bail!("Public key mismatch");
        }
    }

    cert.verify_signature(None)?;
    Ok(())
}

/// 从 DER 证书中提取 SPKI 公钥并编码为 PEM。
pub fn public_key_from_cert_der(cert_der: &[u8]) -> anyhow::Result<String> {
    let (_, parsed_cert) = X509Certificate::from_der(cert_der)?;
    let spki_raw = parsed_cert.tbs_certificate.subject_pki.raw;
    Ok(pem::encode(&pem::Pem::new("PUBLIC KEY", spki_raw.to_vec())))
}

/// 服务端自定义客户端证书校验器（支持可选或强制 mTLS）。
///
/// 信任任何格式合法、有效期正常且自签名通过的客户端证书，
/// 并在应用层结合证书 DER SHA-256 指纹校验发送方身份。
pub struct LocalSendClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    mandatory: bool,
}

impl LocalSendClientCertVerifier {
    pub fn try_new(own_cert_pem: &str, mandatory: bool) -> anyhow::Result<Self> {
        install_crypto_provider();
        let mut root_store = RootCertStore::empty();
        root_store.add(PemObject::from_pem_slice(own_cert_pem.as_bytes())?)?;
        let inner = WebPkiClientVerifier::builder(Arc::new(root_store)).build()?;
        Ok(Self { inner, mandatory })
    }
}

impl Debug for LocalSendClientCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSendClientCertVerifier")
            .field("mandatory", &self.mandatory)
            .finish()
    }
}

impl ClientCertVerifier for LocalSendClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        verify_cert_from_der(cert.as_bytes(), None).map_err(|e| {
            tracing::warn!("Client certificate verification failed: {e:#}");
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct RejectedCert(String);

impl Display for RejectedCert {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Debug for RejectedCert {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RejectedCert {}

fn rejected(reason: String) -> Error {
    tracing::warn!("{reason}");
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(RejectedCert(
        reason,
    )))))
}

/// 客户端自定义服务端证书校验器（支持发现期免 pin 与传输期 SHA-256 指纹强 pin）。
pub struct PinnedServerCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_fingerprint: Option<String>,
}

impl PinnedServerCertVerifier {
    pub fn try_new(
        own_cert_pem: &str,
        expected_fingerprint: Option<String>,
    ) -> anyhow::Result<Self> {
        install_crypto_provider();
        let mut root_store = RootCertStore::empty();
        root_store.add(PemObject::from_pem_slice(own_cert_pem.as_bytes())?)?;
        let inner = WebPkiServerVerifier::builder(Arc::new(root_store)).build()?;
        Ok(Self {
            inner,
            expected_fingerprint: expected_fingerprint.map(|f| f.to_ascii_uppercase()),
        })
    }
}

impl Debug for PinnedServerCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedServerCertVerifier")
            .field("expected_fingerprint", &self.expected_fingerprint)
            .finish()
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        verify_cert_from_der(end_entity.as_bytes(), None)
            .map_err(|e| rejected(format!("server certificate is not valid: {e:#}")))?;

        if let Some(expected) = &self.expected_fingerprint {
            let actual = fingerprint_from_cert_der(end_entity.as_bytes());
            if &actual != expected {
                return Err(rejected(format!(
                    "server certificate fingerprint mismatch: expected {expected}, got {actual}"
                )));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 官方 packages/core 测试向量：确认 fingerprint 算法与 Dart/Rust 上游逐字节一致。
    static UPSTREAM_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIDGTCCAgGgAwIBAgIBATANBgkqhkiG9w0BAQsFADBQMRcwFQYDVQQDEw5Mb2Nh
bFNlbmQgVXNlcjEJMAcGA1UEChMAMQkwBwYDVQQLEwAxCTAHBgNVBAcTADEJMAcG
A1UECBMAMQkwBwYDVQQGEwAwHhcNMjUwMjA5MDAwMzE0WhcNMzUwMjA3MDAwMzE0
WjBQMRcwFQYDVQQDEw5Mb2NhbFNlbmQgVXNlcjEJMAcGA1UEChMAMQkwBwYDVQQL
EwAxCTAHBgNVBAcTADEJMAcGA1UECBMAMQkwBwYDVQQGEwAwggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQCL24MxhGfrdJm0Q8ZGiBkZ27ldcEChB4w7rSbJ
yiKeosoNbJl2kyj5dZjfBhWGgDLGDMM5w+Mh/5SrWgTL/QrhbB+lsrxILLznWqBi
R8wJP0P2YW9fBahQskJQcUXt/3jsCsMTWea4rWc3HZGh03bAkJfLM+PDSOfTpvAZ
6DQSp9QLzC9bgVNnq3W0SvOZGpF0xRa4InCyTUgxsNsV4+GIrmN5w4EbRFVVYu7D
5OS5fxNSCukiS0fb6oQzUp0vIAycvvWHHbAy8T6UMoUor2nfvNcryiaOX5WBMLyh
yMZ5gMOyXjdm1bT1XSlvtXPYUzxvsGAzTqS8mXjw8h7mm5htAgMBAAEwDQYJKoZI
hvcNAQELBQADggEBABZ+I7D6wkeSrsi1NBLP2zoZ5oGh+INNcGTravfOQHs4Fbas
/CysaUYjsD3fmaDh4MxgWEqAmWnnBiojfpGX2SGuFqRBKyT9DgitBt0L7Ezg1k3h
bfSiFW4hXWp75grVO8xfML7ZcWMlhKrOsOMUGiy1qs3qsyJ3w7B2Tz78HhXGO5dd
jyPmZarhixKO92UpEvKGxjO0E/3UUNUzxKTAAgFfhKpuwHUgIijM/EppZtA8OcSh
fEztiV0xKfcPVx4d6dqRt/NMElK1Ivw2vUuxTymphZkkFOzht9m73/kyKaeFp8Ij
VRus1zGVD8IVpIdPMyz01WJyS7M0fWaHXKWo+Bo=
-----END CERTIFICATE-----";

    static UPSTREAM_FINGERPRINT: &str =
        "4BADDE53A7F7CDEEED93189FD898E02BF6B4806CA4C05DE0ACE08319B86552FA";

    #[test]
    fn test_upstream_fingerprint_exact_parity() {
        let (pem_block, _) = Pem::read(Cursor::new(UPSTREAM_CERT.as_bytes())).unwrap();
        assert_eq!(
            fingerprint_from_cert_der(&pem_block.contents),
            UPSTREAM_FINGERPRINT
        );
    }

    #[test]
    fn test_generate_and_persist_self_signed() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.json");

        let generated = load_or_generate_cert(&cert_path).unwrap();
        assert_eq!(generated.fingerprint.len(), 64);
        assert!(generated
            .fingerprint
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));

        verify_cert_from_pem(&generated.certificate_pem, Some(&generated.public_key_pem)).unwrap();

        let reloaded = load_or_generate_cert(&cert_path).unwrap();
        assert_eq!(generated.fingerprint, reloaded.fingerprint);
        assert_eq!(generated.certificate_pem, reloaded.certificate_pem);
    }

    #[test]
    fn test_pinned_server_cert_verifier() {
        let cert_der = CertificateDer::from_pem_slice(UPSTREAM_CERT.as_bytes()).unwrap();
        let verifier = PinnedServerCertVerifier::try_new(
            UPSTREAM_CERT,
            Some(UPSTREAM_FINGERPRINT.to_ascii_lowercase()),
        )
        .unwrap();

        assert!(verifier
            .verify_server_cert(
                &cert_der,
                &[],
                &ServerName::try_from("127.0.0.1").unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_ok());

        let wrong = PinnedServerCertVerifier::try_new(UPSTREAM_CERT, Some("0".repeat(64))).unwrap();
        assert!(wrong
            .verify_server_cert(
                &cert_der,
                &[],
                &ServerName::try_from("127.0.0.1").unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_err());
    }
}
