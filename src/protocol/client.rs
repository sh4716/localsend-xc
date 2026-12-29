//! LocalSend Protocol v2.2 HTTPS/HTTP 流式客户端。
//!
//! - 显式安装 `rustls::crypto::ring::default_provider()`
//! - 使用预配置 `rustls::ClientConfig`（自定义证书指纹 pin + mTLS 客户端证书 + ALPN `http/1.1`）
//! - 禁用系统代理 `.no_proxy()` 与重定向，防止局域网流量绕道或丢失 `TlsInfo`

use crate::protocol::crypto::{
    fingerprint_from_cert_der, install_crypto_provider, public_key_from_cert_der,
    verify_cert_from_der, PinnedServerCertVerifier,
};
use crate::protocol::model::{
    FileContent, InfoResponseDtoV2, PrepareUploadRequestDtoV2, PrepareUploadResponseDtoV2,
    PrepareUploadResultV2, ProtocolType, RegisterDtoV2, RegisterResponseDtoV2,
};
use bytes::Bytes;
use futures_util::StreamExt;
use reqwest::{Response, StatusCode};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

const PINNED_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("HTTP 状态错误 ({status}): {}", message.as_deref().unwrap_or("无详细信息"))]
    StatusCode {
        status: u16,
        message: Option<String>,
    },

    #[error("网络请求错误: {0}")]
    Reqwest(#[from] reqwest::Error),

    #[error("JSON 序列化错误: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),

    #[error("传输已取消")]
    Cancelled,
}

impl ClientError {
    pub fn is_unreachable(&self) -> bool {
        matches!(self, ClientError::Reqwest(err) if !err.is_body() && !err.is_decode())
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedResponse<T> {
    pub public_key_pem: Option<String>,
    pub cert_fingerprint: Option<String>,
    pub body: T,
}

pub struct LsHttpClientV2 {
    client: reqwest::Client,
}

impl LsHttpClientV2 {
    /// 创建 v2.2 客户端。
    /// - `expected_fingerprint = Some(fp)`：传输期强制在 TLS 握手阶段校验对端证书 SHA-256 指纹；
    /// - `expected_fingerprint = None`：发现期接受任意合法自签名证书，并在响应中提取证书指纹。
    pub fn try_new(
        private_key_pem: &str,
        cert_pem: &str,
        expected_fingerprint: Option<String>,
        timeout: Option<Duration>,
    ) -> Result<Self, ClientError> {
        install_crypto_provider();

        let certs =
            vec![CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(anyhow::Error::from)?];
        let key = PrivateKeyDer::from_pem_slice(private_key_pem.as_bytes())
            .map_err(anyhow::Error::from)?;

        let verifier = PinnedServerCertVerifier::try_new(cert_pem, expected_fingerprint.clone())?;
        let mut tls_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(certs, key)
            .map_err(anyhow::Error::from)?;

        // 强制 HTTP/1.1，避免 HTTP/2 流控窗口拖慢局域网大文件吞吐
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config)
            .tls_info(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());

        if expected_fingerprint.is_some() {
            builder = builder.connect_timeout(PINNED_CONNECT_TIMEOUT);
        }
        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }

        Ok(Self {
            client: builder.build()?,
        })
    }

    /// `POST /api/localsend/v2/register`
    pub async fn register(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        payload: &RegisterDtoV2,
    ) -> Result<VerifiedResponse<RegisterResponseDtoV2>, ClientError> {
        let url = build_url(protocol, host, port, "/register", &[]);
        let res = self
            .client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(serde_json::to_string(payload)?)
            .send()
            .await?;

        if res.status() != StatusCode::OK {
            return response_to_err(res).await;
        }

        let (public_key_pem, cert_fingerprint) = extract_tls_peer_info(&res, protocol)?;
        let body = res.json::<RegisterResponseDtoV2>().await?;
        Ok(VerifiedResponse {
            public_key_pem,
            cert_fingerprint,
            body,
        })
    }

    /// `GET /api/localsend/v2/info`
    pub async fn info(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
    ) -> Result<InfoResponseDtoV2, ClientError> {
        let url = build_url(protocol, host, port, "/info", &[]);
        let res = self.client.get(&url).send().await?;
        if res.status() != StatusCode::OK {
            return response_to_err(res).await;
        }
        Ok(res.json::<InfoResponseDtoV2>().await?)
    }

    /// `POST /api/localsend/v2/prepare-upload`
    pub async fn prepare_upload(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        payload: &PrepareUploadRequestDtoV2,
        pin: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<PrepareUploadResultV2, ClientError> {
        let mut params = Vec::new();
        if let Some(p) = pin {
            params.push(("pin", p));
        }
        let url = build_url(protocol, host, port, "/prepare-upload", &params);
        let body_json = serde_json::to_string(payload)?;

        let fut = async {
            let res = self
                .client
                .post(&url)
                .header("Content-Type", "application/json")
                .body(body_json)
                .send()
                .await?;

            if protocol == ProtocolType::Https {
                let _ = extract_tls_peer_info(&res, protocol)?;
            }

            let status = res.status();
            if status.as_u16() >= 400 {
                return response_to_err(res).await;
            }
            if status == StatusCode::NO_CONTENT {
                return Ok(PrepareUploadResultV2 {
                    status_code: status.as_u16(),
                    response: None,
                });
            }
            let body = res.json::<PrepareUploadResponseDtoV2>().await?;
            Ok(PrepareUploadResultV2 {
                status_code: status.as_u16(),
                response: Some(body),
            })
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ClientError::Cancelled),
            r = fut => r,
        }
    }

    /// `POST /api/localsend/v2/upload?sessionId=...&fileId=...&token=...`（全链路流式上传）
    #[allow(clippy::too_many_arguments)]
    pub async fn upload(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        session_id: &str,
        file_id: &str,
        token: &str,
        content: FileContent,
        progress: impl Fn(u64) + Send + 'static,
        cancel: CancellationToken,
    ) -> Result<(), ClientError> {
        let url = build_url(
            protocol,
            host,
            port,
            "/upload",
            &[
                ("sessionId", session_id),
                ("fileId", file_id),
                ("token", token),
            ],
        );

        let mut sent = 0u64;
        let stream = content.into_stream().map(move |chunk| {
            let chunk = chunk?;
            sent += chunk.len() as u64;
            progress(sent);
            Ok::<Bytes, std::io::Error>(chunk)
        });
        let body = reqwest::Body::wrap_stream(stream);

        let fut = async {
            let res = self.client.post(&url).body(body).send().await?;
            if protocol == ProtocolType::Https {
                let _ = extract_tls_peer_info(&res, protocol)?;
            }
            if res.status() != StatusCode::OK {
                return response_to_err(res).await;
            }
            Ok(())
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ClientError::Cancelled),
            r = fut => r,
        }
    }

    /// `POST /api/localsend/v2/cancel?sessionId=...`
    pub async fn cancel(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        session_id: &str,
    ) -> Result<(), ClientError> {
        let url = build_url(protocol, host, port, "/cancel", &[("sessionId", session_id)]);
        let _ = self.client.post(&url).send().await?;
        Ok(())
    }
}

fn build_url(
    protocol: ProtocolType,
    host: &str,
    port: u16,
    path: &str,
    params: &[(&str, &str)],
) -> String {
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut url = format!(
        "{}://{formatted_host}:{port}/api/localsend/v2{path}",
        protocol.as_str()
    );
    if !params.is_empty() {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in params {
            ser.append_pair(k, v);
        }
        url.push('?');
        url.push_str(&ser.finish());
    }
    url
}

fn extract_tls_peer_info(
    res: &Response,
    protocol: ProtocolType,
) -> Result<(Option<String>, Option<String>), ClientError> {
    if protocol != ProtocolType::Https {
        return Ok((None, None));
    }
    let tls_info = res
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .ok_or_else(|| anyhow::anyhow!("HTTPS 响应缺少 TLS 证书信息"))?;
    let der = tls_info
        .peer_certificate()
        .ok_or_else(|| anyhow::anyhow!("对端未提供服务端证书"))?;
    verify_cert_from_der(der, None)?;
    let pk = public_key_from_cert_der(der)?;
    let fp = fingerprint_from_cert_der(der);
    Ok((Some(pk), Some(fp)))
}

#[derive(Deserialize)]
struct ErrorBody {
    message: String,
}

async fn response_to_err<T>(res: Response) -> Result<T, ClientError> {
    let status = res.status().as_u16();
    let raw = res.text().await.unwrap_or_default();
    let message = serde_json::from_str::<ErrorBody>(&raw)
        .map(|b| b.message)
        .unwrap_or(raw);
    Err(ClientError::StatusCode {
        status,
        message: if message.is_empty() {
            None
        } else {
            Some(message)
        },
    })
}
