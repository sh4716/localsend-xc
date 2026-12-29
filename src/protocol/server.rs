//! LocalSend Protocol v2.2 流式 HTTP/HTTPS 服务端（基于 `hyper` 1 + `tokio-rustls`）。
//!
//! 关键特性：
//! - 支持 HTTPS（可选 mTLS：呈现客户端证书时强制校验合法性与指纹一致，同时兼容浏览器与旧版客户端）与 HTTP 模式
//! - 严格单会话互斥 + `Drop` 守卫（连接断开或取消时自动释放会话槽并清理 `.part`）
//! - 接收 PIN 码校验与按 IP 的 LRU 限流（连续错误超限返回 429）
//! - 全链路流式写盘（512 KiB 写缓冲）、0 字节文件兼容、SHA-256 校验、`.part` 原子重命名与异常清理

use crate::protocol::crypto::{
    fingerprint_from_cert_der, install_crypto_provider, LocalSendClientCertVerifier,
};
use crate::protocol::model::{
    FileContent, FileDto, InfoResponseDtoV2, LocalDeviceInfo, PrepareDownloadResponseDtoV2,
    PrepareUploadRequestDtoV2, PrepareUploadResponseDtoV2, RegisterDtoV2, RegisterResponseDtoV2,
    PROTOCOL_VERSION_V2,
};
use crate::protocol::path_safety::{normalize_nfc, prepare_unique_save_path, PartFileGuard};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use lru::LruCache;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

const SMALL_JSON_LIMIT: usize = 64 * 1024;
const PREPARE_UPLOAD_LIMIT: usize = 16 * 1024 * 1024;
const WRITE_BUFFER_SIZE: usize = 512 * 1024;
const MAX_PIN_ATTEMPTS: u32 = 3;
const MAX_UPLOAD_ATTEMPTS: u8 = 3;

const WEB_UPLOAD_HTML: &str = include_str!("../../assets/web/upload.html");
const WEB_DOWNLOAD_HTML: &str = include_str!("../../assets/web/download.html");
const WEB_DISABLED_HTML: &str = include_str!("../../assets/web/disabled.html");

/// RFC 5987 `attr-char` 编码集合，确保中文文件名在所有手机/桌面浏览器中不乱码。
const RFC5987_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub type BoxedBody = BoxBody<Bytes, std::io::Error>;

/// 网页分享的单个条目（支持磁盘大文件流式下载或纯文本下载）。
#[derive(Clone, Debug)]
pub enum WebShareSource {
    Path(PathBuf),
    Text(String),
}

#[derive(Clone, Debug)]
pub struct WebShareEntry {
    pub dto: FileDto,
    pub source: WebShareSource,
}

#[derive(Clone, Debug, Default)]
pub enum WebShareMode {
    #[default]
    Disabled,
    Upload,
    Download {
        session_id: String,
        entries: HashMap<String, WebShareEntry>,
    },
}

#[derive(Clone, Debug)]
pub struct TlsServerConfig {
    pub cert_pem: String,
    pub private_key_pem: String,
    /// 是否强制要求客户端证书；默认 `false`（呈现时强校验，缺省时视为匿名），兼容浏览器网页上传与旧版客户端。
    pub mandatory_client_auth: bool,
}

pub struct ServerConfigV2 {
    pub bind_ip: Option<IpAddr>,
    pub port: u16,
    pub tls: Option<TlsServerConfig>,
    pub device: LocalDeviceInfo,
    pub pin: Option<String>,
    pub verify_checksums: bool,
    pub event_tx: mpsc::Sender<ServerEventV2>,
}

#[derive(Debug)]
pub enum ServerEventV2 {
    Register {
        ip: IpAddr,
        info: RegisterDtoV2,
        /// `Some(fp)` 表示经 mTLS 证书校验或 HTTP 明文模式下的设备指纹；`None` 表示匿名 TLS 客户端。
        verified_fingerprint: Option<String>,
    },
    PrepareUpload {
        session_id: String,
        ip: IpAddr,
        info: RegisterDtoV2,
        /// 仅在 mTLS 证书验证通过（或 HTTP 模式）时提供；匿名 TLS 客户端为 `None`（不可命中收藏自动接收）。
        sender_fingerprint: Option<String>,
        files: HashMap<String, FileDto>,
        decision_tx: oneshot::Sender<PrepareUploadDecision>,
    },
    FileUpload {
        session_id: String,
        file_id: String,
        file: FileDto,
        target_tx: oneshot::Sender<UploadSaveTarget>,
    },
    SessionEnd {
        session_id: String,
        reason: SessionEndReason,
    },
    PrepareUploadAborted {
        session_id: String,
    },
    CancelReceived {
        ip: IpAddr,
        session_id: String,
    },
}

#[derive(Debug)]
pub enum PrepareUploadDecision {
    /// 接受指定 `file_id` 列表；为空集合时返回 HTTP `204 No Content`（如纯文本 `preview` 消息直传）。
    Accept(HashSet<String>),
    /// 拒绝本次传输（HTTP `403 Forbidden`）。
    Decline,
}

#[derive(Debug)]
pub struct UploadSaveTarget {
    /// 接收保存根目录（服务端会自动经 `path_safety` 校验相对子路径、创建子目录、防覆盖重命名并以 `.part` 原子落盘）。
    pub save_dir: PathBuf,
    /// 可选进度回报通道（已写入字节数）。
    pub progress_tx: Option<mpsc::Sender<u64>>,
    /// 单文件最终结果回报通道（成功时返回落盘后的最终文件路径）。
    pub result_tx: oneshot::Sender<Result<PathBuf, String>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEndReason {
    Finished,
    Cancelled,
}

pub struct ServerHandle {
    port: u16,
    state: Arc<ServerState>,
    stop_tx: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ServerHandle {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn update_device_info(&self, device: LocalDeviceInfo) {
        *self.state.device.lock().await = device;
    }

    pub async fn set_web_mode(&self, mode: WebShareMode) {
        *self.state.web_mode.lock().await = mode;
    }

    pub async fn cancel_session(&self, session_id: &str) -> bool {
        let mut slot = self.state.session.lock().await;
        match slot.as_ref() {
            Some(SessionSlot::Active(s)) if s.session_id == session_id => {
                s.cancel.cancel();
                *slot = None;
                true
            }
            Some(SessionSlot::Pending(p)) if p.session_id == session_id => {
                p.cancel.cancel();
                *slot = None;
                true
            }
            _ => false,
        }
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.lock().await.take() {
            let _ = task.await;
        }
    }
}

struct ServerState {
    device: Mutex<LocalDeviceInfo>,
    pin: Option<String>,
    verify_checksums: bool,
    event_tx: mpsc::Sender<ServerEventV2>,
    session: Mutex<Option<SessionSlot>>,
    pin_attempts: Mutex<LruCache<IpAddr, u32>>,
    web_mode: Mutex<WebShareMode>,
}

enum SessionSlot {
    Pending(PendingSession),
    Active(ActiveSession),
}

struct PendingSession {
    session_id: String,
    sender_ip: IpAddr,
    cancel: CancellationToken,
}

struct ActiveSession {
    session_id: String,
    sender_ip: IpAddr,
    cancel: CancellationToken,
    files: HashMap<String, SessionFile>,
}

impl ActiveSession {
    fn is_complete(&self) -> bool {
        self.files
            .values()
            .all(|f| matches!(f.status, FileStatus::Finished | FileStatus::Failed))
    }
}

struct SessionFile {
    dto: FileDto,
    token: String,
    status: FileStatus,
    attempts: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileStatus {
    Pending,
    InProgress,
    Finished,
    Failed,
}

#[derive(Clone, Debug)]
struct RequestClientInfo {
    ip: IpAddr,
    tls: bool,
    cert_der: Option<Vec<u8>>,
}

impl RequestClientInfo {
    fn sender_fingerprint(&self, claimed: &str) -> Option<String> {
        match (&self.cert_der, self.tls) {
            (Some(der), _) => Some(fingerprint_from_cert_der(der)),
            (None, false) => Some(claimed.to_string()),
            (None, true) => None,
        }
    }
}

pub async fn start_server(config: ServerConfigV2) -> anyhow::Result<ServerHandle> {
    install_crypto_provider();

    let bind_ip = config.bind_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(bind_ip, config.port)).await?;
    let bound_port = listener.local_addr()?.port();

    let tls_acceptor = match config.tls {
        Some(tls) => Some(build_tls_acceptor(&tls)?),
        None => None,
    };

    let state = Arc::new(ServerState {
        device: Mutex::new(config.device),
        pin: config.pin,
        verify_checksums: config.verify_checksums,
        event_tx: config.event_tx,
        session: Mutex::new(None),
        pin_attempts: Mutex::new(LruCache::new(NonZeroUsize::new(200).unwrap())),
        web_mode: Mutex::new(WebShareMode::Disabled),
    });

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let cancel = CancellationToken::new();
    let connections = TaskTracker::new();

    let task = tokio::spawn({
        let state = state.clone();
        let cancel = cancel.clone();
        let connections = connections.clone();
        async move {
            loop {
                let accepted = tokio::select! {
                    _ = &mut stop_rx => break,
                    res = listener.accept() => res,
                };
                let (tcp_stream, remote_addr) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("accept 连接失败: {e:#}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let _ = tcp_stream.set_nodelay(true);
                let tls_acceptor = tls_acceptor.clone();
                let state = state.clone();
                let cancel = cancel.clone();
                connections.spawn(async move {
                    tokio::select! {
                        _ = serve_connection(tcp_stream, remote_addr, tls_acceptor, state) => {}
                        _ = cancel.cancelled() => {}
                    }
                });
            }
            cancel.cancel();
            connections.close();
            connections.wait().await;
        }
    });

    Ok(ServerHandle {
        port: bound_port,
        state,
        stop_tx: Mutex::new(Some(stop_tx)),
        task: Mutex::new(Some(task)),
    })
}

fn build_tls_acceptor(cfg: &TlsServerConfig) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    let certs = vec![CertificateDer::from_pem_slice(cfg.cert_pem.as_bytes())?];
    let key = PrivateKeyDer::from_pem_slice(cfg.private_key_pem.as_bytes())?;
    let verifier = LocalSendClientCertVerifier::try_new(&cfg.cert_pem, cfg.mandatory_client_auth)?;
    let server_cfg = rustls::ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(certs, key)?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)))
}

async fn serve_connection(
    tcp: tokio::net::TcpStream,
    remote: SocketAddr,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    state: Arc<ServerState>,
) {
    match tls_acceptor {
        Some(acceptor) => {
            let tls_stream = match acceptor.accept(tcp).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!("TLS 握手失败 ({remote}): {e:#}");
                    return;
                }
            };
            let cert_der = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first().map(|c| c.to_vec()));
            let client_info = RequestClientInfo {
                ip: remote.ip(),
                tls: true,
                cert_der,
            };
            let _ = serve_http1(tls_stream, client_info, state).await;
        }
        None => {
            let client_info = RequestClientInfo {
                ip: remote.ip(),
                tls: false,
                cert_der: None,
            };
            let _ = serve_http1(tcp, client_info, state).await;
        }
    }
}

async fn serve_http1<I>(
    io: I,
    client_info: RequestClientInfo,
    state: Arc<ServerState>,
) -> hyper::Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    hyper::server::conn::http1::Builder::new()
        .serve_connection(
            TokioIo::new(io),
            service_fn(move |req: Request<Incoming>| {
                let state = state.clone();
                let client_info = client_info.clone();
                async move { Ok::<_, hyper::Error>(handle_request(req, state, client_info).await) }
            }),
        )
        .await
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    client_info: RequestClientInfo,
) -> Response<BoxedBody> {
    let result = match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => handle_web_index(state).await,
        (&Method::POST, "/api/localsend/v2/prepare-download") => {
            handle_prepare_download(req, state, client_info).await
        }
        (&Method::GET, "/api/localsend/v2/download") => {
            handle_download(req, state).await
        }
        (&Method::POST, "/api/localsend/v2/register") => {
            handle_register(req, state, client_info).await
        }
        (&Method::GET, "/api/localsend/v2/info") | (&Method::GET, "/api/localsend/v1/info") => {
            handle_info(state).await
        }
        (&Method::POST, "/api/localsend/v2/prepare-upload") => {
            handle_prepare_upload(req, state, client_info).await
        }
        (&Method::POST, "/api/localsend/v2/upload") => handle_upload(req, state, client_info).await,
        (&Method::POST, "/api/localsend/v2/cancel") => handle_cancel(req, state, client_info).await,
        _ => Err((StatusCode::NOT_FOUND, "Not Found".to_string())),
    };

    match result {
        Ok(resp) => resp,
        Err((status, msg)) => json_error(status, &msg),
    }
}

async fn handle_web_index(
    state: Arc<ServerState>,
) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let mode = state.web_mode.lock().await.clone();
    let (status, html) = match mode {
        WebShareMode::Upload => (StatusCode::OK, WEB_UPLOAD_HTML),
        WebShareMode::Download { .. } => (StatusCode::OK, WEB_DOWNLOAD_HTML),
        WebShareMode::Disabled => (StatusCode::FORBIDDEN, WEB_DISABLED_HTML),
    };
    Response::builder()
        .status(status)
        .header("Content-Type", "text/html; charset=utf-8")
        .header("Cache-Control", "no-store")
        .body(full_boxed(Bytes::from_static(html.as_bytes())))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn handle_prepare_download(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    client_info: RequestClientInfo,
) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let query = parse_query(req.uri().query());
    check_pin(&state, &query, client_info.ip).await?;

    let mode = state.web_mode.lock().await.clone();
    let WebShareMode::Download {
        session_id,
        entries,
    } = mode
    else {
        return Err((StatusCode::FORBIDDEN, "Web download is not active".to_string()));
    };

    let dev = state.device.lock().await.clone();
    let files: HashMap<String, FileDto> = entries
        .into_iter()
        .map(|(id, e)| (id, e.dto))
        .collect();

    json_ok(&PrepareDownloadResponseDtoV2 {
        info: InfoResponseDtoV2 {
            alias: dev.alias,
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: dev.device_model,
            device_type: dev.device_type,
            fingerprint: dev.fingerprint,
            download: true,
        },
        session_id,
        files,
    })
}

async fn handle_download(
    req: Request<Incoming>,
    state: Arc<ServerState>,
) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let query = parse_query(req.uri().query());
    let (Some(sid), Some(fid)) = (query.get("sessionId"), query.get("fileId")) else {
        return Err((StatusCode::BAD_REQUEST, "Missing parameters".to_string()));
    };

    let entry = {
        let mode = state.web_mode.lock().await;
        match &*mode {
            WebShareMode::Download {
                session_id,
                entries,
            } if session_id == sid => entries.get(fid).cloned(),
            _ => None,
        }
    }
    .ok_or_else(|| (StatusCode::NOT_FOUND, "File not found".to_string()))?;

    let encoded_name = utf8_percent_encode(&entry.dto.file_name, RFC5987_ENCODE_SET).to_string();
    let ascii_fallback: String = entry
        .dto
        .file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let content_disp = format!(
        "attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded_name}"
    );

    let (body, content_len): (BoxedBody, u64) = match entry.source {
        WebShareSource::Path(path) => {
            let meta = tokio::fs::metadata(&path)
                .await
                .map_err(|e| (StatusCode::NOT_FOUND, format!("文件不可读: {e}")))?;
            let stream = FileContent::Path(path)
                .into_stream()
                .map(|chunk| chunk.map(Frame::data));
            (BodyExt::boxed(StreamBody::new(stream)), meta.len())
        }
        WebShareSource::Text(txt) => {
            let len = txt.len() as u64;
            (full_boxed(Bytes::from(txt)), len)
        }
    };

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", &entry.dto.file_type)
        .header("Content-Length", content_len.to_string())
        .header("Content-Disposition", content_disp)
        .body(body)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn handle_register(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    client_info: RequestClientInfo,
) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let payload: RegisterDtoV2 = read_json_body(req.into_body(), SMALL_JSON_LIMIT).await?;
    let verified_fp = client_info.sender_fingerprint(&payload.fingerprint);

    let fp_consistent = match &verified_fp {
        Some(fp) => payload.fingerprint.eq_ignore_ascii_case(fp),
        None => true,
    };

    if fp_consistent {
        let _ = state.event_tx.try_send(ServerEventV2::Register {
            ip: client_info.ip,
            info: payload,
            verified_fingerprint: verified_fp,
        });
    } else {
        tracing::warn!(
            "忽略来自 {} 的伪造指纹 register 请求",
            client_info.ip
        );
    }

    let dev = state.device.lock().await.clone();
    json_ok(&RegisterResponseDtoV2 {
        alias: dev.alias,
        version: PROTOCOL_VERSION_V2.to_string(),
        device_model: dev.device_model,
        device_type: dev.device_type,
        fingerprint: dev.fingerprint,
        download: dev.download,
    })
}

async fn handle_info(state: Arc<ServerState>) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let dev = state.device.lock().await.clone();
    json_ok(&InfoResponseDtoV2 {
        alias: dev.alias,
        version: PROTOCOL_VERSION_V2.to_string(),
        device_model: dev.device_model,
        device_type: dev.device_type,
        fingerprint: dev.fingerprint,
        download: dev.download,
    })
}

async fn handle_prepare_upload(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    client_info: RequestClientInfo,
) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let query = parse_query(req.uri().query());
    check_pin(&state, &query, client_info.ip).await?;

    let mut payload: PrepareUploadRequestDtoV2 =
        read_json_body(req.into_body(), PREPARE_UPLOAD_LIMIT).await?;

    if payload.files.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "No files provided".to_string()));
    }

    for f in payload.files.values_mut() {
        f.file_name = normalize_nfc(&f.file_name);
    }

    let sender_fingerprint = client_info.sender_fingerprint(&payload.info.fingerprint);
    if let Some(fp) = &sender_fingerprint
        && !payload.info.fingerprint.eq_ignore_ascii_case(fp)
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Fingerprint does not match client certificate".to_string(),
        ));
    }

    let session_id = Uuid::new_v4().to_string();
    let cancel = CancellationToken::new();

    {
        let mut slot = state.session.lock().await;
        if slot.is_some() {
            return Err((
                StatusCode::CONFLICT,
                "Blocked by another session".to_string(),
            ));
        }
        *slot = Some(SessionSlot::Pending(PendingSession {
            session_id: session_id.clone(),
            sender_ip: client_info.ip,
            cancel: cancel.clone(),
        }));
    }

    let mut guard = PendingGuard {
        state: state.clone(),
        session_id: session_id.clone(),
        armed: true,
    };

    let (decision_tx, decision_rx) = oneshot::channel();
    if state
        .event_tx
        .send(ServerEventV2::PrepareUpload {
            session_id: session_id.clone(),
            ip: client_info.ip,
            info: payload.info,
            sender_fingerprint,
            files: payload.files.clone(),
            decision_tx,
        })
        .await
        .is_err()
    {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Application unavailable".to_string(),
        ));
    }

    let decision = tokio::select! {
        d = decision_rx => d.map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Decision dropped".to_string()))?,
        _ = cancel.cancelled() => {
            return Err((StatusCode::FORBIDDEN, "Cancelled by sender".to_string()));
        }
    };

    let accepted_ids = match decision {
        PrepareUploadDecision::Decline => {
            guard.clear().await;
            return Err((StatusCode::FORBIDDEN, "Rejected".to_string()));
        }
        PrepareUploadDecision::Accept(ids) => ids,
    };

    let files: HashMap<String, SessionFile> = payload
        .files
        .into_iter()
        .filter(|(id, _)| accepted_ids.contains(id))
        .map(|(id, dto)| {
            (
                id,
                SessionFile {
                    dto,
                    token: Uuid::new_v4().to_string(),
                    status: FileStatus::Pending,
                    attempts: 0,
                },
            )
        })
        .collect();

    if files.is_empty() {
        // 典型场景：纯文本消息（preview）直传，无需后续 `/upload` 二进制传输，返回 204
        guard.clear().await;
        let mut resp = Response::new(full_boxed(Bytes::new()));
        *resp.status_mut() = StatusCode::NO_CONTENT;
        return Ok(resp);
    }

    let tokens: HashMap<String, String> = files
        .iter()
        .map(|(id, f)| (id.clone(), f.token.clone()))
        .collect();

    {
        let mut slot = state.session.lock().await;
        *slot = Some(SessionSlot::Active(ActiveSession {
            session_id: session_id.clone(),
            sender_ip: client_info.ip,
            cancel: CancellationToken::new(),
            files,
        }));
    }
    guard.armed = false;

    json_ok(&PrepareUploadResponseDtoV2 {
        session_id,
        files: tokens,
    })
}

async fn handle_upload(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    client_info: RequestClientInfo,
) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let query = parse_query(req.uri().query());
    let (Some(session_id), Some(file_id), Some(token)) = (
        query.get("sessionId"),
        query.get("fileId"),
        query.get("token"),
    ) else {
        return Err((StatusCode::BAD_REQUEST, "Missing parameters".to_string()));
    };

    let (file_dto, session_cancel) = {
        let mut slot = state.session.lock().await;
        let Some(SessionSlot::Active(session)) = slot.as_mut() else {
            return Err((StatusCode::FORBIDDEN, "Invalid session".to_string()));
        };
        if session.session_id != *session_id || session.sender_ip != client_info.ip {
            return Err((StatusCode::FORBIDDEN, "Invalid session or IP".to_string()));
        }
        let Some(f) = session.files.get_mut(file_id) else {
            return Err((StatusCode::FORBIDDEN, "Invalid fileId".to_string()));
        };
        if f.token != *token || f.status != FileStatus::Pending {
            return Err((StatusCode::FORBIDDEN, "Invalid token or file state".to_string()));
        }
        f.status = FileStatus::InProgress;
        f.attempts = f.attempts.saturating_add(1);
        (f.dto.clone(), session.cancel.clone())
    };

    let mut upload_guard = UploadGuard {
        state: state.clone(),
        session_id: session_id.clone(),
        file_id: file_id.clone(),
        armed: true,
    };

    let (target_tx, target_rx) = oneshot::channel();
    if state
        .event_tx
        .send(ServerEventV2::FileUpload {
            session_id: session_id.clone(),
            file_id: file_id.clone(),
            file: file_dto.clone(),
            target_tx,
        })
        .await
        .is_err()
    {
        upload_guard.finish(UploadOutcome::Failed).await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Application unavailable".to_string(),
        ));
    }

    let Ok(target) = target_rx.await else {
        upload_guard.finish(UploadOutcome::Failed).await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "Save target dropped".to_string(),
        ));
    };

    let part_guard = match prepare_unique_save_path(&target.save_dir, &file_dto.file_name) {
        Ok(g) => g,
        Err(e) => {
            let msg = format!("非法文件路径被拦截: {e}");
            let _ = target.result_tx.send(Err(msg.clone()));
            upload_guard.finish(UploadOutcome::Failed).await;
            return Err((StatusCode::BAD_REQUEST, msg));
        }
    };

    let expected_sha256 = if state.verify_checksums {
        file_dto.sha256.as_deref()
    } else {
        None
    };

    let outcome = stream_body_to_part_file(
        req.into_body(),
        part_guard,
        file_dto.size,
        expected_sha256,
        file_dto.metadata.as_ref(),
        target.progress_tx,
        session_cancel,
    )
    .await;

    match outcome {
        Ok(final_path) => {
            let _ = target.result_tx.send(Ok(final_path));
            upload_guard.finish(UploadOutcome::Success).await;
            Ok(Response::new(full_boxed(Bytes::new())))
        }
        Err(StreamSaveError::HashMismatch(msg)) => {
            let _ = target.result_tx.send(Err(msg.clone()));
            upload_guard.finish(UploadOutcome::HashMismatch).await;
            Err((StatusCode::UNPROCESSABLE_ENTITY, msg))
        }
        Err(StreamSaveError::Failed(msg)) => {
            let _ = target.result_tx.send(Err(msg.clone()));
            upload_guard.finish(UploadOutcome::Failed).await;
            Err((StatusCode::INTERNAL_SERVER_ERROR, msg))
        }
    }
}

enum StreamSaveError {
    Failed(String),
    HashMismatch(String),
}

async fn stream_body_to_part_file(
    mut body: Incoming,
    part_guard: PartFileGuard,
    expected_size: u64,
    expected_sha256: Option<&str>,
    metadata: Option<&crate::protocol::model::FileMetadata>,
    progress_tx: Option<mpsc::Sender<u64>>,
    cancel: CancellationToken,
) -> Result<PathBuf, StreamSaveError> {
    let raw_file = tokio::fs::File::create(part_guard.part_path())
        .await
        .map_err(|e| StreamSaveError::Failed(format!("创建临时文件失败: {e}")))?;
    let mut writer = tokio::io::BufWriter::with_capacity(WRITE_BUFFER_SIZE, raw_file);
    let mut hasher = expected_sha256.map(|_| Sha256::new());
    let mut written = 0u64;

    loop {
        let next = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                drop(writer);
                // part_guard 在函数返回 Drop 时自动删除 .part
                return Err(StreamSaveError::Failed("传输被取消".to_string()));
            }
            frame = body.frame() => frame,
        };

        let Some(frame) = next else {
            break;
        };

        let frame = frame
            .map_err(|e| StreamSaveError::Failed(format!("读取上传流失败: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }

        written += data.len() as u64;
        if written > expected_size {
            drop(writer);
            return Err(StreamSaveError::Failed(format!(
                "上传字节数超限：期望 {expected_size}，已收到 {written}"
            )));
        }

        if let Some(h) = &mut hasher {
            h.update(&data);
        }
        writer
            .write_all(&data)
            .await
            .map_err(|e| StreamSaveError::Failed(format!("写入磁盘失败: {e}")))?;

        if let Some(tx) = &progress_tx {
            let _ = tx.try_send(written);
        }
    }

    writer
        .flush()
        .await
        .map_err(|e| StreamSaveError::Failed(format!("刷盘失败: {e}")))?;
    let file = writer.into_inner();

    if written != expected_size {
        drop(file);
        return Err(StreamSaveError::Failed(format!(
            "文件不完整：期望 {expected_size} 字节，实际接收 {written} 字节"
        )));
    }

    if let (Some(h), Some(expected)) = (hasher, expected_sha256) {
        let actual = hex::encode(h.finalize());
        if !actual.eq_ignore_ascii_case(expected) {
            drop(file);
            return Err(StreamSaveError::HashMismatch(format!(
                "SHA-256 校验不匹配: expected={expected}, actual={actual}"
            )));
        }
    }

    // 应用源时间戳（尽力而为，关闭句柄后再原子重命名以兼容 Windows）
    if let Some(meta) = metadata {
        let modified = meta.modified_time();
        let accessed = meta.accessed_time();
        if modified.is_some() || accessed.is_some() {
            let std_file = file.into_std().await;
            let _ = tokio::task::spawn_blocking(move || {
                let mut times = std::fs::FileTimes::new();
                if let Some(m) = modified {
                    times = times.set_modified(m);
                }
                if let Some(a) = accessed {
                    times = times.set_accessed(a);
                }
                let _ = std_file.set_times(times);
            })
            .await;
        } else {
            drop(file);
        }
    } else {
        drop(file);
    }

    part_guard
        .commit()
        .map_err(|e| StreamSaveError::Failed(format!("原子重命名失败: {e}")))
}

async fn handle_cancel(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    client_info: RequestClientInfo,
) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let query = parse_query(req.uri().query());
    let session_id = query.get("sessionId").cloned();

    let mut cancelled_pending = false;
    {
        let slot = state.session.lock().await;
        if let Some(SessionSlot::Pending(p)) = slot.as_ref()
            && p.sender_ip == client_info.ip
            && session_id.as_deref().is_none_or(|id| id == p.session_id)
        {
            p.cancel.cancel();
            cancelled_pending = true;
        }
    }
    if cancelled_pending {
        return Ok(Response::new(full_boxed(Bytes::new())));
    }

    if let Some(sid) = session_id {
        let cancelled_active = {
            let mut slot = state.session.lock().await;
            match slot.as_ref() {
                Some(SessionSlot::Active(s))
                    if s.session_id == sid && s.sender_ip == client_info.ip =>
                {
                    s.cancel.cancel();
                    *slot = None;
                    true
                }
                _ => false,
            }
        };

        if cancelled_active {
            let _ = state
                .event_tx
                .send(ServerEventV2::SessionEnd {
                    session_id: sid,
                    reason: SessionEndReason::Cancelled,
                })
                .await;
        } else {
            let _ = state
                .event_tx
                .send(ServerEventV2::CancelReceived {
                    ip: client_info.ip,
                    session_id: sid,
                })
                .await;
        }
    }

    Ok(Response::new(full_boxed(Bytes::new())))
}

async fn check_pin(
    state: &ServerState,
    query: &HashMap<String, String>,
    ip: IpAddr,
) -> Result<(), (StatusCode, String)> {
    let Some(expected_pin) = state.pin.as_deref() else {
        return Ok(());
    };
    if expected_pin.is_empty() {
        return Ok(());
    }

    let mut attempts = state.pin_attempts.lock().await;
    if let Some(&count) = attempts.get(&ip)
        && count >= MAX_PIN_ATTEMPTS
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed PIN attempts".to_string(),
        ));
    }

    match query.get("pin").map(String::as_str) {
        Some(pin) if pin == expected_pin => {
            attempts.pop(&ip);
            Ok(())
        }
        _ => {
            let count = attempts.get(&ip).copied().unwrap_or(0) + 1;
            attempts.put(ip, count);
            Err((StatusCode::UNAUTHORIZED, "Invalid PIN".to_string()))
        }
    }
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    mut body: Incoming,
    limit: usize,
) -> Result<T, (StatusCode, String)> {
    let mut buf = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| (StatusCode::BAD_REQUEST, format!("Body read error: {e}")))?;
        if let Ok(data) = frame.into_data() {
            if buf.len() + data.len() > limit {
                return Err((StatusCode::PAYLOAD_TOO_LARGE, "Body too large".to_string()));
            }
            buf.extend_from_slice(&data);
        }
    }
    serde_json::from_slice(&buf)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")))
}

fn parse_query(query: Option<&str>) -> HashMap<String, String> {
    match query {
        Some(q) => form_urlencoded::parse(q.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect(),
        None => HashMap::new(),
    }
}

fn full_boxed(bytes: Bytes) -> BoxedBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}

fn json_ok<T: Serialize>(value: &T) -> Result<Response<BoxedBody>, (StatusCode, String)> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(full_boxed(Bytes::from(bytes)))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

fn json_error(status: StatusCode, msg: &str) -> Response<BoxedBody> {
    #[derive(Serialize)]
    struct ErrDto<'a> {
        message: &'a str,
    }
    let body = serde_json::to_vec(&ErrDto { message: msg }).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(full_boxed(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(full_boxed(Bytes::new())))
}

struct PendingGuard {
    state: Arc<ServerState>,
    session_id: String,
    armed: bool,
}

impl PendingGuard {
    async fn clear(&mut self) {
        self.armed = false;
        let mut slot = self.state.session.lock().await;
        if matches!(*slot, Some(SessionSlot::Pending(_))) {
            *slot = None;
        }
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let state = self.state.clone();
        let sid = std::mem::take(&mut self.session_id);
        tokio::spawn(async move {
            let mut slot = state.session.lock().await;
            if matches!(*slot, Some(SessionSlot::Pending(_))) {
                *slot = None;
            }
            drop(slot);
            let _ = state
                .event_tx
                .send(ServerEventV2::PrepareUploadAborted { session_id: sid })
                .await;
        });
    }
}

#[derive(Clone, Copy)]
enum UploadOutcome {
    Success,
    Failed,
    HashMismatch,
}

struct UploadGuard {
    state: Arc<ServerState>,
    session_id: String,
    file_id: String,
    armed: bool,
}

impl UploadGuard {
    async fn finish(&mut self, outcome: UploadOutcome) {
        self.armed = false;
        finalize_file(&self.state, &self.session_id, &self.file_id, outcome).await;
    }
}

impl Drop for UploadGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let state = self.state.clone();
        let sid = std::mem::take(&mut self.session_id);
        let fid = std::mem::take(&mut self.file_id);
        tokio::spawn(async move {
            finalize_file(&state, &sid, &fid, UploadOutcome::Failed).await;
        });
    }
}

async fn finalize_file(state: &ServerState, session_id: &str, file_id: &str, outcome: UploadOutcome) {
    let ended = {
        let mut slot = state.session.lock().await;
        let Some(SessionSlot::Active(session)) = slot.as_mut() else {
            return;
        };
        if session.session_id != session_id {
            return;
        }
        if let Some(f) = session.files.get_mut(file_id)
            && f.status == FileStatus::InProgress
        {
            f.status = match outcome {
                UploadOutcome::Success => FileStatus::Finished,
                UploadOutcome::HashMismatch if f.attempts < MAX_UPLOAD_ATTEMPTS => {
                    FileStatus::Pending
                }
                UploadOutcome::Failed | UploadOutcome::HashMismatch => FileStatus::Failed,
            };
        }
        if session.is_complete() {
            *slot = None;
            true
        } else {
            false
        }
    };

    if ended {
        let _ = state
            .event_tx
            .send(ServerEventV2::SessionEnd {
                session_id: session_id.to_string(),
                reason: SessionEndReason::Finished,
            })
            .await;
    }
}
