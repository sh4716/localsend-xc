//! LocalSend Protocol v2.2 数据模型与流式文件内容抽象。

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::stream::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::SystemTime;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

/// 当前实现的 LocalSend 协议版本（兼容官方 v1.18/v1.19）。
pub const PROTOCOL_VERSION_V2: &str = "2.2";

const FILE_CHANNEL_CAPACITY: usize = 4;
const READ_BUFFER_SIZE: usize = 512 * 1024;

pub type FileStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + Sync>>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeviceType {
    Mobile,
    Desktop,
    Web,
    Headless,
    Server,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolType {
    Http,
    Https,
}

impl ProtocolType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProtocolType::Http => "http",
            ProtocolType::Https => "https",
        }
    }
}

pub(crate) mod protocol_type_v2 {
    use super::ProtocolType;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &ProtocolType,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ProtocolType, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.to_ascii_lowercase().as_str() {
            "http" => Ok(ProtocolType::Http),
            "https" => Ok(ProtocolType::Https),
            _ => Err(serde::de::Error::unknown_variant(&value, &["http", "https"])),
        }
    }
}

pub(crate) mod device_type_v2 {
    use super::DeviceType;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<DeviceType>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(dt) => serializer.serialize_str(match dt {
                DeviceType::Mobile => "mobile",
                DeviceType::Desktop => "desktop",
                DeviceType::Web => "web",
                DeviceType::Headless => "headless",
                DeviceType::Server => "server",
            }),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<DeviceType>, D::Error> {
        let value = Option::<String>::deserialize(deserializer)?;
        Ok(value.map(|v| match v.to_ascii_lowercase().as_str() {
            "mobile" => DeviceType::Mobile,
            "desktop" => DeviceType::Desktop,
            "web" => DeviceType::Web,
            "headless" => DeviceType::Headless,
            "server" => DeviceType::Server,
            _ => DeviceType::Desktop,
        }))
    }
}

/// 本机设备基本信息（用于组播广播、`/register`、`/info`）。
#[derive(Clone, Debug)]
pub struct LocalDeviceInfo {
    pub alias: String,
    pub version: String,
    pub device_model: Option<String>,
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    pub port: u16,
    pub protocol: ProtocolType,
    pub download: bool,
}

impl LocalDeviceInfo {
    pub fn to_register_dto(&self) -> RegisterDtoV2 {
        RegisterDtoV2 {
            alias: self.alias.clone(),
            version: self.version.clone(),
            device_model: self.device_model.clone(),
            device_type: self.device_type,
            fingerprint: self.fingerprint.clone(),
            port: self.port,
            protocol: self.protocol,
            download: self.download,
        }
    }

    pub fn to_multicast_message(&self) -> MulticastMessageV2 {
        MulticastMessageV2 {
            alias: self.alias.clone(),
            version: self.version.clone(),
            device_model: self.device_model.clone(),
            device_type: self.device_type,
            fingerprint: self.fingerprint.clone(),
            port: self.port,
            protocol: self.protocol,
            download: self.download,
        }
    }
}

/// UDP 组播广播消息（v2.2）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MulticastMessageV2 {
    pub alias: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(
        default,
        with = "device_type_v2",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    pub port: u16,
    #[serde(with = "protocol_type_v2")]
    pub protocol: ProtocolType,
    #[serde(default)]
    pub download: bool,
}

/// `POST /api/localsend/v2/register` 请求体。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterDtoV2 {
    pub alias: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(
        default,
        with = "device_type_v2",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    pub port: u16,
    #[serde(with = "protocol_type_v2")]
    pub protocol: ProtocolType,
    #[serde(default)]
    pub download: bool,
}

/// `POST /api/localsend/v2/register` 响应体。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterResponseDtoV2 {
    pub alias: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(
        default,
        with = "device_type_v2",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_type: Option<DeviceType>,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub download: bool,
}

/// `GET /api/localsend/v2/info` 响应体。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InfoResponseDtoV2 {
    pub alias: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(
        default,
        with = "device_type_v2",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    #[serde(default)]
    pub download: bool,
}

/// 文件元数据（支持纯文本消息直传 `preview`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileDto {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<FileMetadata>,
}

impl FileDto {
    /// 判断是否为纯文本直传消息（`fileType == "text/plain"` 且携带 `preview`）。
    pub fn is_text_message(&self) -> bool {
        self.file_type.eq_ignore_ascii_case("text/plain") && self.preview.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accessed: Option<String>,
}

impl FileMetadata {
    pub fn from_path(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        let modified = meta
            .modified()
            .ok()
            .map(|t| DateTime::<Utc>::from(t).to_rfc3339());
        let accessed = meta
            .accessed()
            .ok()
            .map(|t| DateTime::<Utc>::from(t).to_rfc3339());
        if modified.is_none() && accessed.is_none() {
            return None;
        }
        Some(Self { modified, accessed })
    }

    pub fn modified_time(&self) -> Option<SystemTime> {
        parse_rfc3339(self.modified.as_deref()?)
    }

    pub fn accessed_time(&self) -> Option<SystemTime> {
        parse_rfc3339(self.accessed.as_deref()?)
    }
}

fn parse_rfc3339(raw: &str) -> Option<SystemTime> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| SystemTime::from(dt.with_timezone(&Utc)))
}

/// `POST /api/localsend/v2/prepare-upload` 请求体。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadRequestDtoV2 {
    pub info: RegisterDtoV2,
    pub files: HashMap<String, FileDto>,
}

/// `POST /api/localsend/v2/prepare-upload` 响应体。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadResponseDtoV2 {
    pub session_id: String,
    pub files: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct PrepareUploadResultV2 {
    pub status_code: u16,
    pub response: Option<PrepareUploadResponseDtoV2>,
}

/// `POST /api/localsend/v2/prepare-download` 响应体（网页下载 API）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareDownloadResponseDtoV2 {
    pub info: InfoResponseDtoV2,
    pub session_id: String,
    pub files: HashMap<String, FileDto>,
}

/// 待上传或下载的文件内容来源（全链路流式读取，不将大文件一次性加载进内存）。
#[derive(Debug)]
pub enum FileContent {
    Path(PathBuf),
    Bytes(Bytes),
    Stream(mpsc::Receiver<Bytes>),
}

impl FileContent {
    pub fn into_stream(self) -> FileStream {
        match self {
            FileContent::Stream(rx) => Box::pin(ReceiverStream::new(rx).map(Ok)),
            FileContent::Bytes(bytes) => {
                if bytes.is_empty() {
                    Box::pin(futures_util::stream::empty())
                } else {
                    Box::pin(futures_util::stream::once(async move { Ok(bytes) }))
                }
            }
            FileContent::Path(path) => {
                let (tx, rx) = mpsc::channel(FILE_CHANNEL_CAPACITY);
                tokio::spawn(async move {
                    match tokio::fs::File::open(&path).await {
                        Ok(file) => read_file_into_sender(file, tx).await,
                        Err(e) => {
                            let _ = tx
                                .send(Err(std::io::Error::new(
                                    e.kind(),
                                    format!("Failed to open {}: {e}", path.display()),
                                )))
                                .await;
                        }
                    }
                });
                Box::pin(ReceiverStream::new(rx))
            }
        }
    }
}

async fn read_file_into_sender(
    mut file: tokio::fs::File,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
) {
    use tokio::io::AsyncReadExt;

    let mut buffer = bytes::BytesMut::new();
    loop {
        buffer.reserve(READ_BUFFER_SIZE);
        match file.read_buf(&mut buffer).await {
            Ok(0) => break,
            Ok(_) => {
                if tx.send(Ok(buffer.split().freeze())).await.is_err() {
                    break;
                }
            }
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                break;
            }
        }
    }
}
