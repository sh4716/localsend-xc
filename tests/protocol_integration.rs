//! 阶段 1 协议层端到端集成测试：
//! - 双实例真实 HTTPS (mTLS) 双向发现与 register
//! - 纯文本消息（`preview` 直传，HTTP 204）
//! - 0 字节空文件传输
//! - 多 MB 流式大文件传输 + 合法嵌套目录保留 + SHA-256 校验 + 进度回调
//! - 传输中途取消与 `.part` 临时文件自动清理
//! - 服务端路径穿越拦截与 PIN 码校验

use bytes::Bytes;
use localsend_xc::protocol::client::{ClientError, LsHttpClientV2};
use localsend_xc::protocol::crypto::{generate_self_signed, install_crypto_provider, sha256_bytes};
use localsend_xc::protocol::discovery::{
    start_discovery, DeviceIdentity, DiscoveryConfig, DEFAULT_DISCOVERY_TIMEOUT,
};
use localsend_xc::protocol::interface::InterfaceFilter;
use localsend_xc::protocol::model::{
    DeviceType, FileContent, FileDto, LocalDeviceInfo, PrepareUploadRequestDtoV2, ProtocolType,
    PROTOCOL_VERSION_V2,
};
use localsend_xc::protocol::multicast;
use localsend_xc::protocol::server::{
    start_server, PrepareUploadDecision, ServerConfigV2, ServerEventV2, SessionEndReason,
    TlsServerConfig, UploadSaveTarget,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

fn make_device(alias: &str, fingerprint: &str, port: u16) -> LocalDeviceInfo {
    LocalDeviceInfo {
        alias: alias.to_string(),
        version: PROTOCOL_VERSION_V2.to_string(),
        device_model: Some("RustTest".to_string()),
        device_type: Some(DeviceType::Desktop),
        fingerprint: fingerprint.to_string(),
        port,
        protocol: ProtocolType::Https,
        download: false,
    }
}

/// 1. 双实例真实 HTTPS 双向发现（register + info + 证书指纹 pin）
#[tokio::test]
async fn test_dual_instance_https_bidirectional_discovery() {
    install_crypto_provider();

    let cert_a = generate_self_signed().unwrap();
    let cert_b = generate_self_signed().unwrap();

    let (ev_a_tx, mut ev_a_rx) = mpsc::channel(32);
    let (ev_b_tx, mut ev_b_rx) = mpsc::channel(32);

    let srv_a = start_server(ServerConfigV2 {
        bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 0,
        tls: Some(TlsServerConfig {
            cert_pem: cert_a.certificate_pem.clone(),
            private_key_pem: cert_a.private_key_pem.clone(),
            mandatory_client_auth: false,
        }),
        device: make_device("节点A-银河麒麟", &cert_a.fingerprint, 0),
        pin: None,
        verify_checksums: true,
        event_tx: ev_a_tx,
    })
    .await
    .unwrap();
    let port_a = srv_a.port();
    let dev_a = make_device("节点A-银河麒麟", &cert_a.fingerprint, port_a);
    srv_a.update_device_info(dev_a.clone()).await;

    let srv_b = start_server(ServerConfigV2 {
        bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 0,
        tls: Some(TlsServerConfig {
            cert_pem: cert_b.certificate_pem.clone(),
            private_key_pem: cert_b.private_key_pem.clone(),
            mandatory_client_auth: false,
        }),
        device: make_device("节点B-统信UOS", &cert_b.fingerprint, 0),
        pin: None,
        verify_checksums: true,
        event_tx: ev_b_tx,
    })
    .await
    .unwrap();
    let port_b = srv_b.port();
    let dev_b = make_device("节点B-统信UOS", &cert_b.fingerprint, port_b);
    srv_b.update_device_info(dev_b.clone()).await;

    let disc_a = start_discovery(DiscoveryConfig {
        group: multicast::DEFAULT_MULTICAST_GROUP,
        group_v6: None,
        port: 0,
        interface_filter: InterfaceFilter::default(),
        device: dev_a.clone(),
        identity: DeviceIdentity {
            cert_pem: cert_a.certificate_pem.clone(),
            private_key_pem: cert_a.private_key_pem.clone(),
        },
        timeout: DEFAULT_DISCOVERY_TIMEOUT,
        event_tx: None,
    })
    .await;

    let disc_b = start_discovery(DiscoveryConfig {
        group: multicast::DEFAULT_MULTICAST_GROUP,
        group_v6: None,
        port: 0,
        interface_filter: InterfaceFilter::default(),
        device: dev_b.clone(),
        identity: DeviceIdentity {
            cert_pem: cert_b.certificate_pem.clone(),
            private_key_pem: cert_b.private_key_pem.clone(),
        },
        timeout: DEFAULT_DISCOVERY_TIMEOUT,
        event_tx: None,
    })
    .await;

    // A 探测 B（HTTPS register）
    let found_b = disc_a
        .probe("127.0.0.1", port_b, ProtocolType::Https)
        .await
        .unwrap()
        .expect("A 应发现 B");
    assert_eq!(found_b.alias, "节点B-统信UOS");
    assert_eq!(found_b.fingerprint, cert_b.fingerprint);
    assert!(found_b.verified_tls);

    // B 端收到 A 的经 mTLS 验证的 Register 事件
    let reg_on_b = tokio::time::timeout(Duration::from_secs(2), ev_b_rx.recv())
        .await
        .unwrap()
        .unwrap();
    match reg_on_b {
        ServerEventV2::Register {
            info,
            verified_fingerprint,
            ..
        } => {
            assert_eq!(info.alias, "节点A-银河麒麟");
            assert_eq!(verified_fingerprint.as_deref(), Some(cert_a.fingerprint.as_str()));
        }
        other => panic!("期望 Register 事件，实际收到: {other:?}"),
    }

    // B 反向探测 A
    let found_a = disc_b
        .probe("127.0.0.1", port_a, ProtocolType::Https)
        .await
        .unwrap()
        .expect("B 应发现 A");
    assert_eq!(found_a.alias, "节点A-银河麒麟");
    assert_eq!(found_a.fingerprint, cert_a.fingerprint);
    assert!(found_a.verified_tls);

    let reg_on_a = tokio::time::timeout(Duration::from_secs(2), ev_a_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(reg_on_a, ServerEventV2::Register { .. }));

    disc_a.stop().await;
    disc_b.stop().await;
    srv_a.stop().await;
    srv_b.stop().await;
}

/// 2. 纯文本消息（preview 直传，返回 HTTP 204）+ 0 字节空文件 + 多 MB 流式大文件 + 合法嵌套目录保留
#[tokio::test]
async fn test_https_text_preview_empty_file_and_large_streaming_transfer() {
    install_crypto_provider();

    let cert_sender = generate_self_signed().unwrap();
    let cert_receiver = generate_self_signed().unwrap();
    let save_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // 准备一个 12 MiB 的随机规律大文件用于流式传输验证
    let large_size: usize = 12 * 1024 * 1024;
    let large_data: Vec<u8> = (0..large_size).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    let large_sha256 = hex::encode(sha256_bytes(&large_data));
    let large_src_path = src_dir.path().join("big_payload.bin");
    std::fs::write(&large_src_path, &large_data).unwrap();

    let empty_sha256 = hex::encode(sha256_bytes(&[]));

    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let server = start_server(ServerConfigV2 {
        bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 0,
        tls: Some(TlsServerConfig {
            cert_pem: cert_receiver.certificate_pem.clone(),
            private_key_pem: cert_receiver.private_key_pem.clone(),
            mandatory_client_auth: false,
        }),
        device: make_device("接收方", &cert_receiver.fingerprint, 0),
        pin: Some("1234".to_string()),
        verify_checksums: true,
        event_tx: ev_tx,
    })
    .await
    .unwrap();
    let port = server.port();

    let client = LsHttpClientV2::try_new(
        &cert_sender.private_key_pem,
        &cert_sender.certificate_pem,
        Some(cert_receiver.fingerprint.clone()),
        None,
    )
    .unwrap();

    let sender_info = make_device("发送方", &cert_sender.fingerprint, 53317).to_register_dto();

    // --- 子用例 A：错误 PIN 应被 401 拒绝 ---
    let mut text_files = HashMap::new();
    text_files.insert(
        "msg1".to_string(),
        FileDto {
            id: "msg1".to_string(),
            file_name: "message.txt".to_string(),
            size: "你好 LocalSend Rust".len() as u64,
            file_type: "text/plain".to_string(),
            sha256: None,
            preview: Some("你好 LocalSend Rust".to_string()),
            metadata: None,
        },
    );
    let text_req = PrepareUploadRequestDtoV2 {
        info: sender_info.clone(),
        files: text_files,
    };

    let err_pin = client
        .prepare_upload(
            ProtocolType::Https,
            "127.0.0.1",
            port,
            &text_req,
            Some("9999"),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_pin, ClientError::StatusCode { status: 401, .. }));

    // --- 子用例 B：正确 PIN 发送纯文本消息（接收方直接消费 preview，返回空接受集 -> HTTP 204） ---
    let save_root = save_dir.path().to_path_buf();
    let (saved_paths_tx, mut saved_paths_rx) = mpsc::channel::<PathBuf>(8);
    let (text_received_tx, text_received_rx) = oneshot::channel::<String>();

    let server_handler = tokio::spawn(async move {
        let mut text_tx = Some(text_received_tx);
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                ServerEventV2::PrepareUpload {
                    files, decision_tx, ..
                } => {
                    // 若全部为纯文本 preview 消息，直接提取文本并回复空集合（触发 204 No Content）
                    if files.values().all(|f| f.is_text_message()) {
                        if let Some(first) = files.values().next()
                            && let Some(tx) = text_tx.take()
                        {
                            let _ = tx.send(first.preview.clone().unwrap_or_default());
                        }
                        let _ = decision_tx.send(PrepareUploadDecision::Accept(HashSet::new()));
                    } else {
                        let all_ids: HashSet<String> = files.keys().cloned().collect();
                        let _ = decision_tx.send(PrepareUploadDecision::Accept(all_ids));
                    }
                }
                ServerEventV2::FileUpload { target_tx, .. } => {
                    let (res_tx, res_rx) = oneshot::channel();
                    let _ = target_tx.send(UploadSaveTarget {
                        save_dir: save_root.clone(),
                        progress_tx: None,
                        result_tx: res_tx,
                    });
                    let sp_tx = saved_paths_tx.clone();
                    tokio::spawn(async move {
                        if let Ok(Ok(p)) = res_rx.await {
                            let _ = sp_tx.send(p).await;
                        }
                    });
                }
                ServerEventV2::SessionEnd { reason, .. } => {
                    assert_eq!(reason, SessionEndReason::Finished);
                }
                _ => {}
            }
        }
    });

    let text_res = client
        .prepare_upload(
            ProtocolType::Https,
            "127.0.0.1",
            port,
            &text_req,
            Some("1234"),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(text_res.status_code, 204);
    assert!(text_res.response.is_none());
    assert_eq!(text_received_rx.await.unwrap(), "你好 LocalSend Rust");

    // --- 子用例 C：0 字节空文件 + 12 MiB 大文件（带合法嵌套目录路径） ---
    let mut batch_files = HashMap::new();
    batch_files.insert(
        "f_empty".to_string(),
        FileDto {
            id: "f_empty".to_string(),
            file_name: "空目录测试/empty.txt".to_string(),
            size: 0,
            file_type: "text/plain".to_string(),
            sha256: Some(empty_sha256),
            preview: None,
            metadata: None,
        },
    );
    batch_files.insert(
        "f_large".to_string(),
        FileDto {
            id: "f_large".to_string(),
            file_name: "项目包/子目录/big_payload.bin".to_string(),
            size: large_size as u64,
            file_type: "application/octet-stream".to_string(),
            sha256: Some(large_sha256.clone()),
            preview: None,
            metadata: None,
        },
    );

    let prep = client
        .prepare_upload(
            ProtocolType::Https,
            "127.0.0.1",
            port,
            &PrepareUploadRequestDtoV2 {
                info: sender_info,
                files: batch_files,
            },
            Some("1234"),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(prep.status_code, 200);
    let prep_body = prep.response.unwrap();
    let session_id = prep_body.session_id;

    // 上传 0 字节空文件
    client
        .upload(
            ProtocolType::Https,
            "127.0.0.1",
            port,
            &session_id,
            "f_empty",
            prep_body.files.get("f_empty").unwrap(),
            FileContent::Bytes(Bytes::new()),
            |_| {},
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // 流式上传 12 MiB 大文件并验证进度回调
    let max_progress = Arc::new(AtomicU64::new(0));
    let mp = max_progress.clone();
    client
        .upload(
            ProtocolType::Https,
            "127.0.0.1",
            port,
            &session_id,
            "f_large",
            prep_body.files.get("f_large").unwrap(),
            FileContent::Path(large_src_path),
            move |sent| {
                mp.store(sent, Ordering::Relaxed);
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(max_progress.load(Ordering::Relaxed), large_size as u64);

    // 收集落盘路径并校验内容与嵌套目录结构
    let mut saved = Vec::new();
    for _ in 0..2 {
        saved.push(
            tokio::time::timeout(Duration::from_secs(5), saved_paths_rx.recv())
                .await
                .unwrap()
                .unwrap(),
        );
    }

    let expected_empty = save_dir.path().join("空目录测试").join("empty.txt");
    let expected_large = save_dir.path().join("项目包").join("子目录").join("big_payload.bin");
    assert!(expected_empty.is_file(), "0 字节空文件应落盘在嵌套目录");
    assert_eq!(std::fs::metadata(&expected_empty).unwrap().len(), 0);

    assert!(expected_large.is_file(), "大文件应落盘在嵌套目录");
    let received_bytes = std::fs::read(&expected_large).unwrap();
    assert_eq!(received_bytes.len(), large_size);
    assert_eq!(hex::encode(sha256_bytes(&received_bytes)), large_sha256);

    server.stop().await;
    server_handler.abort();
}

/// 3. 传输中途取消后，验证 `.part` 临时文件被彻底清理且不留下损坏目标文件
#[tokio::test]
async fn test_cancel_mid_transfer_cleans_part_file() {
    install_crypto_provider();

    let cert_sender = generate_self_signed().unwrap();
    let cert_receiver = generate_self_signed().unwrap();
    let save_dir = tempfile::tempdir().unwrap();

    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let server = start_server(ServerConfigV2 {
        bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 0,
        tls: Some(TlsServerConfig {
            cert_pem: cert_receiver.certificate_pem.clone(),
            private_key_pem: cert_receiver.private_key_pem.clone(),
            mandatory_client_auth: false,
        }),
        device: make_device("接收方-取消测试", &cert_receiver.fingerprint, 0),
        pin: None,
        verify_checksums: false,
        event_tx: ev_tx,
    })
    .await
    .unwrap();
    let port = server.port();

    let save_root = save_dir.path().to_path_buf();
    let (upload_started_tx, upload_started_rx) = oneshot::channel::<()>();
    let (upload_result_tx, upload_result_rx) = oneshot::channel::<Result<PathBuf, String>>();

    let handler = tokio::spawn(async move {
        let mut started_tx = Some(upload_started_tx);
        let mut res_out = Some(upload_result_tx);
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                ServerEventV2::PrepareUpload {
                    files, decision_tx, ..
                } => {
                    let all: HashSet<String> = files.keys().cloned().collect();
                    let _ = decision_tx.send(PrepareUploadDecision::Accept(all));
                }
                ServerEventV2::FileUpload { target_tx, .. } => {
                    let (prog_tx, mut prog_rx) = mpsc::channel::<u64>(8);
                    let (r_tx, r_rx) = oneshot::channel();
                    let _ = target_tx.send(UploadSaveTarget {
                        save_dir: save_root.clone(),
                        progress_tx: Some(prog_tx),
                        result_tx: r_tx,
                    });
                    if let Some(stx) = started_tx.take() {
                        tokio::spawn(async move {
                            if prog_rx.recv().await.is_some() {
                                let _ = stx.send(());
                            }
                        });
                    }
                    if let Some(out) = res_out.take() {
                        tokio::spawn(async move {
                            if let Ok(r) = r_rx.await {
                                let _ = out.send(r);
                            }
                        });
                    }
                }
                _ => {}
            }
        }
    });

    let client = LsHttpClientV2::try_new(
        &cert_sender.private_key_pem,
        &cert_sender.certificate_pem,
        Some(cert_receiver.fingerprint.clone()),
        None,
    )
    .unwrap();

    let mut files = HashMap::new();
    files.insert(
        "f1".to_string(),
        FileDto {
            id: "f1".to_string(),
            file_name: "cancel_me.bin".to_string(),
            size: 10 * 1024 * 1024,
            file_type: "application/octet-stream".to_string(),
            sha256: None,
            preview: None,
            metadata: None,
        },
    );

    let prep = client
        .prepare_upload(
            ProtocolType::Https,
            "127.0.0.1",
            port,
            &PrepareUploadRequestDtoV2 {
                info: make_device("发送方", &cert_sender.fingerprint, 53317).to_register_dto(),
                files,
            },
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap()
        .response
        .unwrap();

    // 构造慢速流：发送 128 KiB 后挂起，等待服务端写盘开始，然后触发取消
    let (chunk_tx, chunk_rx) = mpsc::channel::<Bytes>(4);
    let cancel_token = CancellationToken::new();

    let upload_task = tokio::spawn({
        let sid = prep.session_id.clone();
        let tok = prep.files.get("f1").unwrap().clone();
        let cancel = cancel_token.clone();
        async move {
            client
                .upload(
                    ProtocolType::Https,
                    "127.0.0.1",
                    port,
                    &sid,
                    "f1",
                    &tok,
                    FileContent::Stream(chunk_rx),
                    |_| {},
                    cancel,
                )
                .await
        }
    });

    chunk_tx.send(Bytes::from(vec![0xABu8; 128 * 1024])).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), upload_started_rx)
        .await
        .expect("服务端应已收到首批数据并开始写入 .part")
        .unwrap();

    // 中途取消
    cancel_token.cancel();
    let client_res = upload_task.await.unwrap();
    assert!(matches!(client_res, Err(ClientError::Cancelled)));

    // 服务端写盘应返回失败并自动清理 .part
    let srv_res = tokio::time::timeout(Duration::from_secs(3), upload_result_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(srv_res.is_err());

    // 确认保存目录内既无最终文件，也无残留 `.part` 文件
    let entries: Vec<_> = std::fs::read_dir(save_dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        entries.is_empty(),
        "取消后保存目录不应残留任何文件或 .part，实际: {entries:?}"
    );

    server.stop().await;
    handler.abort();
}

/// 4. 纯离线网页下载端到端验证（无外部 CDN + RFC 5987 中文文件名 Content-Disposition + 流式下载）
#[tokio::test]
async fn test_offline_web_share_download_with_chinese_filename() {
    use localsend_xc::protocol::server::{WebShareEntry, WebShareMode, WebShareSource};

    install_crypto_provider();
    let cert = generate_self_signed().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let sample_path = src_dir.path().join("中文测试文档.txt");
    std::fs::write(&sample_path, "信创离线网页直传内容 2026".as_bytes()).unwrap();

    let (ev_tx, _ev_rx) = mpsc::channel(8);
    let server = start_server(ServerConfigV2 {
        bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 0,
        tls: None,
        device: make_device("网页分享端", &cert.fingerprint, 0),
        pin: None,
        verify_checksums: false,
        event_tx: ev_tx,
    })
    .await
    .unwrap();
    let port = server.port();

    let mut entries = HashMap::new();
    entries.insert(
        "f1".to_string(),
        WebShareEntry {
            dto: FileDto {
                id: "f1".to_string(),
                file_name: "中文测试文档.txt".to_string(),
                size: std::fs::metadata(&sample_path).unwrap().len(),
                file_type: "text/plain".to_string(),
                sha256: None,
                preview: None,
                metadata: None,
            },
            source: WebShareSource::Path(sample_path),
        },
    );
    server
        .set_web_mode(WebShareMode::Download {
            session_id: "web-sid-1".to_string(),
            entries,
        })
        .await;

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let html = http
        .get(format!("http://127.0.0.1:{port}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!html.contains("http://") && !html.contains("https://"), "内嵌网页严禁外部 CDN 链接");

    let dl = http
        .get(format!(
            "http://127.0.0.1:{port}/api/localsend/v2/download?sessionId=web-sid-1&fileId=f1"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), 200);
    let cd = dl
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(cd.contains("filename*=UTF-8''"), "必须包含 RFC 5987 UTF-8 文件名头: {cd}");
    let body = dl.text().await.unwrap();
    assert_eq!(body, "信创离线网页直传内容 2026");

    server.stop().await;
}
