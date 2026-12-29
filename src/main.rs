//! LocalSend 信创离线版 (`localsend-xc`) 程序入口。
//! Debug 构建保留终端日志便于实机联调排障；Windows Release 构建自动隐藏控制台窗口。

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use tracing_subscriber::EnvFilter;

fn main() -> std::process::ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    localsend_xc::protocol::crypto::install_crypto_provider();
    tracing::info!(
        "启动 LocalSend 信创离线版 (localsend-xc) v{} [{}/{}]",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    match localsend_xc::ui::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("图形界面启动失败: {e}");
            eprintln!("图形界面启动失败: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
