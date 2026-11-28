use crate::paths;
use serde_json::json;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use uuid::Uuid;

pub struct OpenVpnBackend {
    exe: PathBuf,
    child: Option<Child>,
    config_file: Option<PathBuf>,
}

impl OpenVpnBackend {
    pub fn new(app: &AppHandle) -> Self {
        Self {
            exe: paths::engine(app, "openvpn/openvpn.exe"),
            child: None,
            config_file: None,
        }
    }

    pub fn is_available(&self) -> bool {
        self.exe.exists()
    }

    pub fn install_hint(&self) -> String {
        "OpenVPN is missing from the bundled runtime files.".into()
    }

    pub async fn connect(&mut self, app: &AppHandle, config_text: &str) -> Result<(), String> {
        if !self.is_available() {
            return Err(self.install_hint());
        }
        let file = std::env::temp_dir().join(format!("latch-{}.ovpn", Uuid::new_v4().simple()));
        std::fs::write(&file, config_text).map_err(|e| e.to_string())?;
        self.config_file = Some(file.clone());

        emit(app, "Starting OpenVPN process…");
        let mut args = vec![
            "--config".to_string(),
            file.to_string_lossy().to_string(),
            "--verb".to_string(),
            "3".to_string(),
        ];
        let lower = config_text.to_lowercase();
        if !lower
            .lines()
            .any(|line| line.trim_start().starts_with("dev tap"))
        {
            args.push("--windows-driver".into());
            args.push("wintun".into());
        }

        let mut command = Command::new(&self.exe);
        command
            .args(&args)
            .current_dir(
                self.exe
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new(".")),
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(|e| e.to_string())?;

        let (sender, receiver) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let app_logs = app.clone();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        tokio::spawn(async move {
            let mut sender = Some(sender);
            let mut out_lines = stdout.map(|stream| BufReader::new(stream).lines());
            let mut err_lines = stderr.map(|stream| BufReader::new(stream).lines());
            let mut initialized = false;
            loop {
                let next = tokio::select! {
                    line = async { match out_lines.as_mut() { Some(lines) => lines.next_line().await, None => Ok(None) } } => line,
                    line = async { match err_lines.as_mut() { Some(lines) => lines.next_line().await, None => Ok(None) } } => line,
                };
                match next {
                    Ok(Some(line)) => {
                        let line = line.trim().to_string();
                        if line.is_empty() {
                            continue;
                        }
                        let _ = app_logs.emit(
                            "vpn:log",
                            json!({"time": now_ms(), "line": line.chars().take(1500).collect::<String>()}),
                        );
                        if !initialized
                            && line
                                .to_lowercase()
                                .contains("initialization sequence completed")
                        {
                            initialized = true;
                            if let Some(tx) = sender.take() {
                                let _ = tx.send(Ok(()));
                            }
                        } else if line.contains("AUTH_FAILED")
                            || line.contains("TLS Error")
                            || line.contains("Cannot resolve host")
                        {
                            if let Some(tx) = sender.take() {
                                let _ = tx.send(Err(format!("OpenVPN failed: {line}")));
                            }
                            break;
                        }
                    }
                    _ => {
                        if !initialized {
                            if let Some(tx) = sender.take() {
                                let _ =
                                    tx.send(Err("OpenVPN exited before connecting.".to_string()));
                            }
                        }
                        break;
                    }
                }
            }
        });

        match tokio::time::timeout(Duration::from_secs(45), receiver).await {
            Ok(Ok(Ok(()))) => {
                self.child = Some(child);
                emit(app, "OpenVPN initialization completed.");
                Ok(())
            }
            Ok(Ok(Err(error))) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                self.cleanup_local();
                Err(error)
            }
            Ok(Err(_)) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                self.cleanup_local();
                Err("OpenVPN connection check was interrupted.".into())
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                self.cleanup_local();
                Err("OpenVPN connection timed out after 45 seconds.".into())
            }
        }
    }

    pub async fn disconnect(&mut self, app: &AppHandle) {
        if self.child.is_some() {
            emit(app, "Stopping OpenVPN…");
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.cleanup_local();
    }

    fn cleanup_local(&mut self) {
        if let Some(file) = self.config_file.take() {
            let _ = std::fs::remove_file(file);
        }
        self.child = None;
    }

    #[allow(dead_code)]
    pub async fn stats(&self) -> Option<(u64, u64)> {
        None
    }
}

fn emit(app: &AppHandle, line: &str) {
    let _ = app.emit(
        "vpn:log",
        json!({"time": now_ms(), "line": line.to_string()}),
    );
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
