use crate::paths;
use serde_json::json;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::process::Command;
use uuid::Uuid;

pub struct WireGuardBackend {
    exe: PathBuf,
    wg: PathBuf,
    tunnel_name: Option<String>,
    config_file: Option<PathBuf>,
}

impl WireGuardBackend {
    pub fn new(app: &AppHandle) -> Self {
        Self {
            exe: paths::engine(app, "wireguard.exe"),
            wg: paths::engine(app, "wg.exe"),
            tunnel_name: None,
            config_file: None,
        }
    }

    pub fn is_available(&self) -> bool {
        self.exe.exists() && self.wg.exists()
    }

    pub fn install_hint(&self) -> String {
        "WireGuard is missing from the bundled runtime files.".into()
    }

    pub async fn connect(&mut self, app: &AppHandle, config_text: &str) -> Result<(), String> {
        if !self.is_available() {
            return Err(self.install_hint());
        }
        if let Some(conflict) = self.full_tunnel_conflict().await {
            return Err(format!(
                "Another VPN holds the default route: \"{conflict}\". Disconnect it first — two full-tunnel WireGuard connections can't run at once."
            ));
        }

        let name = format!("latch-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let file = std::env::temp_dir().join(format!("{name}.conf"));
        std::fs::write(&file, config_text).map_err(|e| e.to_string())?;
        self.config_file = Some(file.clone());
        self.tunnel_name = Some(name.clone());

        emit(
            app,
            &format!("Installing WireGuard tunnel service \"{name}\"…"),
        );
        let output = Command::new(&self.exe)
            .args(["/installtunnelservice"])
            .arg(&file)
            .creation_flags(0x08000000)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            self.cleanup_local();
            let detail = String::from_utf8_lossy(&output.stderr);
            if detail.to_lowercase().contains("access is denied") {
                return Err(
                    "Administrator rights required — restart Latch elevated, then connect again."
                        .into(),
                );
            }
            return Err(format!(
                "WireGuard tunnel installation failed: {}",
                detail.trim()
            ));
        }

        emit(app, "Service installed; waiting for handshake…");
        if !self.wait_handshake(app, &name).await {
            let _ = Command::new(&self.exe)
                .args(["/uninstalltunnelservice", &name])
                .creation_flags(0x08000000)
                .status()
                .await;
            self.cleanup_local();
            return Err("Tunnel installed but no handshake — server unreachable, wrong keys, or another VPN owns the route.".into());
        }
        emit(app, "Handshake OK — tunnel is up.");
        Ok(())
    }

    async fn full_tunnel_conflict(&self) -> Option<String> {
        const SCRIPT: &str = r#"Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { (Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue).Name } | Sort-Object -Unique"#;
        let output = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            .creation_flags(0x08000000)
            .output()
            .await
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .find(|line| {
                let lower = line.to_lowercase();
                ["amnezia", "wireguard", "wintun", "wg", "tun"]
                    .iter()
                    .any(|needle| lower.contains(needle))
            })
            .map(str::to_string)
    }

    async fn wait_handshake(&self, app: &AppHandle, name: &str) -> bool {
        for attempt in 0..12 {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let output = Command::new(&self.wg)
                .args(["show", name])
                .creation_flags(0x08000000)
                .output()
                .await;
            match output {
                Ok(output) if output.status.success() => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    if stdout.to_lowercase().contains("latest handshake") {
                        emit(
                            app,
                            &format!(
                                "wg up: {}",
                                stdout
                                    .split_whitespace()
                                    .collect::<Vec<_>>()
                                    .join(" ")
                                    .chars()
                                    .take(220)
                                    .collect::<String>()
                            ),
                        );
                        return true;
                    }
                    if attempt == 0 {
                        emit(app, "wg interface is up; waiting for the first handshake.");
                    }
                }
                Ok(output) => {
                    if attempt == 0 {
                        emit(
                            app,
                            &format!(
                                "wg show: {}",
                                String::from_utf8_lossy(&output.stderr).trim()
                            ),
                        );
                    }
                }
                Err(error) => {
                    if attempt == 0 {
                        emit(app, &format!("wg show error: {error}"));
                    }
                }
            }
        }
        false
    }

    pub async fn disconnect(&mut self, app: &AppHandle) {
        let Some(name) = self.tunnel_name.clone() else {
            self.cleanup_local();
            return;
        };
        emit(
            app,
            &format!("Removing WireGuard tunnel service \"{name}\"…"),
        );
        let _ = Command::new(&self.exe)
            .args(["/uninstalltunnelservice", &name])
            .creation_flags(0x08000000)
            .status()
            .await;
        self.cleanup_local();
    }

    fn cleanup_local(&mut self) {
        if let Some(file) = self.config_file.take() {
            let _ = std::fs::remove_file(file);
        }
        self.tunnel_name = None;
    }

    #[allow(dead_code)]
    pub async fn stats(&self) -> Option<(u64, u64)> {
        let name = self.tunnel_name.as_deref()?;
        let output = Command::new(&self.wg)
            .args(["show", name, "transfer"])
            .creation_flags(0x08000000)
            .stdout(Stdio::piped())
            .output()
            .await
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        let parts: Vec<&str> = text.split_whitespace().collect();
        Some((
            parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0),
            parts.get(2).and_then(|v| v.parse().ok()).unwrap_or(0),
        ))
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
