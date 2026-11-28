use crate::models::{ProfileFull, Settings, SplitTunnel};
use crate::openvpn::OpenVpnBackend;
use crate::paths;
use crate::probe;
use crate::proxy;
use crate::singbox::{self, ConfigOptions};
use crate::telemetry::{self, Endpoint};
use crate::wireguard::WireGuardBackend;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveInfo {
    pub profile_id: String,
    pub protocol: String,
    pub name: String,
    pub connected_at: u64,
    pub mode: String,
    pub service: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatePayload {
    pub state: String,
    pub detail: Option<String>,
    pub active: Option<ActiveInfo>,
}

pub struct VpnManager {
    pub state: String,
    pub detail: Option<String>,
    pub active: Option<ActiveInfo>,
    child: Option<Child>,
    config_file: Option<PathBuf>,
    owns_proxy: bool,
    telemetry: Option<Endpoint>,
    stats_task: Option<JoinHandle<()>>,
    latency_task: Option<JoinHandle<()>>,
    wireguard: Option<WireGuardBackend>,
    openvpn: Option<OpenVpnBackend>,
}

impl Default for VpnManager {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            detail: None,
            active: None,
            child: None,
            config_file: None,
            owns_proxy: false,
            telemetry: None,
            stats_task: None,
            latency_task: None,
            wireguard: None,
            openvpn: None,
        }
    }
}

impl VpnManager {
    pub fn payload(&self) -> StatePayload {
        StatePayload {
            state: self.state.clone(),
            detail: self.detail.clone(),
            active: self.active.clone(),
        }
    }

    fn set_state(&mut self, app: &AppHandle, state: &str, detail: Option<String>) {
        self.state = state.into();
        self.detail = detail;
        let _ = app.emit("vpn:state", self.payload());
    }

    pub async fn connect(
        &mut self,
        app: &AppHandle,
        profile: &ProfileFull,
        settings: Settings,
        split: SplitTunnel,
    ) -> Result<Value, String> {
        if self.state == "connecting" || self.state == "disconnecting" {
            return Err("Please wait for the current operation to finish.".into());
        }
        if self.active.is_some() {
            self.disconnect(app).await?;
        }
        if settings.service_mode {
            return Err(
                "The Windows service backend has not been ported to the Rust shell yet.".into(),
            );
        }

        let raw = profile
            .raw
            .clone()
            .ok_or_else(|| "Profile configuration is missing.".to_string())?;
        if !crate::certificate::parse_pins(&raw)?.is_empty() {
            return Err("Certificate pinning has not been ported to the Rust shell yet.".into());
        }

        self.set_state(app, "connecting", None);
        let _ = app.emit(
            "vpn:log",
            json!({"time": now_ms(), "line": format!("Connecting \"{}\" via {}…", profile.meta.name, profile.meta.protocol)}),
        );

        if profile.meta.protocol == "wireguard" {
            return self
                .connect_native(app, profile, &raw, &settings, split, true)
                .await;
        }
        if profile.meta.protocol == "openvpn" {
            return self
                .connect_native(app, profile, &raw, &settings, split, false)
                .await;
        }

        let result = self
            .connect_inner(app, profile, &raw, settings.clone(), split)
            .await;
        match result {
            Ok(info) => {
                self.active = Some(info.clone());
                self.set_state(app, "connected", None);
                let _ = app.emit(
                    "vpn:log",
                    json!({"time": now_ms(), "line": format!("Connected: {}.", info.name)}),
                );
                Ok(serde_json::to_value(info).unwrap_or(Value::Null))
            }
            Err(error) => {
                self.cleanup(app).await;
                self.set_state(app, "error", Some(error.clone()));
                let _ = app.emit(
                    "vpn:log",
                    json!({"time": now_ms(), "line": format!("Error: {}", error)}),
                );
                Err(error)
            }
        }
    }

    async fn connect_native(
        &mut self,
        app: &AppHandle,
        profile: &ProfileFull,
        raw: &str,
        settings: &Settings,
        split: SplitTunnel,
        wireguard: bool,
    ) -> Result<Value, String> {
        if split.mode != "off" {
            let error = "Split tunneling for native profiles is not ported yet.".to_string();
            self.set_state(app, "error", Some(error.clone()));
            return Err(error);
        }

        let result = if wireguard {
            let mut backend = WireGuardBackend::new(app);
            let result = backend.connect(app, raw).await;
            if result.is_ok() {
                self.wireguard = Some(backend);
            }
            result
        } else {
            let mut backend = OpenVpnBackend::new(app);
            let result = backend.connect(app, raw).await;
            if result.is_ok() {
                self.openvpn = Some(backend);
            }
            result
        };

        match result {
            Ok(()) => {
                let info = ActiveInfo {
                    profile_id: profile.meta.id.clone(),
                    protocol: profile.meta.protocol.clone(),
                    name: profile.meta.name.clone(),
                    connected_at: now_ms(),
                    mode: "native".into(),
                    service: false,
                };
                self.active = Some(info.clone());
                self.start_native_stats(app.clone(), settings.test_url.clone());
                self.set_state(app, "connected", None);
                let _ = app.emit(
                    "vpn:log",
                    json!({"time": now_ms(), "line": format!("Connected: {}.", info.name)}),
                );
                Ok(serde_json::to_value(info).unwrap_or(Value::Null))
            }
            Err(error) => {
                self.cleanup(app).await;
                self.set_state(app, "error", Some(error.clone()));
                let _ = app.emit(
                    "vpn:log",
                    json!({"time": now_ms(), "line": format!("Error: {}", error)}),
                );
                Err(error)
            }
        }
    }

    fn start_native_stats(&mut self, app: AppHandle, test_url: String) {
        if let Some(task) = self.stats_task.take() {
            task.abort();
        }
        if let Some(task) = self.latency_task.take() {
            task.abort();
        }
        let started = Instant::now();
        let app_stats = app.clone();
        self.stats_task = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let _ = app_stats.emit(
                    "vpn:stats",
                    json!({
                        "rx": Value::Null,
                        "tx": Value::Null,
                        "uptime": started.elapsed().as_millis() as u64,
                    }),
                );
            }
        }));
        let app_latency = app;
        self.latency_task = Some(tokio::spawn(async move {
            loop {
                let payload = match probe::probe_direct(&test_url).await {
                    Ok(timing) => json!({
                        "milliseconds": timing.request_ms,
                        "totalMilliseconds": timing.total_ms,
                        "checkedAt": now_ms(),
                    }),
                    Err(error) => json!({
                        "milliseconds": Value::Null,
                        "error": error,
                        "checkedAt": now_ms(),
                    }),
                };
                let _ = app_latency.emit("vpn:latency", payload);
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }));
    }

    async fn connect_inner(
        &mut self,
        app: &AppHandle,
        profile: &ProfileFull,
        raw: &str,
        settings: Settings,
        split: SplitTunnel,
    ) -> Result<ActiveInfo, String> {
        let outbound = singbox::to_outbound(raw)?;
        let endpoint = telemetry::create_endpoint().await?;
        let mode = settings.connection_mode.clone();
        let config = singbox::build_config(
            &outbound,
            &ConfigOptions {
                mode: mode.clone(),
                local_port: settings.local_port,
                split_tunnel: Some(split),
                tun_stack: settings.tun_stack.clone(),
                tun_mtu: settings.tun_mtu,
                tun_ipv6: settings.tun_ipv6,
                service_mode: false,
                default_interface: None,
            },
        );
        let mut config = config;
        config["experimental"] = json!({
            "clash_api": telemetry::api_config(&endpoint),
        });

        let exe = paths::engine(app, "sing-box/sing-box.exe");
        if !exe.exists() {
            return Err("The bundled sing-box engine is missing.".into());
        }
        let config_file = std::env::temp_dir().join(format!("latch-{}.json", Uuid::new_v4()));
        std::fs::write(
            &config_file,
            serde_json::to_vec(&config).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let check = Command::new(&exe)
            .args(["check", "-c"])
            .arg(&config_file)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !check.status.success() {
            let detail = String::from_utf8_lossy(&check.stderr);
            let _ = std::fs::remove_file(&config_file);
            return Err(format!(
                "The generated configuration was rejected: {}",
                detail.trim()
            ));
        }

        let mut command = Command::new(&exe);
        command
            .args(["run", "-c"])
            .arg(&config_file)
            .current_dir(exe.parent().unwrap_or_else(|| std::path::Path::new(".")))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(|e| e.to_string())?;

        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(app.clone(), stdout);
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(app.clone(), stderr);
        }

        self.child = Some(child);
        self.config_file = Some(config_file);
        self.telemetry = Some(endpoint.clone());

        wait_for_port(settings.local_port, 150).await?;
        let _ = app.emit(
            "vpn:log",
            json!({"time": now_ms(), "line": "Checking an HTTPS request through the selected server…"}),
        );
        probe::probe_proxy(settings.local_port, &settings.test_url)
            .await
            .map_err(|error| format!("Server did not pass the HTTPS connection check: {error}"))?;
        let _ = app.emit(
            "vpn:log",
            json!({"time": now_ms(), "line": "HTTPS connection check passed."}),
        );

        if mode == "proxy" {
            proxy::set_system_proxy(&format!("127.0.0.1:{}", settings.local_port))?;
            self.owns_proxy = true;
        } else if mode == "tun" {
            probe::probe_direct(&settings.test_url)
                .await
                .map_err(|error| format!("Full TUN could not carry HTTPS traffic: {error}"))?;
        }

        self.start_stats(
            app.clone(),
            endpoint,
            settings.local_port,
            mode.clone(),
            settings.test_url.clone(),
        );

        Ok(ActiveInfo {
            profile_id: profile.meta.id.clone(),
            protocol: profile.meta.protocol.clone(),
            name: profile.meta.name.clone(),
            connected_at: now_ms(),
            mode,
            service: false,
        })
    }

    fn start_stats(
        &mut self,
        app: AppHandle,
        endpoint: Endpoint,
        local_port: u16,
        mode: String,
        test_url: String,
    ) {
        if let Some(task) = self.stats_task.take() {
            task.abort();
        }
        let started = Instant::now();
        let app_stats = app.clone();
        self.stats_task = Some(tokio::spawn(async move {
            let mut previous = (0u64, 0u64);
            let mut previous_at = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let now = Instant::now();
                match telemetry::read_totals(&endpoint).await {
                    Ok((rx, tx)) => {
                        let elapsed = now.duration_since(previous_at).as_secs_f64().max(0.001);
                        let rx_rate = rx.saturating_sub(previous.0) as f64 / elapsed;
                        let tx_rate = tx.saturating_sub(previous.1) as f64 / elapsed;
                        previous = (rx, tx);
                        previous_at = now;
                        let _ = app_stats.emit(
                            "vpn:stats",
                            json!({
                                "rx": rx,
                                "tx": tx,
                                "rxRate": rx_rate,
                                "txRate": tx_rate,
                                "uptime": started.elapsed().as_millis() as u64,
                            }),
                        );
                    }
                    Err(_) => {
                        let _ = app_stats.emit(
                            "vpn:stats",
                            json!({
                                "rx": Value::Null,
                                "tx": Value::Null,
                                "uptime": started.elapsed().as_millis() as u64,
                            }),
                        );
                    }
                }
            }
        }));

        if let Some(task) = self.latency_task.take() {
            task.abort();
        }
        let app_latency = app;
        self.latency_task = Some(tokio::spawn(async move {
            loop {
                let result = if mode == "tun" || mode == "native" {
                    probe::probe_direct(&test_url).await
                } else {
                    probe::probe_proxy(local_port, &test_url).await
                };
                let payload = match result {
                    Ok(timing) => json!({
                        "milliseconds": timing.request_ms,
                        "totalMilliseconds": timing.total_ms,
                        "checkedAt": now_ms(),
                    }),
                    Err(error) => json!({
                        "milliseconds": Value::Null,
                        "error": error,
                        "checkedAt": now_ms(),
                    }),
                };
                let _ = app_latency.emit("vpn:latency", payload);
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }));
    }

    pub async fn disconnect(&mut self, app: &AppHandle) -> Result<(), String> {
        if self.state == "disconnected" && self.child.is_none() {
            return Ok(());
        }
        self.set_state(app, "disconnecting", None);
        self.cleanup(app).await;
        self.active = None;
        self.set_state(app, "disconnected", None);
        let _ = app.emit(
            "vpn:log",
            json!({"time": now_ms(), "line": "Disconnected."}),
        );
        Ok(())
    }

    async fn cleanup(&mut self, app: &AppHandle) {
        if let Some(task) = self.stats_task.take() {
            task.abort();
        }
        if let Some(task) = self.latency_task.take() {
            task.abort();
        }
        if let Some(mut backend) = self.wireguard.take() {
            backend.disconnect(app).await;
        }
        if let Some(mut backend) = self.openvpn.take() {
            backend.disconnect(app).await;
        }
        if self.owns_proxy {
            let _ = proxy::clear_system_proxy(Some(std::process::id()));
            self.owns_proxy = false;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        if let Some(config) = self.config_file.take() {
            let _ = std::fs::remove_file(config);
        }
        self.telemetry = None;
    }

    pub async fn measure_latency(&self, settings: &Settings) -> Result<Value, String> {
        let Some(active) = &self.active else {
            return Ok(Value::Null);
        };
        let result = if active.mode == "tun" || active.mode == "native" {
            probe::probe_direct(&settings.test_url).await
        } else {
            probe::probe_proxy(settings.local_port, &settings.test_url).await
        };
        match result {
            Ok(timing) => Ok(json!({
                "milliseconds": timing.request_ms,
                "totalMilliseconds": timing.total_ms,
                "checkedAt": now_ms(),
            })),
            Err(error) => Ok(json!({
                "milliseconds": Value::Null,
                "error": error,
                "checkedAt": now_ms(),
            })),
        }
    }
}

fn spawn_log_reader<R>(app: AppHandle, reader: R)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let _ = app.emit(
                "vpn:log",
                json!({"time": now_ms(), "line": line.chars().take(1500).collect::<String>()}),
            );
        }
    });
}

async fn wait_for_port(port: u16, attempts: usize) -> Result<(), String> {
    for _ in 0..attempts {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("The connection engine did not open its local proxy port.".into())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
