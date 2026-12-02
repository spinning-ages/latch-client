use crate::models::Settings;
use crate::paths;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tauri::AppHandle;
use tokio::process::Command;

const ID: &str = "LatchTunnel";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub installed: bool,
    pub running: bool,
    pub state: Option<u32>,
}

pub fn root() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Latch")
        .join("Service")
}

fn wrapper() -> PathBuf {
    root().join("LatchService.exe")
}

fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

async fn run(
    program: impl AsRef<std::ffi::OsStr>,
    args: &[&str],
) -> Result<std::process::Output, String> {
    command(program)
        .args(args)
        .output()
        .await
        .map_err(|e| e.to_string())
}

pub fn xml() -> String {
    format!(
        r#"<service>
<id>{ID}</id><name>Latch Tunnel</name><description>Optional Latch full TUN network service.</description>
<executable>%BASE%\sing-box.exe</executable><arguments>run -c &quot;%BASE%\config.json&quot;</arguments>
<workingdirectory>%BASE%</workingdirectory><startmode>Manual</startmode><stoptimeout>15sec</stoptimeout>
<depend>Tcpip</depend><depend>Dnscache</depend>
<log mode="roll-by-size"><sizeThreshold>2048</sizeThreshold><keepFiles>2</keepFiles></log>
</service>"#
    )
}

pub async fn status() -> Result<ServiceStatus, String> {
    let output = run("sc.exe", &["query", ID]).await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        if stdout.contains("1060") || String::from_utf8_lossy(&output.stderr).contains("1060") {
            return Ok(ServiceStatus {
                installed: false,
                running: false,
                state: None,
            });
        }
        return Err(stdout.trim().to_string());
    }
    let state = parse_state(&stdout);
    Ok(ServiceStatus {
        installed: true,
        running: state == Some(4),
        state,
    })
}

/// sc.exe localizes the STATE label on non-English Windows ("СОСТОЯНИЕ",
/// "STATUS", "ÉTAT"…), while the numeric state and the state tokens stay
/// English. Fall back to the tokens the same way the legacy client does.
fn parse_state(stdout: &str) -> Option<u32> {
    const TOKENS: [&str; 7] = [
        "STOPPED",
        "START_PENDING",
        "STOP_PENDING",
        "RUNNING",
        "CONTINUE_PENDING",
        "PAUSE_PENDING",
        "PAUSED",
    ];
    for line in stdout.lines() {
        let Some(value) = line.split(':').nth(1) else {
            continue;
        };
        let mut parts = value.trim().split_whitespace();
        let Some(number) = parts.next().and_then(|part| part.parse::<u32>().ok()) else {
            continue;
        };
        if line.contains("STATE") {
            return Some(number);
        }
        if parts.next().is_some_and(|token| TOKENS.contains(&token)) {
            return Some(number);
        }
    }
    None
}

pub async fn install(app: &AppHandle) -> Result<ServiceStatus, String> {
    let current = status().await?;
    if current.running {
        return Err("Stop the Latch service before reinstalling it.".into());
    }
    let root = root();
    let parent = root
        .parent()
        .ok_or_else(|| "Service directory has no parent.".to_string())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    if fs::symlink_metadata(parent)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("Service directory must not be a link.".into());
    }
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    if fs::symlink_metadata(&root)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("Service directory must not be a link.".into());
    }

    let root_text = root.to_string_lossy().to_string();
    let _ = run("icacls.exe", &[root_text.as_str(), "/reset"]).await;
    let _ = run(
        "icacls.exe",
        &[
            root_text.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
    )
    .await;

    let bin = paths::bin_dir(app);
    for name in ["sing-box.exe", "wintun.dll", "libcronet.dll"] {
        let source = bin.join("sing-box").join(name);
        if source.exists() {
            fs::copy(&source, root.join(name)).map_err(|e| e.to_string())?;
        } else if name != "libcronet.dll" {
            return Err(format!("Missing bundled service file: {name}"));
        }
    }
    let wrapper_source = bin.join("winsw").join("LatchService.exe");
    if !wrapper_source.exists() {
        return Err("Missing bundled WinSW service wrapper.".into());
    }
    fs::copy(&wrapper_source, wrapper()).map_err(|e| e.to_string())?;
    fs::write(root.join("LatchService.xml"), xml()).map_err(|e| e.to_string())?;

    if !current.installed {
        let output = command(&wrapper())
            .arg("install")
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Service installation failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    status().await
}

pub async fn configure(settings: &Settings) -> Result<(), String> {
    let current = status().await?;
    if !current.installed {
        return Err("Install the Windows service first.".into());
    }
    if settings.service_auto_start && !root().join("config.json").exists() {
        return Err(
            "Connect successfully in service mode once before enabling service autostart.".into(),
        );
    }
    let start = if settings.service_auto_start {
        "delayed-auto"
    } else {
        "demand"
    };
    let output = run("sc.exe", &["config", ID, "start=", start]).await?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    let actions = if settings.auto_reconnect {
        "restart/10000/restart/30000/restart/60000"
    } else {
        ""
    };
    let output = run(
        "sc.exe",
        &["failure", ID, "reset=", "3600", "actions=", actions],
    )
    .await?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(())
}

pub async fn start(
    _app: &AppHandle,
    config: Value,
    meta: Value,
    settings: &Settings,
) -> Result<(), String> {
    let current = status().await?;
    if !current.installed {
        return Err("Install the Windows service in Settings first.".into());
    }
    if current.running {
        return Err("Latch service is already running.".into());
    }

    let mut config = config;
    config["log"] = json!({"level": "warn", "timestamp": true});
    let root = root();
    fs::write(
        root.join("config.json"),
        serde_json::to_vec(&config).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let check = command(root.join("sing-box.exe"))
        .args(["check", "-c"])
        .arg(root.join("config.json"))
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !check.status.success() {
        return Err(format!(
            "The service configuration was rejected: {}",
            String::from_utf8_lossy(&check.stderr).trim()
        ));
    }

    let mut start_settings = settings.clone();
    start_settings.service_auto_start = false;
    configure(&start_settings).await?;

    fs::write(
        root.join("session.json"),
        serde_json::to_vec(&json!({
            "name": meta.get("name"),
            "protocol": meta.get("protocol"),
            "profileId": meta.get("profileId"),
            "telemetry": meta.get("telemetry"),
            "connectedAt": now_ms(),
            "mode": "tun",
            "service": true,
        }))
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let output = command(wrapper())
        .arg("start")
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "Windows service failed to start: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    if !wait_for_port(settings.local_port, Duration::from_secs(15)).await {
        let detail = read_startup_error();
        let _ = stop().await;
        return Err(if detail.is_empty() {
            format!(
                "Windows service failed to start. Check the logs in {}.",
                root.display()
            )
        } else {
            format!("Windows service could not start: {detail}")
        });
    }
    if !status().await?.running {
        let _ = stop().await;
        return Err("Windows service failed to start.".into());
    }
    Ok(())
}

pub async fn stop() -> Result<(), String> {
    if status().await?.running {
        let output = command(wrapper())
            .arg("stop")
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Windows service failed to stop: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    Ok(())
}

pub async fn uninstall(remove_files: bool) -> Result<ServiceStatus, String> {
    let _ = stop().await;
    if status().await?.installed {
        let output = command(wrapper())
            .arg("uninstall")
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "Service uninstall failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    let root = root();
    for name in ["config.json", "session.json"] {
        let _ = fs::remove_file(root.join(name));
    }
    if remove_files && root.exists() {
        if fs::symlink_metadata(&root)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err("Service directory must not be a link.".into());
        }
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let _ = fs::remove_file(path);
                }
            }
        }
        let _ = fs::remove_dir(&root);
    }
    status().await
}

pub fn session() -> Option<Value> {
    let text = fs::read_to_string(root().join("session.json")).ok()?;
    serde_json::from_str(&text).ok()
}

fn read_startup_error() -> String {
    let root = root();
    let Ok(entries) = fs::read_dir(&root) else {
        return String::new();
    };
    let mut errors = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        if !(name.ends_with(".err.log") || name.ends_with(".out.log")) {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let start = bytes.len().saturating_sub(16384);
        let text = String::from_utf8_lossy(&bytes[start..]);
        for line in text.lines() {
            if line.contains("FATAL") || line.contains("ERROR") || line.contains("panic") {
                errors.push(line.to_string());
            }
        }
    }
    errors
        .into_iter()
        .rev()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(1200)
        .collect()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

async fn wait_for_port(port: u16, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_xml_is_manual_and_uses_sing_box() {
        let xml = xml();
        assert!(xml.contains("<id>LatchTunnel</id>"));
        assert!(xml.contains("<startmode>Manual</startmode>"));
        assert!(xml.contains("%BASE%\\sing-box.exe"));
        assert!(xml.contains("<keepFiles>2</keepFiles>"));
        assert!(!xml.contains("<interactive"));
    }
}
