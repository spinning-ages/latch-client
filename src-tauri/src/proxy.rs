use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot {
    server: Option<String>,
    enabled: Option<String>,
    applied_server: String,
    owner_pid: u32,
}

static SNAPSHOT: OnceLock<Mutex<Option<Snapshot>>> = OnceLock::new();

fn snapshot() -> &'static Mutex<Option<Snapshot>> {
    SNAPSHOT.get_or_init(|| Mutex::new(None))
}

fn recovery_file() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("latch-proxy-recovery.json")
}

#[cfg(windows)]
fn refresh_proxy() {
    use std::os::windows::process::CommandExt;
    const SCRIPT: &str = r#"$s=Add-Type -MemberDefinition '[DllImport("wininet.dll",SetLastError=true)]public static extern bool InternetSetOption(IntPtr h,int o,IntPtr b,int l);' -Name W -Namespace I -PassThru; $s::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0); $s::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)"#;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut command = std::process::Command::new("powershell");
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .creation_flags(CREATE_NO_WINDOW);
    let _ = command.status();
}

#[cfg(not(windows))]
fn refresh_proxy() {}

#[cfg(windows)]
mod registry {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

    const PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn key() -> Result<RegKey, String> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(PATH, KEY_READ | KEY_WRITE)
            .map_err(|e| e.to_string())
    }

    pub fn read_string(name: &str) -> Option<String> {
        key().ok()?.get_value::<String, _>(name).ok()
    }

    pub fn read_dword(name: &str) -> Option<u32> {
        key().ok()?.get_value::<u32, _>(name).ok()
    }

    pub fn write_string(name: &str, value: &str) -> Result<(), String> {
        key()?.set_value(name, &value).map_err(|e| e.to_string())
    }

    pub fn write_dword(name: &str, value: u32) -> Result<(), String> {
        key()?.set_value(name, &value).map_err(|e| e.to_string())
    }

    pub fn delete(name: &str) {
        if let Ok(key) = key() {
            let _ = key.delete_value(name);
        }
    }
}

pub fn set_system_proxy(server: &str) -> Result<(), String> {
    let mut guard = snapshot().lock().map_err(|e| e.to_string())?;
    if guard.is_none() {
        let snap = Snapshot {
            server: current_proxy_server(),
            enabled: current_proxy_enabled(),
            applied_server: server.to_string(),
            owner_pid: std::process::id(),
        };
        fs::write(
            recovery_file(),
            serde_json::to_vec(&snap).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        *guard = Some(snap);
    }
    write_proxy_server(server)?;
    write_proxy_enabled(1)?;
    refresh_proxy();
    Ok(())
}

pub fn clear_system_proxy(expected_owner: Option<u32>) -> Result<(), String> {
    let mut guard = snapshot().lock().map_err(|e| e.to_string())?;
    if guard.is_none() {
        if let Ok(bytes) = fs::read(recovery_file()) {
            if let Ok(snap) = serde_json::from_slice::<Snapshot>(&bytes) {
                *guard = Some(snap);
            }
        }
    }
    let Some(snap) = guard.clone() else {
        return Ok(());
    };
    if expected_owner.is_some() && Some(snap.owner_pid) != expected_owner {
        return Ok(());
    }
    let current = current_proxy_server();
    if current != Some(snap.applied_server.clone()) && current != snap.server.clone() {
        let _ = fs::remove_file(recovery_file());
        *guard = None;
        return Ok(());
    }
    match snap.server.as_deref() {
        Some(value) => write_proxy_server(value)?,
        None => delete_proxy_server(),
    }
    match snap.enabled.as_deref() {
        Some(value) => write_proxy_enabled(value.parse().unwrap_or(0))?,
        None => delete_proxy_enabled(),
    }
    refresh_proxy();
    let _ = fs::remove_file(recovery_file());
    *guard = None;
    Ok(())
}

#[cfg(windows)]
fn current_proxy_server() -> Option<String> {
    registry::read_string("ProxyServer")
}

#[cfg(windows)]
fn current_proxy_enabled() -> Option<String> {
    registry::read_string("ProxyEnable")
        .or_else(|| registry::read_dword("ProxyEnable").map(|value| value.to_string()))
}

#[cfg(not(windows))]
fn current_proxy_server() -> Option<String> {
    None
}

#[cfg(not(windows))]
fn current_proxy_enabled() -> Option<String> {
    None
}

#[cfg(windows)]
fn write_proxy_server(value: &str) -> Result<(), String> {
    registry::write_string("ProxyServer", value)
}

#[cfg(not(windows))]
fn write_proxy_server(_value: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn write_proxy_enabled(value: u32) -> Result<(), String> {
    registry::write_dword("ProxyEnable", value)
}

#[cfg(not(windows))]
fn write_proxy_enabled(_value: u32) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn delete_proxy_server() {
    registry::delete("ProxyServer");
}

#[cfg(not(windows))]
fn delete_proxy_server() {}

#[cfg(windows)]
fn delete_proxy_enabled() {
    registry::delete("ProxyEnable");
}

#[cfg(not(windows))]
fn delete_proxy_enabled() {}
