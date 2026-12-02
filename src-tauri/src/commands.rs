use crate::autostart;
use crate::models::PROTOCOLS;
use crate::parser;
use crate::paths;
use crate::service;
use crate::state::AppState;
use crate::store::ProfileInput as StoreProfileInput;
use crate::subscriptions;
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Emitter, State};

#[tauri::command]
pub async fn app_status(app: AppHandle, state: State<'_, AppState>) -> Result<Value, String> {
    let sing_box = paths::engine(&app, "sing-box/sing-box.exe").exists();
    let wireguard =
        paths::engine(&app, "wireguard.exe").exists() && paths::engine(&app, "wg.exe").exists();
    let openvpn = paths::engine(&app, "openvpn/openvpn.exe").exists();
    let mut backends = Map::new();
    for protocol in PROTOCOLS {
        let available = match *protocol {
            "wireguard" => wireguard,
            "openvpn" => openvpn,
            "ikev2" => false,
            "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http" | "hysteria"
            | "tuic" => sing_box,
            _ => false,
        };
        backends.insert((*protocol).to_string(), Value::Bool(available));
    }
    let service = service::status().await.unwrap_or(service::ServiceStatus {
        installed: false,
        running: false,
        state: None,
    });
    let _ = state;
    Ok(json!({
        "elevated": is_elevated(),
        "platform": if cfg!(windows) { "win32" } else { std::env::consts::OS },
        "backends": backends,
        "protocols": PROTOCOLS,
        "version": env!("CARGO_PKG_VERSION"),
        "service": service,
    }))
}

#[tauri::command]
pub fn win_minimize(window: tauri::WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn win_maximize(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.is_maximized().map_err(|e| e.to_string())? {
        window.unmaximize().map_err(|e| e.to_string())
    } else {
        window.maximize().map_err(|e| e.to_string())
    }
}

#[tauri::command]
pub fn win_close(window: tauri::WebviewWindow) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn win_set_opacity(window: tauri::WebviewWindow, value: f64) -> Result<(), String> {
    crate::window_ext::set_opacity(&window, value)
}

#[tauri::command]
pub fn app_relaunch_elevated(app: AppHandle) -> Result<Value, String> {
    if !cfg!(windows) {
        return Ok(
            json!({"ok": false, "reason": "Automatic elevation is only available on Windows."}),
        );
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let script = format!(
        "Start-Process -FilePath {} -Verb RunAs -WindowStyle Hidden",
        quote(&exe.to_string_lossy())
    );
    let mut command = std::process::Command::new("powershell");
    command.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .spawn()
        .map_err(|_| "Administrator restart was cancelled or failed.".to_string())?;
    app.exit(0);
    Ok(json!({"ok": true}))
}

#[tauri::command]
pub fn profiles_list(state: State<'_, AppState>) -> Result<Value, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.list_profiles()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn profiles_get(state: State<'_, AppState>, id: String) -> Result<Value, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.get_profile(&id)?).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn profiles_add_text(
    state: State<'_, AppState>,
    name: String,
    text: String,
) -> Result<Value, String> {
    let parsed = parser::parse(&text, "profile.conf")?;
    let meta = serde_json::json!({
        "address": parsed.address,
        "dns": parsed.dns,
        "transport": parsed.transport,
        "cipher": parsed.cipher,
    });
    let profile = StoreProfileInput {
        name: if name.trim().is_empty() {
            parsed
                .name
                .clone()
                .unwrap_or_else(|| format!("{}-profile", parsed.protocol))
        } else {
            name.trim().to_string()
        },
        protocol: parsed.protocol,
        server: parsed.server,
        endpoint: parsed.endpoint,
        meta,
        raw: text,
    };
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.add_profile(profile)?).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn profiles_add_uri(
    state: State<'_, AppState>,
    uri: String,
    name: Option<String>,
) -> Result<Value, String> {
    let parsed = parser::parse_uri(uri.trim())?;
    let profile = StoreProfileInput {
        name: name
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| parsed.name.clone().unwrap_or_else(|| parsed.server.clone())),
        protocol: parsed.protocol,
        server: parsed.server,
        endpoint: parsed.endpoint,
        meta: Value::Object(Map::new()),
        raw: uri.trim().to_string(),
    };
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.add_profile(profile)?).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn profiles_remove(state: State<'_, AppState>, id: String) -> Result<Value, String> {
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    store.remove_profile(&id)?;
    serde_json::to_value(store.list_profiles()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn profiles_update(
    state: State<'_, AppState>,
    id: String,
    name: String,
    raw: String,
) -> Result<Value, String> {
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.update_profile(&id, &name, &raw)?).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn profiles_copy(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let profile = store.get_profile(&id)?;
    let raw = profile
        .raw
        .ok_or_else(|| "Profile configuration is missing.".to_string())?;
    arboard::Clipboard::new()
        .map_err(|e| e.to_string())?
        .set_text(raw)
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
pub fn profiles_duplicate(state: State<'_, AppState>, id: String) -> Result<Value, String> {
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    let profile = store.get_profile(&id)?;
    let raw = profile
        .raw
        .ok_or_else(|| "Profile configuration is missing.".to_string())?;
    let input = StoreProfileInput {
        name: format!("{} (copy)", profile.meta.name),
        protocol: profile.meta.protocol,
        server: profile.meta.server,
        endpoint: profile.meta.endpoint,
        meta: profile.meta.meta,
        raw,
    };
    serde_json::to_value(store.add_profile(input)?).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn profiles_import(app: AppHandle, state: State<'_, AppState>) -> Result<Value, String> {
    let files = rfd::FileDialog::new()
        .set_title("Import VPN configuration")
        .add_filter(
            "VPN configs",
            &["conf", "ovpn", "wg", "sswan", "mobileconfig"],
        )
        .add_filter("All files", &["*"])
        .pick_files()
        .unwrap_or_default();
    if files.is_empty() {
        return Ok(json!({"imported": []}));
    }
    let mut imported = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).map_err(|e| e.to_string())?;
        let parsed = parser::parse(
            &text,
            file.file_name().and_then(|v| v.to_str()).unwrap_or(""),
        )?;
        let name = file
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or(&parsed.protocol)
            .to_string();
        let input = StoreProfileInput {
            name,
            protocol: parsed.protocol,
            server: parsed.server,
            endpoint: parsed.endpoint,
            meta: serde_json::json!({
                "address": parsed.address,
                "dns": parsed.dns,
                "transport": parsed.transport,
                "cipher": parsed.cipher,
            }),
            raw: text,
        };
        let mut store = state.store.lock().map_err(|e| e.to_string())?;
        imported.push(store.add_profile(input)?);
    }
    let _ = app.emit("profiles:changed", json!({}));
    Ok(json!({"imported": imported}))
}

#[tauri::command]
pub fn profiles_export(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let profile = store.get_profile(&id)?;
    let raw = profile
        .raw
        .ok_or_else(|| "Profile configuration is missing.".to_string())?;
    let extension = match profile.meta.protocol.as_str() {
        "openvpn" => "ovpn",
        "wireguard" => "conf",
        _ => "txt",
    };
    let filename = sanitize_filename(&profile.meta.name).unwrap_or_else(|| "profile".into());
    let destination = rfd::FileDialog::new()
        .set_title("Export profile")
        .set_file_name(format!("{}.{}", filename, extension))
        .add_filter("Profile configuration", &[extension])
        .add_filter("All files", &["*"])
        .save_file();
    let Some(destination) = destination else {
        return Ok(false);
    };
    fs::write(destination, raw).map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
pub fn profiles_folder(state: State<'_, AppState>) -> Result<(), String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    open_path(&store.profiles_dir)
}

#[tauri::command]
pub fn subscriptions_list(state: State<'_, AppState>) -> Result<Value, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.list_subscriptions()).map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "camelCase")]
pub async fn subscriptions_add(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    url: String,
    interval_hours: u32,
) -> Result<Value, String> {
    let (id, list) = {
        let mut store = state.store.lock().map_err(|e| e.to_string())?;
        let id = store.add_subscription(&name, &url, interval_hours)?;
        (id, store.list_subscriptions())
    };
    let _ = refresh_subscription(&app, state.inner(), &id).await;
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let _ = list;
    serde_json::to_value(store.list_subscriptions()).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn subscriptions_update(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    refresh_subscription(&app, state.inner(), &id).await
}

#[tauri::command]
pub fn subscriptions_remove(state: State<'_, AppState>, id: String) -> Result<Value, String> {
    let active_id = state.manager.try_lock().ok().and_then(|manager| {
        manager
            .active
            .as_ref()
            .map(|active| active.profile_id.clone())
    });
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.remove_subscription(&id, active_id.as_deref())?)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn subscriptions_interval(
    state: State<'_, AppState>,
    id: String,
    hours: u32,
) -> Result<Value, String> {
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.subscription_interval(&id, hours)?).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn settings_get(state: State<'_, AppState>) -> Result<Value, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.settings()).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn settings_update(state: State<'_, AppState>, patch: Value) -> Result<Value, String> {
    let service_patch = patch.get("serviceMode").is_some()
        || patch.get("serviceAutoStart").is_some()
        || patch.get("autoReconnect").is_some();
    let auto_start = patch.get("autoStart").and_then(Value::as_bool);
    let settings = {
        let mut store = state.store.lock().map_err(|e| e.to_string())?;
        store.update_settings(patch)?
    };
    if let Some(enabled) = auto_start {
        autostart::set_enabled(enabled)?;
    }
    if service_patch
        && service::status()
            .await
            .map(|status| status.installed)
            .unwrap_or(false)
    {
        if !is_elevated() {
            return Err("Restart Latch as administrator to change service settings.".into());
        }
        service::configure(&settings).await?;
    }
    serde_json::to_value(settings).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn split_get(state: State<'_, AppState>) -> Result<Value, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.split_tunnel()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn split_update(state: State<'_, AppState>, patch: Value) -> Result<Value, String> {
    let mut store = state.store.lock().map_err(|e| e.to_string())?;
    serde_json::to_value(store.update_split_tunnel(patch)?).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn split_pick_app() -> Result<Value, String> {
    let file = rfd::FileDialog::new()
        .set_title("Select an application to exclude/include")
        .add_filter("Executables", &["exe"])
        .pick_file();
    Ok(match file {
        Some(path) => json!({
            "path": path.to_string_lossy(),
            "name": path.file_name().and_then(|v| v.to_str()).unwrap_or("application"),
        }),
        None => Value::Null,
    })
}

#[tauri::command]
pub async fn service_status() -> Result<service::ServiceStatus, String> {
    service::status().await
}

#[tauri::command]
pub async fn service_action(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
) -> Result<service::ServiceStatus, String> {
    if !is_elevated() {
        return Err("Restart Latch as administrator to manage the Windows service.".into());
    }
    match action.as_str() {
        "install" => {
            let connected = {
                let manager = state.manager.lock().await;
                manager.active.is_some()
            };
            if connected {
                return Err("Disconnect before installing the service.".into());
            }
            service::install(&app).await
        }
        "uninstall" => {
            disconnect_service_connection(&app, &state).await;
            let result = service::uninstall(false).await?;
            if let Ok(mut store) = state.store.lock() {
                let _ = store.update_settings(json!({
                    "serviceMode": false,
                    "serviceAutoStart": false,
                }));
            }
            Ok(result)
        }
        "stop" => {
            disconnect_service_connection(&app, &state).await;
            service::stop().await?;
            service::status().await
        }
        _ => Err("Unknown service action.".into()),
    }
}

/// Stop and forget a service-backed connection before the service itself is
/// stopped or removed, so the UI does not keep showing a dead connection.
async fn disconnect_service_connection(app: &AppHandle, state: &AppState) {
    let mut manager = state.manager.lock().await;
    if manager
        .active
        .as_ref()
        .is_some_and(|active| active.service)
    {
        let _ = manager.disconnect(app).await;
    }
}

#[tauri::command]
pub async fn vpn_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    let (profile, settings, split) = {
        let store = state.store.lock().map_err(|e| e.to_string())?;
        (
            store.get_profile(&id)?,
            store.settings(),
            store.split_tunnel(),
        )
    };
    let info = {
        let mut manager = state.manager.lock().await;
        manager.connect(&app, &profile, settings, split).await?
    };
    if let Ok(mut store) = state.store.lock() {
        let _ = store.update_settings(json!({"lastProfileId": id}));
    }
    Ok(info)
}

#[tauri::command]
pub async fn vpn_disconnect(app: AppHandle, state: State<'_, AppState>) -> Result<Value, String> {
    let mut manager = state.manager.lock().await;
    manager.disconnect(&app).await?;
    Ok(Value::Null)
}

#[tauri::command]
pub async fn vpn_current(state: State<'_, AppState>) -> Result<Value, String> {
    let manager = state.manager.lock().await;
    serde_json::to_value(manager.payload()).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn vpn_latency(state: State<'_, AppState>) -> Result<Value, String> {
    let settings = {
        let store = state.store.lock().map_err(|e| e.to_string())?;
        store.settings()
    };
    let manager = state.manager.lock().await;
    manager.measure_latency(&settings).await
}

pub(crate) async fn refresh_subscription(
    app: &AppHandle,
    state: &AppState,
    id: &str,
) -> Result<Value, String> {
    let subscription = {
        let store = state.store.lock().map_err(|e| e.to_string())?;
        store
            .get_subscription(id)
            .ok_or_else(|| "Subscription not found.".to_string())?
    };
    match subscriptions::download(&subscription.url).await {
        Ok(feed) => {
            let active_id = {
                let manager = state.manager.lock().await;
                manager
                    .active
                    .as_ref()
                    .map(|active| active.profile_id.clone())
            };
            let view = {
                let mut store = state.store.lock().map_err(|e| e.to_string())?;
                store.sync_subscription(
                    id,
                    feed.entries,
                    feed.skipped,
                    feed.user_info,
                    active_id.as_deref(),
                )?
            };
            let _ = app.emit("subscriptions:changed", json!({}));
            serde_json::to_value(view).map_err(|e| e.to_string())
        }
        Err(error) => {
            if let Ok(mut store) = state.store.lock() {
                store.subscription_failed(id, &error);
            }
            let _ = app.emit("subscriptions:changed", json!({}));
            Err(error)
        }
    }
}

fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let mut command = std::process::Command::new("powershell");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
        ]);
        command.creation_flags(CREATE_NO_WINDOW);
        let output = command.output();
        return output
            .map(|output| String::from_utf8_lossy(&output.stdout).trim() == "True")
            .unwrap_or(false);
    }
    #[cfg(not(windows))]
    true
}

fn sanitize_filename(value: &str) -> Option<String> {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim_end_matches(['.', ' ']).trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.chars().take(120).collect())
    }
}

#[allow(dead_code)]
fn path_from_value(value: &Value) -> Option<PathBuf> {
    value.as_str().map(PathBuf::from)
}

#[allow(dead_code)]
fn ensure_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn open_path(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}
