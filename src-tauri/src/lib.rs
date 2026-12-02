mod autostart;
mod certificate;
mod commands;
mod manager;
mod models;
mod openvpn;
mod parser;
mod paths;
mod probe;
mod proxy;
mod routing;
mod service;
mod singbox;
mod split;
mod state;
mod store;
mod subscriptions;
mod telemetry;
mod window_ext;
mod wireguard;

use state::AppState;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .setup(|app| {
            let store = store::Store::new(paths::data_dir()).map_err(|error| {
                Box::new(std::io::Error::other(error)) as Box<dyn std::error::Error>
            })?;
            let settings = store.settings();
            let start_minimized = settings.start_minimized;
            let opacity = settings.opacity as f64 / 100.0;
            if settings.auto_start {
                // Refresh the sign-in entry so it follows the executable
                // when a portable build is moved, like the legacy client.
                let _ = autostart::set_enabled(true);
            }
            app.manage(AppState::new(store));

            let _ = proxy::clear_system_proxy(None);
            build_tray(app)?;

            if let Some(window) = app.get_webview_window("main") {
                let _ = window_ext::set_opacity(&window, opacity);
                if !start_minimized {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            start_restore_service(app.handle().clone());
            start_auto_connect(app.handle().clone());
            start_subscription_refresh(app.handle().clone());

            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let close_to_tray = app
                    .try_state::<AppState>()
                    .and_then(|state| {
                        state
                            .store
                            .lock()
                            .ok()
                            .map(|store| store.settings().close_to_tray)
                    })
                    .unwrap_or(true);
                if close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    api.prevent_close();
                    quit_app(app);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_status,
            commands::win_minimize,
            commands::win_maximize,
            commands::win_close,
            commands::win_set_opacity,
            commands::app_relaunch_elevated,
            commands::profiles_list,
            commands::profiles_get,
            commands::profiles_add_text,
            commands::profiles_add_uri,
            commands::profiles_remove,
            commands::profiles_update,
            commands::profiles_copy,
            commands::profiles_duplicate,
            commands::profiles_import,
            commands::profiles_export,
            commands::profiles_folder,
            commands::subscriptions_list,
            commands::subscriptions_add,
            commands::subscriptions_update,
            commands::subscriptions_remove,
            commands::subscriptions_interval,
            commands::settings_get,
            commands::settings_update,
            commands::split_get,
            commands::split_update,
            commands::split_pick_app,
            commands::service_status,
            commands::service_action,
            commands::vpn_connect,
            commands::vpn_disconnect,
            commands::vpn_current,
            commands::vpn_latency,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Latch");
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show Latch", true, None::<&str>)?;
    let disconnect = MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[
            &show,
            &disconnect,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )?;

    let icon = app
        .default_window_icon()
        .cloned()
        .ok_or_else(|| tauri::Error::AssetNotFound("default window icon".into()))?;

    TrayIconBuilder::new()
        .icon(icon)
        .tooltip("Latch — disconnected")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main(app),
            "disconnect" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = handle.state::<AppState>();
                    let mut manager = state.manager.lock().await;
                    let _ = manager.disconnect(&handle).await;
                });
            }
            "quit" => quit_app(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if matches!(event, TrayIconEvent::DoubleClick { .. }) {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

fn show_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn start_restore_service(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let settings = {
            let Ok(store) = state.store.lock() else {
                return;
            };
            store.settings()
        };
        let mut manager = state.manager.lock().await;
        if manager.state == "disconnected" {
            let _ = manager.restore_service(&app, settings).await;
        }
    });
}

fn start_subscription_refresh(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let state = app.state::<AppState>();
            let due = {
                let Ok(store) = state.store.lock() else {
                    continue;
                };
                store.due_subscriptions(now_ms())
            };
            for subscription in due {
                let _ = commands::refresh_subscription(&app, state.inner(), &subscription.id).await;
            }
        }
    });
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn start_auto_connect(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let state = app.state::<AppState>();
        let (settings, profile, split) = {
            let Ok(store) = state.store.lock() else {
                return;
            };
            let settings = store.settings();
            if !settings.auto_connect || settings.startup_profile_id.is_empty() {
                return;
            }
            let profile = store.get_profile(&settings.startup_profile_id).ok();
            let split = store.split_tunnel();
            (settings, profile, split)
        };
        let Some(profile) = profile else {
            return;
        };
        let mut manager = state.manager.lock().await;
        if manager.state == "disconnected" {
            let _ = manager.connect(&app, &profile, settings, split).await;
        }
    });
}

fn quit_app(app: &tauri::AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        {
            let state = handle.state::<AppState>();
            let keep_service = state
                .store
                .lock()
                .ok()
                .map(|store| store.settings().keep_service_running)
                .unwrap_or(false);
            let mut manager = state.manager.lock().await;
            let service_connection = manager
                .active
                .as_ref()
                .is_some_and(|active| active.service);
            // "Keep service running after Quit": a service connection stays
            // up, the same way the legacy client hands it off on exit.
            if !(service_connection && keep_service) {
                let _ = manager.disconnect(&handle).await;
            }
        }
        handle.exit(0);
    });
}
