use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("latch")
        .join("latch")
}

pub fn bin_dir(app: &tauri::AppHandle) -> PathBuf {
    use tauri::Manager;

    if let Ok(resource) = app.path().resource_dir() {
        let bundled = resource.join("bin");
        if bundled.exists() {
            return bundled;
        }
    }

    // Development fallback: <repo>/bin next to src-tauri.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.join("bin"))
        .unwrap_or_else(|| PathBuf::from("bin"))
}

pub fn engine(app: &tauri::AppHandle, relative: &str) -> PathBuf {
    bin_dir(app).join(relative)
}
