use std::path::Path;

#[cfg(windows)]
mod registry {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

    const PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "Latch";

    pub fn set(command: &str) -> Result<(), String> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(PATH, KEY_READ | KEY_WRITE)
            .map_err(|e| e.to_string())?
            .set_value(VALUE, &command)
            .map_err(|e| e.to_string())
    }

    pub fn remove() -> Result<(), String> {
        let key = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(PATH, KEY_READ | KEY_WRITE)
            .map_err(|e| e.to_string())?;
        match key.delete_value(VALUE) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }
}

#[cfg(windows)]
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    if !enabled {
        return registry::remove();
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let command = format!("\"{}\" --startup", exe.display());
    registry::set(&command)
}

#[cfg(not(windows))]
pub fn set_enabled(_enabled: bool) -> Result<(), String> {
    Ok(())
}

#[allow(dead_code)]
pub fn command_for(path: &Path) -> String {
    format!("\"{}\" --startup", path.display())
}
