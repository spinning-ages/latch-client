use crate::manager::VpnManager;
use crate::store::Store;
use std::sync::Mutex;

pub struct AppState {
    pub store: Mutex<Store>,
    pub manager: tokio::sync::Mutex<VpnManager>,
}

impl AppState {
    pub fn new(store: Store) -> Self {
        Self {
            store: Mutex::new(store),
            manager: tokio::sync::Mutex::new(VpnManager::default()),
        }
    }
}
