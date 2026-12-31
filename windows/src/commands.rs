use tauri::{AppHandle, Emitter, State};

use crate::AppState;
use crate::process_controller::ConnectionStatusResponse;
use crate::profile_store::{AppSettings, ServerProfile, SubscriptionFetcher};

/// Returns the current connection status and active profile info.
#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> Result<ConnectionStatusResponse, String> {
    Ok(state.process_controller.status_response(&state.profile_store))
}

/// Connects to a proxy profile. If `profile_id` is supplied, it is selected first.
#[tauri::command]
pub async fn connect(
    profile_id: Option<String>,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<(), String> {
    if let Some(id) = profile_id {
        state.profile_store.select_profile(&id).map_err(|e| e.to_string())?;
    }

    let profile = state
        .profile_store
        .active_profile()
        .ok_or_else(|| "No profile available to connect".to_string())?;
    let profile = state
        .profile_store
        .ensure_subscription_cached(&profile)
        .await
        .map_err(|e| format!("Не удалось загрузить подписку: {e:#}"))?;
    let settings = state.profile_store.settings();

    state
        .process_controller
        .start(&profile, &settings, Some(&app))
        .await
        .map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("profiles-updated", ());
    Ok(())
}

/// Disconnects the active proxy process and disables system proxy.
#[tauri::command]
pub async fn disconnect(state: State<'_, AppState>, app: AppHandle) -> Result<(), String> {
    state
        .process_controller
        .stop(Some(&app))
        .await
        .map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    Ok(())
}

/// Returns the list of all configured server profiles.
#[tauri::command]
pub async fn get_profiles(state: State<'_, AppState>) -> Result<Vec<ServerProfile>, String> {
    Ok(state.profile_store.profiles())
}

/// Parses and adds a new server profile from a link or subscription URL.
#[tauri::command]
pub async fn add_profile(
    link: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<ServerProfile, String> {
    let mut profile = ServerProfile::from_link(&link).map_err(|e| e.to_string())?;

    if profile.is_subscription() {
        match SubscriptionFetcher::fetch_subscription_with_meta(&profile.config_url).await {
            Ok((content, update_interval_hours)) => {
                profile.cached_toml = content;
                profile.update_interval_hours = update_interval_hours;
            },
            Err(e) => {
                tracing::warn!("Failed to fetch initial subscription content: {e}");
                state.process_controller.push_log(
                    format!("Failed to fetch initial subscription content: {e}"),
                    Some(&app),
                );
            },
        }
    }

    state
        .profile_store
        .add_profile(profile.clone())
        .map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("profiles-updated", ());
    Ok(profile)
}

/// Removes a server profile by its ID.
#[tauri::command]
pub async fn remove_profile(
    id: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<(), String> {
    state.profile_store.remove_profile(&id).map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("profiles-updated", ());
    Ok(())
}

/// Selects the active server profile by ID.
#[tauri::command]
pub async fn select_profile(
    id: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<(), String> {
    state.profile_store.select_profile(&id).map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("profiles-updated", ());
    Ok(())
}

/// Renames a server profile or subscription by ID.
#[tauri::command]
pub async fn rename_profile(
    id: String,
    name: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<ServerProfile, String> {
    let profile = state
        .profile_store
        .rename_profile(&id, &name)
        .map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("profiles-updated", ());
    Ok(profile)
}

/// Returns all log entries from the ring buffer.
#[tauri::command]
pub async fn get_logs(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.process_controller.logs())
}

/// Returns the current application settings.
#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    Ok(state.profile_store.settings())
}

/// Updates application settings and refreshes tray menu.
#[tauri::command]
pub async fn update_settings(
    settings: AppSettings,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<(), String> {
    state
        .profile_store
        .update_settings(settings)
        .map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("settings-updated", ());
    Ok(())
}

/// Fetches remote content for a subscription profile and updates cached configuration.
#[tauri::command]
pub async fn update_subscription(
    profile_id: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<usize, String> {
    let profile = SubscriptionFetcher::update_subscription(&state.profile_store, &profile_id)
        .await
        .map_err(|e| e.to_string())?;

    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("profiles-updated", ());
    Ok(profile.cached_toml.len())
}

/// Returns current application version and build metadata.
#[tauri::command]
pub async fn get_app_version() -> Result<crate::version::AppVersionInfo, String> {
    Ok(crate::version::AppVersion::current())
}

/// Returns the current update status and cached available release metadata.
#[tauri::command]
pub async fn get_update_state(
    state: State<'_, AppState>,
) -> Result<crate::updater::UpdateState, String> {
    Ok(state.update_manager.state())
}

/// Checks GitHub releases for available application updates according to current build channel.
#[tauri::command]
pub async fn check_for_updates(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<crate::updater::UpdateCheckResult, String> {
    state.update_manager.run_check(true, Some(&app), &state).await
}

/// Downloads, verifies, stages, and initiates installation of an application update.
///
/// Archive is downloaded and extracted while tunnel is active. Tunnel is disconnected
/// and marked for auto-reconnect immediately before launching the updater.
#[tauri::command]
pub async fn install_update(
    update: crate::updater::UpdateInfo,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !state.update_manager.begin_install() {
        return Err("Update installation is already in progress".to_string());
    }
    let _ = crate::tray::update_tray_menu(&app, &state);
    let _ = app.emit("update-state-changed", state.update_manager.state());

    let result = run_install_update(update, &app, &state).await;
    if result.is_err() {
        let st = state.update_manager.finish_install_failed();
        let _ = crate::tray::update_tray_menu(&app, &state);
        let _ = app.emit("update-state-changed", st);
    }
    result
}

pub(crate) struct UpdateTempGuard {
    zip_path: Option<std::path::PathBuf>,
    staging_dir: Option<std::path::PathBuf>,
}

impl UpdateTempGuard {
    pub(crate) fn new(zip_path: std::path::PathBuf, staging_dir: std::path::PathBuf) -> Self {
        Self {
            zip_path: Some(zip_path),
            staging_dir: Some(staging_dir),
        }
    }

    pub(crate) fn remove_zip_now(&mut self) {
        if let Some(zip) = self.zip_path.take() {
            let _ = std::fs::remove_file(zip);
        }
    }

    pub(crate) fn disarm_staging(&mut self) {
        self.staging_dir = None;
    }
}

impl Drop for UpdateTempGuard {
    fn drop(&mut self) {
        if let Some(zip) = self.zip_path.take() {
            let _ = std::fs::remove_file(zip);
        }
        if let Some(dir) = self.staging_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

async fn run_install_update(
    update: crate::updater::UpdateInfo,
    app: &AppHandle,
    state: &AppState,
) -> Result<(), String> {
    // 1. Download and verify with progress emission (keep tunnel active during download)
    let app_handle = app.clone();
    let zip_path = crate::updater::UpdateInstaller::download_and_verify(&update, move |d, t| {
        let percent = if t > 0 {
            (d as f64 / t as f64 * 100.0).round() as u8
        } else {
            0
        };
        let _ = app_handle.emit(
            "update-progress",
            serde_json::json!({
                "downloaded": d,
                "total": t,
                "percent": percent,
            }),
        );
    })
    .await
    .map_err(|e| e.to_string())?;

    // 2. Create temporary staging directory and extract update archive
    let staging_dir =
        std::env::temp_dir().join(format!("outline-update-{}", rand::random::<u64>()));
    let mut temp_guard = UpdateTempGuard::new(zip_path.clone(), staging_dir.clone());
    crate::updater::UpdateInstaller::stage_update(&zip_path, &staging_dir)?;

    // 3. Remove downloaded zip archive after successful extraction
    temp_guard.remove_zip_now();

    // 4. If tunnel is active, mark for auto-reconnect and stop it right before launch
    let was_running = state.process_controller.is_running();
    if was_running {
        let mut settings = state.profile_store.settings();
        settings.reconnect_after_update = true;
        state
            .profile_store
            .update_settings(settings)
            .map_err(|e| e.to_string())?;

        state
            .process_controller
            .stop(Some(app))
            .await
            .map_err(|e| e.to_string())?;
    }

    // 5. Launch updater script
    let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let current_pid = std::process::id();
    crate::updater::UpdateInstaller::launch_updater(&staging_dir, &current_exe, current_pid)?;
    temp_guard.disarm_staging();

    // 6. Terminate application
    app.exit(0);
    Ok(())
}
