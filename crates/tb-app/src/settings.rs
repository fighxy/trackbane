//! UI settings persisted to `%LOCALAPPDATA%\Trackbane\settings.json`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSettings {
    /// Closing the main window hides Trackbane to the system tray instead of exiting.
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_close: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            minimize_to_tray_on_close: true,
        }
    }
}

pub fn settings_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .unwrap_or_else(std::env::temp_dir);
    Some(base.join("Trackbane").join("settings.json"))
}

pub fn decode_settings(text: &str) -> Result<UiSettings, String> {
    serde_json::from_str::<UiSettings>(text).map_err(|err| err.to_string())
}

pub fn encode_settings(settings: &UiSettings) -> Result<String, String> {
    serde_json::to_string_pretty(settings).map_err(|err| err.to_string())
}

pub fn load_settings() -> (UiSettings, Option<String>) {
    let Some(path) = settings_file_path() else {
        return (UiSettings::default(), None);
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => match decode_settings(&text) {
            Ok(settings) => (settings, None),
            Err(err) => (
                UiSettings::default(),
                Some(format!(
                    "Файл настроек повреждён ({}): {err}. Используются значения по умолчанию.",
                    path.display()
                )),
            ),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (UiSettings::default(), None),
        Err(err) => (
            UiSettings::default(),
            Some(format!("Не удалось прочитать настройки: {err}")),
        ),
    }
}

pub fn save_settings(settings: &UiSettings) -> Result<(), String> {
    let path = settings_file_path()
        .ok_or_else(|| "Не удалось определить путь для файла настроек".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Не удалось создать {}: {err}", parent.display()))?;
    }
    let text = encode_settings(settings)?;
    std::fs::write(&path, text)
        .map_err(|err| format!("Не удалось сохранить {}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_defaults() {
        let defaults = decode_settings("{}").expect("empty object is valid");
        assert!(defaults.minimize_to_tray_on_close);

        let off = UiSettings {
            minimize_to_tray_on_close: false,
        };
        let text = encode_settings(&off).expect("encode");
        assert_eq!(decode_settings(&text).expect("decode"), off);
    }

    #[test]
    fn corrupted_settings_are_rejected() {
        assert!(decode_settings("not json").is_err());
    }
}
