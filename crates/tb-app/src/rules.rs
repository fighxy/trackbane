//! Persistence of user block/allow rules: `%LOCALAPPDATA%\Trackbane\rules.json`.

use std::path::PathBuf;

use tb_engine::CustomRules;

pub fn rules_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .unwrap_or_else(std::env::temp_dir);
    Some(base.join("Trackbane").join("rules.json"))
}

pub fn decode_rules(text: &str) -> Result<CustomRules, String> {
    serde_json::from_str::<CustomRules>(text)
        .map(CustomRules::normalized)
        .map_err(|err| err.to_string())
}

pub fn encode_rules(rules: &CustomRules) -> Result<String, String> {
    serde_json::to_string_pretty(rules).map_err(|err| err.to_string())
}

/// Load user rules from disk. A missing file is not an error; a corrupted file falls back to
/// empty rules and returns a human-readable message for the UI.
pub fn load_rules() -> (CustomRules, Option<String>) {
    let Some(path) = rules_file_path() else {
        return (CustomRules::default(), None);
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => match decode_rules(&text) {
            Ok(rules) => (rules, None),
            Err(err) => (
                CustomRules::default(),
                Some(format!(
                    "Файл правил повреждён ({}): {err}. Загружены пустые правила.",
                    path.display()
                )),
            ),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (CustomRules::default(), None),
        Err(err) => (
            CustomRules::default(),
            Some(format!("Не удалось прочитать правила: {err}")),
        ),
    }
}

pub fn save_rules(rules: &CustomRules) -> Result<(), String> {
    let path = rules_file_path()
        .ok_or_else(|| "Не удалось определить путь для файла правил".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Не удалось создать {}: {err}", parent.display()))?;
    }
    let text = encode_rules(rules)?;
    std::fs::write(&path, text)
        .map_err(|err| format!("Не удалось сохранить {}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_roundtrip_and_normalize() {
        let rules = CustomRules {
            blocked: vec![
                "Tracker.Example.com".to_owned(),
                "tracker.example.com".to_owned(),
            ],
            allowed: vec![
                "safe.example.org".to_owned(),
                "tracker.example.com".to_owned(),
            ],
        };
        let text = encode_rules(&rules).expect("encode");
        let decoded = decode_rules(&text).expect("decode");
        assert_eq!(decoded.blocked, vec!["tracker.example.com"]);
        assert_eq!(decoded.allowed, vec!["safe.example.org"]);
    }

    #[test]
    fn corrupted_rules_are_rejected() {
        assert!(decode_rules("not json").is_err());
        assert!(
            decode_rules("{}")
                .expect("empty object is valid")
                .blocked
                .is_empty()
        );
    }
}
