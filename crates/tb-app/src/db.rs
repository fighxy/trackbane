//! Trackerdb loading for the UI: compiled artifact (`trackerdb.bin`) or raw `trackerdb.json`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tb_data::Database;

pub fn load_database(explicit: Option<&Path>) -> (Arc<Database>, String) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(path) = explicit {
        candidates.push(path.to_path_buf());
    }
    candidates.push(PathBuf::from("data/trackerdb.bin"));
    candidates.push(PathBuf::from("data/trackerdb.json"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("data").join("trackerdb.bin"));
            candidates.push(dir.join("data").join("trackerdb.json"));
            // `cargo run` puts the exe into target/debug or target/release: ../../data
            if let Some(workspace) = dir.parent().and_then(|target| target.parent()) {
                candidates.push(workspace.join("data").join("trackerdb.bin"));
                candidates.push(workspace.join("data").join("trackerdb.json"));
            }
        }
    }

    for path in candidates {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let database = if bytes.starts_with(&tb_data::ARTIFACT_MAGIC[..]) {
            Database::from_bytes(&bytes).ok()
        } else {
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| Database::from_json_str(text, "local").ok())
        };
        if let Some(database) = database {
            let status = format!(
                "База: {} паттернов, {} доменов · {}",
                database.patterns.len(),
                database.domains.len(),
                path.display()
            );
            return (Arc::new(database), status);
        }
    }

    let empty = Database {
        source_version: "none".to_owned(),
        categories: Vec::new(),
        organizations: Vec::new(),
        patterns: Vec::new(),
        domains: Vec::new(),
        filters: Vec::new(),
    };
    (
        Arc::new(empty),
        "База не найдена: выполните `trackbane convert data/trackerdb.json -o data/trackerdb.bin`"
            .to_owned(),
    )
}
