//! Per-user UI preferences.
//!
//! Stored in `%LOCALAPPDATA%\OpenWinCache\prefs.json`, next to the updater state. Keeping this
//! out of the elevated service config means switching the display language never needs admin
//! rights, and the tray can read the same file to follow the UI choice.

use std::path::{Path, PathBuf};

/// `"auto"` follows the Windows display language, otherwise `"en"` or `"pt-BR"`.
pub const LANGUAGE_AUTO: &str = "auto";
pub const LANGUAGE_EN: &str = "en";
pub const LANGUAGE_PT_BR: &str = "pt-BR";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    pub language: String,
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self { language: LANGUAGE_AUTO.into() }
    }
}

impl UiPrefs {
    /// Index of the language picker shown in Settings: 0 = automatic, 1 = English, 2 = pt-BR.
    pub fn language_index(&self) -> i32 {
        match self.language.trim().to_ascii_lowercase().as_str() {
            "en" => 1,
            tag if tag.starts_with("pt") => 2,
            _ => 0,
        }
    }

    /// Build preferences from the Settings language picker index.
    pub fn from_language_index(index: i32) -> Self {
        let language = match index {
            1 => LANGUAGE_EN,
            2 => LANGUAGE_PT_BR,
            _ => LANGUAGE_AUTO,
        };
        Self { language: language.into() }
    }
}

pub fn default_path() -> PathBuf {
    crate::updater::state::user_data_dir().join("prefs.json")
}

pub fn load(path: &Path) -> UiPrefs {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => UiPrefs::default(),
    }
}

pub fn save(path: &Path, prefs: &UiPrefs) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(prefs)?;
    // Write a sibling temp file and rename it over prefs.json: a crash mid-write never leaves a
    // truncated file (which would silently reset the language), and the tray never reads half.
    // Per-process temp name: UI and tray saving at once never write into the same temp file.
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let written = (|| {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(json.as_bytes())?;
        // Durable before the rename, so a power loss cannot expose an empty prefs.json.
        f.sync_all()
    })();
    let renamed = written.and_then(|()| {
        std::fs::rename(&tmp, path).or_else(|_| {
            // The other process may briefly hold prefs.json open: retry once.
            std::thread::sleep(std::time::Duration::from_millis(50));
            std::fs::rename(&tmp, path)
        })
    });
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    renamed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_index_mapping() {
        for (index, language) in
            [(0, LANGUAGE_AUTO), (1, LANGUAGE_EN), (2, LANGUAGE_PT_BR)]
        {
            let prefs = UiPrefs::from_language_index(index);
            assert_eq!(prefs.language, language);
            assert_eq!(prefs.language_index(), index);
        }
    }

    #[test]
    fn state_save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prefs.json");
        let prefs = UiPrefs::from_language_index(2);
        save(&path, &prefs).unwrap();
        assert_eq!(load(&path), prefs);
    }

    #[test]
    fn missing_or_invalid_file_falls_back_to_auto() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        assert_eq!(load(&missing), UiPrefs::default());

        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, "{ not json").unwrap();
        assert_eq!(load(&broken), UiPrefs::default());
    }
}
