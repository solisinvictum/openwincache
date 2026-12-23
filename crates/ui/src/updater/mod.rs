//! In-app GitHub Releases updater and "What's new" release notes manager.

pub mod http;
pub mod notes;
pub mod sha256;
pub mod state;
pub mod version;

use crate::i18n::{t, tf};
use http::{http_download_to_file, http_get_bytes, FetchResult};
use state::{cleanup_old_installers, now_unix_secs, updates_download_dir, ReleaseNotesData, UiUpdateState};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use version::{
    find_release_for_version, parse_sha256sums, select_update, AppVersion, AvailableUpdate,
    GitHubRelease,
};

pub const REPO_OWNER: &str = "openwincache";
pub const REPO_NAME: &str = "openwincache";
pub const REPO_URL: &str = "https://github.com/openwincache/openwincache";
pub const RELEASES_PAGE_URL: &str = "https://github.com/openwincache/openwincache/releases";

const EMBEDDED_RELEASE_NOTES: &str =
    include_str!(concat!(env!("OUT_DIR"), "/embedded_release_notes.txt"));

pub fn current_version_str() -> &'static str {
    env!("OPENWINCACHE_APP_VERSION")
}

pub fn current_version() -> AppVersion {
    AppVersion::parse(current_version_str()).unwrap_or_else(AppVersion::fallback)
}

pub fn embedded_release_notes() -> &'static str {
    EMBEDDED_RELEASE_NOTES.trim()
}

pub fn user_agent() -> String {
    format!("OpenWinCache/{}", current_version_str())
}

pub fn release_tag_url(version: &AppVersion) -> String {
    format!("{REPO_URL}/releases/tag/v{version}")
}

fn releases_api_url() -> String {
    format!("https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/releases?per_page=25")
}

fn release_by_tag_api_url(tag: &str) -> String {
    format!("https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/releases/tags/{tag}")
}

/// Checks GitHub Releases (respecting ETag caching to avoid rate-limit churn), updates `state`,
/// and returns any eligible newer release for the user's effective channel.
pub fn check_for_updates(
    state: &mut UiUpdateState,
    current: &AppVersion,
) -> Result<Option<AvailableUpdate>, String> {
    let etag = if state.cached_releases.is_empty() {
        None
    } else {
        state.github_etag.as_deref()
    };

    match http_get_bytes(&releases_api_url(), &user_agent(), etag, true)? {
        FetchResult::NotModified => {
            state.last_check_unix_secs = Some(now_unix_secs());
        }
        FetchResult::Ok { body, etag } => {
            let releases: Vec<GitHubRelease> = serde_json::from_slice(&body)
                .map_err(|e| tf("Could not parse GitHub releases response: {error}", &[("error", &e.to_string())]))?;
            state.cached_releases = releases;
            state.github_etag = etag;
            state.last_check_unix_secs = Some(now_unix_secs());
        }
    }

    let channel = state.effective_channel(current);
    Ok(select_update(current, channel, &state.cached_releases))
}

/// Resolves the best locally available release notes for `current` without making a network call:
/// 1. Notes saved by the in-app updater right before installing this version.
/// 2. Matching release in `cached_releases`.
/// 3. Release notes embedded in the binary at build time (`.github/release-notes/v<ver>.md`).
pub fn resolve_local_release_notes(
    state: &UiUpdateState,
    current: &AppVersion,
) -> Option<ReleaseNotesData> {
    if let Some(ref pending) = state.pending_release_notes {
        if AppVersion::parse(&pending.version).is_some_and(|v| v == *current)
            && !pending.body.trim().is_empty()
        {
            return Some(pending.clone());
        }
    }
    if let Some(rel) = find_release_for_version(current, &state.cached_releases) {
        if let Some(ref body) = rel.body {
            if !body.trim().is_empty() {
                return Some(ReleaseNotesData {
                    version: current.to_string(),
                    title: rel
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("OpenWinCache {current}")),
                    published_at: rel.published_at.clone().unwrap_or_default(),
                    body: body.clone(),
                    html_url: if rel.html_url.is_empty() {
                        release_tag_url(current)
                    } else {
                        rel.html_url.clone()
                    },
                    is_prerelease: rel.prerelease || current.is_prerelease(),
                });
            }
        }
    }
    let embedded = embedded_release_notes();
    if !embedded.is_empty() {
        return Some(ReleaseNotesData {
            version: current.to_string(),
            title: format!("OpenWinCache {current}"),
            published_at: String::new(),
            body: embedded.to_string(),
            html_url: release_tag_url(current),
            is_prerelease: current.is_prerelease(),
        });
    }
    None
}

/// Fetches release notes for a specific version tag from GitHub (fallback when no local or
/// embedded notes exist for the installed version).
pub fn fetch_release_notes_for_version(version: &AppVersion) -> Result<ReleaseNotesData, String> {
    let tag = format!("v{version}");
    let body = match http_get_bytes(&release_by_tag_api_url(&tag), &user_agent(), None, true)? {
        FetchResult::Ok { body, .. } => body,
        FetchResult::NotModified => return Err(t("No release notes returned.").into()),
    };
    let rel: GitHubRelease = serde_json::from_slice(&body)
        .map_err(|e| tf("Could not parse release notes from GitHub: {error}", &[("error", &e.to_string())]))?;
    let notes_body = rel.body.unwrap_or_default();
    if notes_body.trim().is_empty() {
        return Err(t("This release has no release notes published on GitHub.").into());
    }
    Ok(ReleaseNotesData {
        version: version.to_string(),
        title: rel
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("OpenWinCache {version}")),
        published_at: rel.published_at.unwrap_or_default(),
        body: notes_body,
        html_url: if rel.html_url.is_empty() {
            release_tag_url(version)
        } else {
            rel.html_url
        },
        is_prerelease: rel.prerelease || version.is_prerelease(),
    })
}

#[derive(Debug, Clone)]
pub enum DownloadStage {
    Downloading { downloaded: u64, total: u64 },
    Verifying,
}

/// Downloads the installer for `update` into `%LOCALAPPDATA%\OpenWinCache\updates`, verifies its
/// SHA-256 against the release's `SHA256SUMS.txt` (required: no digest, no install), and returns
/// the verified installer path with its digest (checked again right before launch). Reuses an
/// already-downloaded file if its SHA-256 already matches.
pub fn download_and_verify_update(
    update: &AvailableUpdate,
    cancel: &AtomicBool,
    mut on_stage: impl FnMut(DownloadStage),
) -> Result<(PathBuf, String), String> {
    let asset = update.installer.as_ref().ok_or_else(|| {
        t("This release does not include a Windows Setup installer asset. Open GitHub to download manually.")
            .to_string()
    })?;

    // Sanitize asset filename to prevent path traversal
    let safe_name = asset
        .name
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| is_safe_installer_name(s))
        .ok_or_else(|| t("Invalid installer filename in release.").to_string())?;

    let dir = updates_download_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| tf("Could not create updates directory: {error}", &[("error", &e.to_string())]))?;
    cleanup_old_installers(&dir, Some(safe_name));

    // The expected SHA-256 from the release's SHA256SUMS.txt (published by the release workflow).
    // Fail closed: without a digest the installer is never downloaded and launched elevated.
    let no_sums = || t("Could not verify the installer: the release checksum file (SHA256SUMS.txt) is missing or unreadable. Open GitHub to download manually.").to_string();
    let sums_url = update.checksums_url.as_ref().ok_or_else(no_sums)?;
    // Both URLs may come from the user-writable ui-state.json: they must point at this project's
    // own release assets, or any GitHub repo could serve a matching checksum file and installer.
    // Both must also belong to this very release: a checksum file of another release must never
    // vouch for this installer.
    let same_release = release_tag_of(sums_url).is_some_and(|t| t == update.tag_name)
        && release_tag_of(&asset.download_url).is_some_and(|t| t == update.tag_name);
    if !is_own_release_asset_url(sums_url) || !is_own_release_asset_url(&asset.download_url) || !same_release {
        return Err(t("The update download does not come from the OpenWinCache releases on GitHub. Open GitHub to download manually.").to_string());
    }
    let expected_sha256 = match http_get_bytes(sums_url, &user_agent(), None, false) {
        Ok(FetchResult::Ok { body, .. }) => parse_sha256sums(&String::from_utf8_lossy(&body), safe_name),
        _ => None,
    }
    .ok_or_else(no_sums)?;

    let final_path = dir.join(safe_name);

    // Reuse an existing downloaded installer if it already matches the expected checksum
    if final_path.is_file() {
        on_stage(DownloadStage::Verifying);
        if sha256::sha256_file_hex(&final_path).is_ok_and(|actual| actual == expected_sha256) {
            return Ok((final_path, expected_sha256));
        }
        let _ = std::fs::remove_file(&final_path);
    }

    let part_path = dir.join(format!("{safe_name}.part"));
    let outcome = http_download_to_file(
        &asset.download_url,
        &part_path,
        asset.size_bytes,
        &user_agent(),
        cancel,
        |downloaded, total| {
            on_stage(DownloadStage::Downloading { downloaded, total });
        },
    )?;

    if outcome.bytes_written == 0 {
        let _ = std::fs::remove_file(&part_path);
        return Err(t("Downloaded installer was empty.").into());
    }

    on_stage(DownloadStage::Verifying);
    if outcome.sha256_hex != expected_sha256 {
        let _ = std::fs::remove_file(&part_path);
        return Err(
            t("Installer checksum verification failed (SHA-256 mismatch). The file was deleted for safety. Try downloading again.")
                .into(),
        );
    }

    if final_path.exists() {
        let _ = std::fs::remove_file(&final_path);
    }
    std::fs::rename(&part_path, &final_path)
        .map_err(|e| tf("Could not finalize downloaded installer: {error}", &[("error", &e.to_string())]))?;

    Ok((final_path, expected_sha256))
}

/// A plain Windows file name for the downloaded installer: no path parts or traversal, no
/// characters Windows reserves (`:` would create an alternate data stream), no control
/// characters, no trailing dot or space, no device name, at most 200 characters (room for
/// the `.part` suffix), and an `.exe` extension.
fn is_safe_installer_name(name: &str) -> bool {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let stem = name.split('.').next().unwrap_or("").trim_end();
    !name.is_empty()
        && name.chars().count() <= 200
        && !name.contains("..")
        && !name.chars().any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
        && !name.ends_with(['.', ' '])
        && !RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r))
        && name.to_ascii_lowercase().ends_with(".exe")
}

/// Formats a byte count cleanly for installer download progress (`4.2 MB` / `820 KB`).
pub fn fmt_download_size(bytes: u64) -> String {
    const MB: f64 = 1_048_576.0;
    const KB: f64 = 1024.0;
    if bytes as f64 >= MB {
        format!("{:.1} MB", bytes as f64 / MB)
    } else if bytes as f64 >= KB {
        format!("{:.0} KB", bytes as f64 / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a Unix timestamp (seconds) as a friendly relative time (`Just now`, `5 minutes ago`, etc.).
pub fn fmt_last_checked(unix_secs: Option<u64>) -> String {
    let Some(ts) = unix_secs else {
        return t("Never checked").into();
    };
    let now = now_unix_secs();
    let elapsed = now.saturating_sub(ts);
    if elapsed < 60 {
        t("Last checked just now").into()
    } else if elapsed < 3600 {
        let m = elapsed / 60;
        if m == 1 {
            t("Last checked 1 minute ago").into()
        } else {
            tf(
                "Last checked {minutes} minutes ago",
                &[("minutes", &m.to_string())],
            )
        }
    } else if elapsed < 86_400 {
        let h = elapsed / 3600;
        if h == 1 {
            t("Last checked 1 hour ago").into()
        } else {
            tf(
                "Last checked {hours} hours ago",
                &[("hours", &h.to_string())],
            )
        }
    } else {
        let d = elapsed / 86_400;
        if d == 1 {
            t("Last checked yesterday").into()
        } else {
            tf(
                "Last checked {days} days ago",
                &[("days", &d.to_string())],
            )
        }
    }
}

/// Builds a synthetic demo update (used only with `--simulate-update` for UI testing/snapshots).
pub fn simulated_update(current: &AppVersion) -> AvailableUpdate {
    let next_ver = AppVersion {
        major: current.major,
        minor: current.minor + 1,
        patch: 0,
        prerelease: if current.is_prerelease() {
            vec![version::PreId::AlphaNum("beta".into()), version::PreId::Numeric(1)]
        } else {
            Vec::new()
        },
    };
    let tag = format!("v{next_ver}");
    AvailableUpdate {
        title: format!("OpenWinCache {next_ver}"),
        body: format!(
            "## OpenWinCache {next_ver}: In-app updates & release notes\n\n\
             This update brings faster cache warm-up, automatic update notifications, and in-app installer downloads.\n\n\
             ### What's new\n\n\
             - **Automatic update checks.** OpenWinCache checks GitHub Releases in the background on launch and once per day on your chosen channel.\n\
             - **In-app installer download.** Download verified Windows Setup installers with live progress and SHA-256 verification.\n\
             - **What's new dialog.** Automatically highlights new features and fixes the first time you open an updated version.\n\n\
             ### Fixes\n\n\
             - Improved tray icon responsiveness after waking from sleep.\n\
             - Reduced memory overhead during folder pre-warming."
        ),
        published_at: "2026-11-30T08:00:00Z".into(),
        html_url: format!("{REPO_URL}/releases/tag/{tag}"),
        is_prerelease: next_ver.is_prerelease(),
        installer: Some(version::InstallerAsset {
            name: format!("OpenWinCache-{next_ver}-x64-Setup.exe"),
            download_url: format!(
                "{REPO_URL}/releases/download/{tag}/OpenWinCache-{next_ver}-x64-Setup.exe"
            ),
            size_bytes: 8_940_000,
        }),
        checksums_url: None,
        version: next_ver,
        tag_name: tag,
    }
}

/// `https://github.com/<owner>/<repo>/releases/download/<tag>/<file>` of this project only.
fn is_own_release_asset_url(url: &str) -> bool {
    let prefix = format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/download/");
    let Some(rest) = url.strip_prefix(&prefix) else { return false };
    let parts: Vec<&str> = rest.split('/').collect();
    http::validate_github_https_url(url).is_ok()
        && parts.len() == 2
        && parts.iter().all(|p| !p.is_empty() && *p != "." && *p != ".." && !p.contains(['?', '#', '\\', '%']))
}

/// The `<tag>` segment of a release asset URL of this project.
fn release_tag_of(url: &str) -> Option<&str> {
    let prefix = format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/download/");
    url.strip_prefix(&prefix)?.split('/').next()
}

#[cfg(test)]
mod tests {
    #[test]
    fn release_tag_is_extracted() {
        use super::release_tag_of;
        assert_eq!(
            release_tag_of("https://github.com/openwincache/openwincache/releases/download/v0.3.0/SHA256SUMS.txt"),
            Some("v0.3.0")
        );
        assert_eq!(release_tag_of("https://github.com/evil/openwincache/releases/download/v0.3.0/x"), None);
    }

    #[test]
    fn release_asset_urls_are_pinned_to_this_repo() {
        use super::is_own_release_asset_url as ok;
        assert!(ok("https://github.com/openwincache/openwincache/releases/download/v0.3.0/SHA256SUMS.txt"));
        assert!(!ok("https://github.com/evil/openwincache/releases/download/v0.3.0/SHA256SUMS.txt"));
        assert!(!ok("https://github.com/openwincache/openwincache/releases/download/v0.3.0/../../x/y"));
        assert!(!ok("https://github.com/openwincache/openwincache/releases/download/v0.3.0/a/b"));
        assert!(!ok("http://github.com/openwincache/openwincache/releases/download/v0.3.0/x.exe"));
        assert!(!ok("https://github.com/openwincache/openwincache/releases/download/v0.3.0/x.exe?y=1"));
    }

    use super::*;
    use crate::updater::state::cleanup_old_installers;

    #[test]
    fn resolve_local_notes_prefers_pending_over_cached() {
        let ver = AppVersion::parse("0.2.0-alpha.2").unwrap();
        let mut st = UiUpdateState::default();
        st.cached_releases.push(GitHubRelease {
            tag_name: "v0.2.0-alpha.2".into(),
            name: Some("Cached Title".into()),
            body: Some("Cached body".into()),
            html_url: "https://github.com/openwincache/openwincache/releases/tag/v0.2.0-alpha.2"
                .into(),
            draft: false,
            prerelease: true,
            published_at: None,
            assets: vec![],
        });

        let from_cache = resolve_local_release_notes(&st, &ver).unwrap();
        assert_eq!(from_cache.body, "Cached body");

        st.pending_release_notes = Some(ReleaseNotesData {
            version: "0.2.0-alpha.2".into(),
            title: "Pending Title".into(),
            published_at: String::new(),
            body: "Pending body".into(),
            html_url: "https://github.com/openwincache/openwincache/releases/tag/v0.2.0-alpha.2"
                .into(),
            is_prerelease: true,
        });
        let from_pending = resolve_local_release_notes(&st, &ver).unwrap();
        assert_eq!(from_pending.body, "Pending body");
    }

    #[test]
    fn cleanup_old_installers_removes_stale_exes_and_parts_only() {
        let dir = tempfile::tempdir().unwrap();
        let keep = dir.path().join("OpenWinCache-0.3.0-x64-Setup.exe");
        let old = dir.path().join("OpenWinCache-0.2.0-x64-Setup.exe");
        let part = dir.path().join("OpenWinCache-0.3.0-x64-Setup.exe.part");
        let note = dir.path().join("readme.txt");
        for p in [&keep, &old, &part, &note] {
            std::fs::write(p, b"x").unwrap();
        }
        cleanup_old_installers(dir.path(), Some("OpenWinCache-0.3.0-x64-Setup.exe"));
        assert!(keep.exists());
        assert!(!old.exists());
        assert!(!part.exists());
        assert!(note.exists());
    }

    #[test]
    fn formats_download_sizes_and_relative_times() {
        assert_eq!(fmt_download_size(512), "512 B");
        assert_eq!(fmt_download_size(820 * 1024), "820 KB");
        assert_eq!(fmt_download_size(8_912_896), "8.5 MB");
        assert_eq!(fmt_last_checked(None), "Never checked");
        assert_eq!(fmt_last_checked(Some(now_unix_secs())), "Last checked just now");
    }
}
