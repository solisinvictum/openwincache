//! Translates backend IPC/OS errors and status messages into plain-English copy for the desktop UI,
//! and validates that folder targets belong to the currently cached drive.

use crate::i18n::{t, tf};

use openwincache_protocol::{
    extract_drive_letter, normalize_drive_letter, CacheMode, CacheRuleKind, DiskInfo, IpcRequest,
    SetupConfig, WorkloadProfile,
};
use std::io;

const GB_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderTarget {
    Prewarm,
    Rule,
}

/// Returns the normalized uppercase drive letters (e.g. `["D:"]`) that belong to the cached drive.
pub fn cached_drive_letters(disks: &[DiskInfo], cfg: Option<&SetupConfig>) -> Vec<String> {
    let Some(cfg) = cfg else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for d in &cfg.target_drive_letters {
        if let Some(norm) = normalize_drive_letter(d) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    if !out.is_empty() {
        return out;
    }

    if let Some(disk) = disks.iter().find(|d| d.disk_number == cfg.target_hdd_disk) {
        for d in &disk.drive_letters {
            if let Some(norm) = normalize_drive_letter(d) {
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
    }
    if !out.is_empty() {
        return out;
    }

    // Fallback: parse drive letters embedded in target_hdd_label, e.g. "Disk 2 — Games (D:, G:)".
    parse_drives_from_label(&cfg.target_hdd_label)
}

/// Reads only the trailing `(D:, G:)` group the UI writes, so drive-like text elsewhere in a
/// disk name (e.g. "Backup of C:") is never taken for a cached drive.
fn parse_drives_from_label(label: &str) -> Vec<String> {
    let trimmed = label.trim_end();
    let Some(inner) = trimmed.strip_suffix(')').and_then(|t| t.rsplit_once('(')).map(|(_, i)| i) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for token in inner.split([',', ' ']).map(str::trim).filter(|t| !t.is_empty()) {
        // Tolerate `G:\`; skip anything that is not a drive letter instead of dropping the list.
        let token = token.strip_suffix('\\').unwrap_or(token);
        let b = token.as_bytes();
        if b.len() != 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
            continue;
        }
        let norm = token.to_ascii_uppercase();
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Formats a list of drive letters for human-readable prose (`"D:"`, `"D: or G:"`, `"D:, G:, or H:"`).
pub fn format_drive_list(drives: &[String]) -> String {
    match drives {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => tf("{a} or {b}", &[("a", a.as_str()), ("b", b.as_str())]),
        many => {
            let head = many[..many.len() - 1].join(", ");
            tf(
                "{head}, or {last}",
                &[("head", &head), ("last", many[many.len() - 1].as_str())],
            )
        }
    }
}

/// Validates that `folder` is a full path located on one of `allowed_drives`.
/// Returns `Ok(trimmed_path)` or `Err(user_friendly_message)`.
pub fn validate_folder_for_cached_drive(
    folder: &str,
    allowed_drives: &[String],
    target: FolderTarget,
) -> Result<String, String> {
    let trimmed = folder.trim();
    if allowed_drives.is_empty() {
        return Err(match target {
            FolderTarget::Prewarm => {
                t("Your cached drive doesn't have a drive letter assigned yet, so folders can't be pre-warmed.")
                    .into()
            }
            FolderTarget::Rule => {
                t("Your cached drive doesn't have a drive letter assigned yet, so folder rules can't be added.")
                    .into()
            }
        });
    }

    let Some(actual) = extract_drive_letter(trimmed) else {
        let example_drive = &allowed_drives[0];
        return Err(tf(
            t("Please enter a full folder path on your cached drive (for example, {example_drive}\\Games)."),
            &[("example_drive", example_drive.as_str())],
        ));
    };

    if allowed_drives.iter().any(|d| d.eq_ignore_ascii_case(&actual)) {
        return Ok(trimmed.to_string());
    }

    Err(wrong_drive_message(Some(&actual), allowed_drives, target))
}

fn wrong_drive_message(
    actual_drive: Option<&str>,
    allowed_drives: &[String],
    target: FolderTarget,
) -> String {
    let action = match target {
        FolderTarget::Prewarm => t("pre-warmed"),
        FolderTarget::Rule => t("added as folder rules"),
    };
    let scope = match allowed_drives.len() {
        0 => t("your cached drive").to_string(),
        1 => tf(
            "your cached drive ({drive})",
            &[("drive", allowed_drives[0].as_str())],
        ),
        _ => tf(
            "your cached drives ({drives})",
            &[("drives", &format_drive_list(allowed_drives))],
        ),
    };
    match actual_drive {
        Some(actual) => tf(
            t("Only folders on {scope} can be {action}. You selected a folder on {actual}."),
            &[("scope", &scope), ("action", action), ("actual", actual)],
        ),
        None => tf(
            t("Only folders on {scope} can be {action}. Please choose a folder on that drive."),
            &[("scope", &scope), ("action", action)],
        ),
    }
}

/// Extracts a drive letter like `"C:"` from a backend wrong-drive error message if present.
fn extract_actual_drive_from_message(raw: &str) -> Option<String> {
    // Expected backend pattern: "folder on C: is not on cached drive (D:)"
    let marker = "folder on ";
    let idx = raw.find(marker)?;
    let rest = &raw[idx + marker.len()..];
    let token = rest.split_whitespace().next()?;
    normalize_drive_letter(token)
}

/// Translates a structured IPC error (`code` + raw backend `message`) into plain, non-technical
/// language suitable for displaying directly in the UI.
pub fn translate_ipc_error(code: &str, raw_message: &str, allowed_drives: &[String]) -> String {
    let lower = raw_message.to_ascii_lowercase();
    match code {
        "prewarm_wrong_drive" => {
            let actual = extract_actual_drive_from_message(raw_message);
            wrong_drive_message(actual.as_deref(), allowed_drives, FolderTarget::Prewarm)
        }
        "prewarm_invalid_path" => {
            if let Some(first) = allowed_drives.first() {
                tf(
                    t("Please enter a full folder path on your cached drive (for example, {first}\\Games)."),
                    &[("first", first.as_str())],
                )
            } else {
                t("Please enter a full folder path on your cached drive.").into()
            }
        }
        "prewarm_no_drive_letter" => {
            t("Your cached drive doesn't have a drive letter assigned yet, so folders can't be pre-warmed.")
                .into()
        }
        "prewarm_sandbox_unsupported" => {
            t("Pre-warming folders isn't available in sandbox mode because the virtual drive doesn't contain real files. Switch to a real drive to pre-warm folders.")
                .into()
        }
        "prewarm_not_found" => {
            t("That folder couldn't be found. Check that the folder exists on your cached drive and try again.")
                .into()
        }
        "prewarm_not_a_directory" => {
            t("Please select a folder rather than a single file.").into()
        }
        "prewarm_already_running" => {
            t("A folder is already being pre-warmed. Wait for it to finish or cancel it first.").into()
        }
        "prewarm_error" => translate_prewarm_fallback(&lower, raw_message, allowed_drives),
        "rule_wrong_drive" => {
            let actual = extract_actual_drive_from_message(raw_message);
            wrong_drive_message(actual.as_deref(), allowed_drives, FolderTarget::Rule)
        }
        "rule_invalid_path" => {
            if let Some(first) = allowed_drives.first() {
                tf(
                    t("Please enter a full folder path on your cached drive (for example, {first}\\Games)."),
                    &[("first", first.as_str())],
                )
            } else {
                t("Please enter a full folder path on your cached drive.").into()
            }
        }
        "access_denied" => {
            t("Administrator permissions are required for this action. Please restart OpenWinCache as an administrator.")
                .into()
        }
        "not_configured" => {
            t("Caching isn't set up yet. Complete the setup wizard first to use this feature.").into()
        }
        "not_found" => {
            t("That item could no longer be found. The view has been refreshed.").into()
        }
        "bad_request" => {
            t("The app couldn't process that request. Try restarting OpenWinCache.").into()
        }
        "setup_error" => translate_setup_error(&lower),
        "deactivate_error" => {
            if lower.contains("failed to flush") || lower.contains("unflushed") {
                t("Couldn't finish saving pending writes to the hard drive, so the drive was kept protected. Check that the drive is connected and try again.")
                    .into()
            } else {
                t("Couldn't stop caching right now. Close any programs or Explorer windows using files on the cached drive and try again.")
                    .into()
            }
        }
        "resize_error" => translate_resize_error(&lower),
        "mode_error" => {
            t("Couldn't switch the caching mode right now. Try flushing pending writes first, then try again.")
                .into()
        }
        "flush_error" => {
            t("Couldn't finish saving pending writes to the hard drive. Make sure the drive is connected and try again.")
                .into()
        }
        "reset_error" => {
            t("Couldn't clear the cache right now. Please try again in a moment.").into()
        }
        "disk_query" | "volume_query" | "partition_query" => {
            t("Couldn't read the list of drives on this PC. Try refreshing in a moment.").into()
        }
        _ => translate_generic_error(&lower),
    }
}

fn translate_prewarm_fallback(lower: &str, raw: &str, allowed_drives: &[String]) -> String {
    if lower.contains("folder not resolvable") || lower.contains("sandbox") {
        return t("Pre-warming folders isn't available in sandbox mode because the virtual drive doesn't contain real files. Switch to a real drive to pre-warm folders.")
            .into();
    }
    if lower.contains("not on cached drive") {
        let actual = extract_actual_drive_from_message(raw);
        return wrong_drive_message(actual.as_deref(), allowed_drives, FolderTarget::Prewarm);
    }
    if is_access_denied(lower) {
        return t("OpenWinCache doesn't have permission to read that folder. Choose another folder or run as administrator.")
            .into();
    }
    if is_not_found(lower) {
        return t("That folder couldn't be found. Check that the folder exists on your cached drive and try again.")
            .into();
    }
    t("Couldn't pre-warm that folder right now. Make sure it's an accessible folder on your cached drive and try again.")
        .into()
}

fn translate_setup_error(lower: &str) -> String {
    // Checked first: when present it is the most important thing for the user to know.
    if lower.contains("target disk kept offline") {
        return t("Your hard drive was kept offline because the cache may still hold changes that haven't been saved to it yet. Reconnect the drive that holds the cache, then click Apply to finish saving them.")
            .into();
    }
    if lower.contains("cache file path cannot be empty") {
        return t("Please choose a folder for the cache file before continuing.").into();
    }
    if lower.contains("cache size must be at least")
        || lower.contains("cache size too small")
        || lower.contains("too small for layout")
    {
        return t("The chosen cache size is too small. Please select at least 1 GB.").into();
    }
    if lower.contains("cannot reside on the target hdd") {
        return t("The cache can't be placed on the same drive you're speeding up. Please choose a different SSD.")
            .into();
    }
    if lower.contains("free-space guardrail")
        || lower.contains("storage full")
        || lower.contains("not enough space")
        || lower.contains("os error 112")
    {
        return t("There isn't enough free space on the selected SSD (5 GB is always kept free for safety). Try a smaller cache size or another drive.")
            .into();
    }
    if lower.contains("system/boot")
        || lower.contains("pagefile")
        || lower.contains("protected")
    {
        return t("The Windows system drive is protected and can't be used this way. Please pick a secondary drive.")
            .into();
    }
    if lower.contains("no openwincache partition found") {
        return t("No prepared OpenWinCache partition was found on that SSD. Choose a cache file instead or prepare a partition first.")
            .into();
    }
    if lower.contains("virtual cache backend") {
        return t("Please choose a real SSD drive or partition to store the cache.").into();
    }
    if lower.contains("different target disk") || lower.contains("unflushed write-back data") {
        return t("That cache file still has unsaved data for a different hard drive. Reconnect the original drive to flush it first, or choose a new cache file path.")
            .into();
    }
    if lower.contains("no longer matches the saved disk identity")
        || lower.contains("could not be found")
    {
        return t("The previously cached hard drive couldn't be found or appears to have changed. Check that the drive is connected and re-select it in the setup wizard.")
            .into();
    }
    if lower.contains("os error 32")
        || lower.contains("os error 170")
        || lower.contains("being used by another process")
        || lower.contains("sharing violation")
        || lower.contains("session_busy")
        || lower.contains("device_busy_on_session")
        || lower.contains("currently in use")
    {
        return t("The cache file or cached drive is currently in use by another program. Close any apps or Explorer windows using it and try again.")
            .into();
    }
    if lower.contains("failed to flush") || lower.contains("unflushed") {
        return t("Couldn't finish saving pending writes to the hard drive. Check that the drive is connected and try again.")
            .into();
    }
    if is_access_denied(lower) {
        return t("Administrator permissions are required to set up caching on this drive. Please restart OpenWinCache as an administrator.")
            .into();
    }
    if is_not_found(lower) {
        return t("The selected drive or folder couldn't be found. Check that the drive is connected and try again.")
            .into();
    }
    if lower.contains("iscsi")
        || lower.contains("msiscsi")
        || lower.contains("isdsc_")
        || lower.contains("address already in use")
        || lower.contains("10048")
    {
        return t("Couldn't attach the accelerated drive. Close any programs using the drive, make sure the Windows iSCSI service is running, and try again.")
            .into();
    }
    if lower.contains("load saved config") {
        return t("Your previous cache settings couldn't be read. Please run through the setup wizard to configure caching again.")
            .into();
    }
    t("Couldn't turn on caching with these settings. Check that your drives are connected and have enough free space, then try again.")
        .into()
}

fn translate_resize_error(lower: &str) -> String {
    if lower.contains("dedicated partition") {
        return t("A dedicated cache partition uses its full size and can't be resized here.").into();
    }
    if lower.contains("not configured") {
        return t("Caching isn't set up yet. Complete the setup wizard first.").into();
    }
    if lower.contains("free-space guardrail")
        || lower.contains("storage full")
        || lower.contains("not enough space")
        || lower.contains("os error 112")
    {
        return t("There isn't enough free space on the cache drive for that size (5 GB is always kept free for safety). Try a smaller cache size.")
            .into();
    }
    if lower.contains("session_busy")
        || lower.contains("device_busy_on_session")
        || lower.contains("currently in use")
        || lower.contains("os error 32")
        || lower.contains("os error 170")
        || lower.contains("sharing violation")
        || lower.contains("being used by another process")
    {
        return t("Couldn't resize the cache because files on the cached drive are currently in use. Close any apps or Explorer windows using it and try again.")
            .into();
    }
    if lower.contains("failed to flush") || lower.contains("unflushed") {
        return t("Couldn't finish saving pending writes before resizing. Make sure the hard drive is connected and try again.")
            .into();
    }
    if lower.contains("iscsi") || lower.contains("msiscsi") || lower.contains("isdsc_") {
        return t("Couldn't reattach the accelerated drive after resizing. Close any programs using the drive and try again.")
            .into();
    }
    if is_access_denied(lower) {
        return t("Administrator permissions are required to resize the cache.").into();
    }
    t("Couldn't resize the cache right now. Close any programs using the cached drive, make sure enough free space is available, and try again.")
        .into()
}

fn translate_generic_error(lower: &str) -> String {
    if is_access_denied(lower) {
        return t("Administrator permissions are required for this action. Please restart OpenWinCache as an administrator.")
            .into();
    }
    if is_not_found(lower) {
        return t("The requested drive or folder couldn't be found. Check your selection and try again.")
            .into();
    }
    t("Something went wrong while completing that action. Please try again.").into()
}

fn is_access_denied(lower: &str) -> bool {
    lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("os error 5")
        || lower.contains("administrator")
}

fn is_not_found(lower: &str) -> bool {
    lower.contains("cannot find the path")
        || lower.contains("cannot find the file")
        || lower.contains("os error 2")
        || lower.contains("os error 3")
        || lower.contains("not found")
}

/// Translates `SetupState::last_error` (persisted startup/setup error) into plain English.
pub fn translate_last_setup_error(raw: &str) -> String {
    translate_setup_error(&raw.to_ascii_lowercase())
}

/// Translates Named Pipe transport errors during a user action into plain English.
pub fn translate_transport_error(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::NotFound => {
            t("Couldn't reach the OpenWinCache service. Make sure the service is running and try again.")
                .into()
        }
        io::ErrorKind::PermissionDenied => {
            t("Permission denied while contacting the OpenWinCache service. Try running OpenWinCache as an administrator.")
                .into()
        }
        io::ErrorKind::TimedOut => {
            t("The OpenWinCache service is taking longer than expected to respond. Please try again in a moment.")
                .into()
        }
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset => {
            t("The connection to the OpenWinCache service was interrupted. Please try again.").into()
        }
        _ => {
            let lower = err.to_string().to_ascii_lowercase();
            if is_access_denied(&lower) {
                t("Permission denied while contacting the OpenWinCache service. Try running OpenWinCache as an administrator.")
                    .into()
            } else if lower.contains("os error 2") || lower.contains("cannot find") {
                t("Couldn't reach the OpenWinCache service. Make sure the service is running and try again.")
                    .into()
            } else {
                t("Lost connection to the OpenWinCache service. Make sure it's running and try again.")
                    .into()
            }
        }
    }
}

/// Translates Named Pipe polling errors while disconnected.
/// Returns `(is_error, friendly_message)` so a normal "service not started yet" state is shown
/// as informational rather than a critical error.
pub fn translate_disconnect_error(err: &io::Error) -> (bool, String) {
    match err.kind() {
        io::ErrorKind::NotFound => (
            false,
            t("Waiting for the OpenWinCache service to start…")
                .into(),
        ),
        io::ErrorKind::PermissionDenied => (
            true,
            t("Permission denied when connecting to the OpenWinCache service. Try running as administrator.")
                .into(),
        ),
        io::ErrorKind::TimedOut => (
            true,
            t("The OpenWinCache service is busy right now. Try reconnecting in a moment.").into(),
        ),
        _ => {
            let lower = err.to_string().to_ascii_lowercase();
            if lower.contains("os error 2") || lower.contains("cannot find") {
                (
                    false,
                    t("Waiting for the OpenWinCache service to start…")
                        .into(),
                )
            } else if is_access_denied(&lower) {
                (
                    true,
                    t("Permission denied when connecting to the OpenWinCache service. Try running as administrator.")
                        .into(),
                )
            } else {
                (
                    true,
                    t("Couldn't connect to the OpenWinCache service. Make sure the service is running and try again.")
                        .into(),
                )
            }
        }
    }
}

/// Translates a successful `IpcResponse::Ok` into clear, properly capitalized feedback for the UI banner.
pub fn translate_ipc_ok(req: &IpcRequest, raw: &str) -> String {
    match req {
        IpcRequest::ApplySetup(_) => t("Caching is now active.").into(),
        IpcRequest::DeactivateSetup => t("Caching has been stopped and your hard drive is back online.").into(),
        IpcRequest::DeactivateWithCleanup { delete_cache_file } => {
            if *delete_cache_file {
                t("Caching has been stopped, your hard drive is back online, and the cache file was deleted.")
                    .into()
            } else {
                t("Caching has been stopped and your hard drive is back online.").into()
            }
        }
        IpcRequest::SetProfile(p) => {
            let name = match p {
                WorkloadProfile::Balanced => t("Balanced"),
                WorkloadProfile::GamingAndApps => t("Gaming & apps"),
                WorkloadProfile::MediaAndVideo => t("Media & video"),
                WorkloadProfile::Custom => t("Custom"),
            };
            tf(t("Workload profile switched to {name}."), &[("name", name)])
        }
        IpcRequest::SetPolicy(_) => t("Performance settings saved.").into(),
        IpcRequest::SetCacheMode(m) => {
            let name = match m {
                CacheMode::WriteBack => t("Write-back"),
                CacheMode::WriteThrough => t("Write-through"),
            };
            tf(t("Caching mode switched to {name}."), &[("name", name)])
        }
        IpcRequest::AddRule(kind) => match kind {
            CacheRuleKind::ExcludeExtension(ext) => {
                let clean = ext.trim().trim_start_matches('.');
                tf(
                    t("Files with the .{clean} extension will now be excluded from caching."),
                    &[("clean", clean)],
                )
            }
            CacheRuleKind::ExcludeFolder(path) => tf(
                t("Excluded \"{path}\" from the SSD cache."),
                &[("path", path.as_str())],
            ),
            CacheRuleKind::PinFolder(path) => tf(
                t("Pinned \"{path}\" to stay in the SSD cache."),
                &[("path", path.as_str())],
            ),
        },
        IpcRequest::RemoveRule(_) => t("Rule removed.").into(),
        IpcRequest::FlushDirty => t("All pending writes have been saved to the hard drive.").into(),
        IpcRequest::ResetCache => {
            t("Cache cleared. It will refill automatically as you use the drive.").into()
        }
        IpcRequest::ResizeCache { new_size_bytes } => {
            let gb = (*new_size_bytes / GB_BYTES).max(1);
            tf(t("Cache resized to {gb} GB."), &[("gb", &gb.to_string())])
        }
        IpcRequest::TriggerPrewarm { folder } => {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("already full") || lower.contains("full of pinned") {
                t("Cache is full of pinned or actively hot data — nothing was evicted.").into()
            } else {
                tf(
                    t("Pre-warming started for \"{folder}\"."),
                    &[("folder", folder.as_str())],
                )
            }
        }
        IpcRequest::CancelPrewarm => {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("no pre-warm") {
                t("No pre-warm is currently running.").into()
            } else {
                t("Cancelling pre-warm… Everything already cached will stay in the SSD cache.").into()
            }
        }
        IpcRequest::Shutdown => t("OpenWinCache service is shutting down.").into(),
        _ => t("Changes saved.").into(),
    }
}

pub fn friendly_sandbox_launch_error(timed_out: bool) -> String {
    if timed_out {
        t("The virtual sandbox took too long to start. Please try again.").into()
    } else {
        t("Couldn't start the virtual sandbox. Make sure OpenWinCache is installed properly and try again.")
            .into()
    }
}

pub fn friendly_folder_picker_error() -> String {
    t("Couldn't open the folder browser. You can still type or paste the folder path manually.").into()
}

pub fn friendly_elevation_error() -> String {
    t("Couldn't restart OpenWinCache as an administrator. Right-click OpenWinCache and choose Run as administrator.")
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_disks() -> Vec<DiskInfo> {
        vec![DiskInfo {
            disk_number: 2,
            model: "Games HDD".into(),
            size_bytes: 2_000_000_000_000,
            is_system_or_boot: false,
            is_offline: false,
            is_virtual: true,
            drive_letters: vec!["D:".into()],
            is_ssd: false,
            bus_type: "SATA".into(),
            serial_number: "VIRT-2".into(),
            disk_guid: "gpt:22222222-2222-2222-2222-222222222222".into(),
        }]
    }

    #[test]
    fn kept_offline_error_wins_over_the_start_error() {
        let raw = "target hard drive (Disk 2, Games HDD) could not be found; \
                   target disk kept offline: the cache may hold write-back data that has not reached it yet";
        let msg = translate_last_setup_error(raw);
        assert!(msg.contains("kept offline"), "{msg}");
    }

    #[test]
    fn cached_drive_resolution_priority_and_label_fallback() {
        let disks = sample_disks();

        let mut cfg = SetupConfig {
            target_hdd_disk: 2,
            target_hdd_label: "Disk 2 — Games HDD (F:)".into(),
            target_drive_letters: vec!["e:".into()],
            ..Default::default()
        };
        assert_eq!(cached_drive_letters(&disks, Some(&cfg)), vec!["E:"]);

        cfg.target_drive_letters.clear();
        assert_eq!(cached_drive_letters(&disks, Some(&cfg)), vec!["D:"]);

        // Offline disk without drive letters falls back to label parsing
        cfg.target_hdd_disk = 9;
        cfg.target_hdd_label = "Disk 9 — Archive (F:, G:)".into();
        assert_eq!(cached_drive_letters(&disks, Some(&cfg)), vec!["F:", "G:"]);
    }

    #[test]
    fn drive_label_parser_is_tolerant() {
        assert_eq!(parse_drives_from_label("Disk 1 (D:, G:)"), vec!["D:", "G:"]);
        assert_eq!(parse_drives_from_label("Disk 1 (d:, G:\\, h:)"), vec!["D:", "G:", "H:"]);
        assert_eq!(parse_drives_from_label("Disk 1 (D: G:,)"), vec!["D:", "G:"]);
        assert!(parse_drives_from_label("Samsung (NVMe)").is_empty());
        assert!(parse_drives_from_label("Disk 1").is_empty());
    }

    #[test]
    fn validate_folder_enforces_cached_drive_only() {
        let allowed = vec!["D:".into()];
        assert_eq!(
            validate_folder_for_cached_drive(r"d:\Games\Cyberpunk", &allowed, FolderTarget::Prewarm),
            Ok(r"d:\Games\Cyberpunk".into())
        );

        let wrong = validate_folder_for_cached_drive(r"C:\Users\Test", &allowed, FolderTarget::Prewarm)
            .unwrap_err();
        assert!(wrong.contains("D:"));
        assert!(wrong.contains("C:"));
        assert!(!wrong.contains('['));

        let rel = validate_folder_for_cached_drive("Games\\Hot", &allowed, FolderTarget::Prewarm)
            .unwrap_err();
        assert!(rel.contains("full folder path"));
        assert!(rel.contains("D:\\Games"));

        let no_drive = validate_folder_for_cached_drive(r"D:\Games", &[], FolderTarget::Prewarm)
            .unwrap_err();
        assert!(no_drive.contains("drive letter"));
    }

    #[test]
    fn ipc_errors_never_leak_technical_codes_or_raw_messages() {
        let allowed = vec!["D:".into()];
        let cases = vec![
            ("prewarm_error", "folder not resolvable in this mode"),
            ("prewarm_sandbox_unsupported", "folder pre-warming is not available in sandbox mode"),
            ("prewarm_wrong_drive", "folder on C: is not on cached drive (D:)"),
            ("prewarm_invalid_path", "invalid folder path"),
            ("prewarm_not_found", "The system cannot find the path specified. (os error 3)"),
            ("prewarm_not_a_directory", "path is not a folder"),
            ("prewarm_already_running", "a pre-warm is already in progress"),
            ("setup_error", "free-space guardrail: 100 bytes free, need 200 + 300 reserved"),
            ("setup_error", "PhysicalDrive0 is protected (OS/boot/pagefile); refusing"),
            ("setup_error", "The process cannot access the file because it is being used by another process. (os error 32)"),
            ("access_denied", "administrator privileges required"),
            ("resize_error", "dedicated partition cache size is fixed to the partition size"),
            ("resize_error", "MSiSCSI LogoutIScsiTarget failed (ISDSC_DEVICE_BUSY_ON_SESSION, 0xefff0040): the cached drive is currently in use"),
            ("resize_error", "MSiSCSI LoginIScsiTargetW failed (ISDSC_TARGET_ALREADY_LOGGED_IN, code 0xefff003f)"),
            ("setup_error", "MSiSCSI LoginIScsiTargetW failed (ISDSC_TARGET_ALREADY_LOGGED_IN, code 0xefff003f)"),
            ("unknown_code_xyz", "raw internal panic detail os error 99"),
        ];

        for (code, raw) in cases {
            let msg = translate_ipc_error(code, raw, &allowed);
            assert!(!msg.is_empty());
            assert!(!msg.contains('['), "leaked bracketed code in: {msg}");
            assert!(!msg.contains("os error"), "leaked os error in: {msg}");
            assert!(!msg.contains("PhysicalDrive"), "leaked device path in: {msg}");
            assert!(!msg.contains("prewarm_error"), "leaked code name in: {msg}");
            assert!(!msg.contains("ISDSC_"), "leaked ISDSC code in: {msg}");
            assert!(!msg.contains("folder not resolvable"), "leaked raw backend message in: {msg}");
        }

        // Verify busy-session resize error does not falsely blame free space
        let busy_resize = translate_ipc_error(
            "resize_error",
            "MSiSCSI LogoutIScsiTarget failed (ISDSC_DEVICE_BUSY_ON_SESSION, 0xefff0040): the cached drive is currently in use",
            &allowed,
        );
        assert!(busy_resize.to_ascii_lowercase().contains("in use"));
        assert!(!busy_resize.to_ascii_lowercase().contains("free space"));

        // Verify specific helpful content
        let wrong = translate_ipc_error(
            "prewarm_wrong_drive",
            "folder on C: is not on cached drive (D:)",
            &allowed,
        );
        assert!(wrong.contains("D:"));
        assert!(wrong.contains("C:"));

        let sandbox = translate_ipc_error("prewarm_error", "folder not resolvable in this mode", &allowed);
        assert!(sandbox.to_ascii_lowercase().contains("sandbox"));
    }

    #[test]
    fn transport_and_disconnect_errors_are_non_technical() {
        let not_found = io::Error::new(io::ErrorKind::NotFound, r"\\.\pipe\openwincache (os error 2)");
        let (is_err, disc_msg) = translate_disconnect_error(&not_found);
        assert!(!is_err);
        assert!(!disc_msg.contains("pipe"));
        assert!(!disc_msg.contains("os error"));

        let act_msg = translate_transport_error(&not_found);
        assert!(!act_msg.contains("pipe"));
        assert!(!act_msg.contains("os error"));
    }

    #[test]
    fn all_success_notifications_are_properly_capitalized_and_friendly() {
        let requests: Vec<(IpcRequest, &str)> = vec![
            (IpcRequest::ApplySetup(SetupConfig::default()), "OpenWinCache active on iSCSI 127.0.0.1:3260"),
            (IpcRequest::DeactivateSetup, "OpenWinCache deactivated."),
            (IpcRequest::SetProfile(WorkloadProfile::Balanced), "profile set to Balanced"),
            (IpcRequest::SetProfile(WorkloadProfile::GamingAndApps), "profile set to GamingAndApps"),
            (IpcRequest::SetProfile(WorkloadProfile::MediaAndVideo), "profile set to MediaAndVideo"),
            (IpcRequest::SetPolicy(Default::default()), "policy applied (profile: Custom)"),
            (IpcRequest::SetCacheMode(CacheMode::WriteBack), "cache mode set to WriteBack"),
            (IpcRequest::SetCacheMode(CacheMode::WriteThrough), "cache mode set to WriteThrough"),
            (IpcRequest::AddRule(CacheRuleKind::ExcludeExtension(".mkv".into())), "added rule id=1"),
            (IpcRequest::AddRule(CacheRuleKind::ExcludeFolder(r"D:\Temp".into())), "added rule id=2"),
            (IpcRequest::AddRule(CacheRuleKind::PinFolder(r"D:\Games".into())), "added rule id=3"),
            (IpcRequest::RemoveRule(1), "removed rule 1"),
            (IpcRequest::FlushDirty, "flushed all dirty blocks"),
            (IpcRequest::ResetCache, "cache reset"),
            (IpcRequest::ResizeCache { new_size_bytes: 32 * GB_BYTES }, "OpenWinCache active"),
            (IpcRequest::TriggerPrewarm { folder: r"D:\Games".into() }, "Started pre-warming D:\\Games."),
            (IpcRequest::TriggerPrewarm { folder: r"D:\Games".into() }, "Cache is already full; no existing cached data was evicted."),
            (IpcRequest::CancelPrewarm, "Cancelling pre-warm…"),
            (IpcRequest::CancelPrewarm, "No pre-warm is currently running."),
        ];

        for (req, raw) in requests {
            let msg = translate_ipc_ok(&req, raw);
            let first = msg.chars().next().expect("non-empty notification");
            assert!(first.is_ascii_uppercase(), "notification must start capitalized: {msg}");
            assert!(msg.ends_with('.'), "notification must end with period: {msg}");
            assert!(!msg.contains("GamingAndApps"), "leaked enum name: {msg}");
            assert!(!msg.contains("MediaAndVideo"), "leaked enum name: {msg}");
            assert!(!msg.contains("WriteBack"), "leaked enum name: {msg}");
            assert!(!msg.contains("WriteThrough"), "leaked enum name: {msg}");
            assert!(!msg.contains("id="), "leaked internal id: {msg}");
        }
    }
}
