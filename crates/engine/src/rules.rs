//! Exclusion / pin rules, resolved to LBA byte ranges. Precedence: Exclude > Pin > Profile.

use openwincache_protocol::{extract_drive_letter, normalize_drive_letter, CacheRule, CacheRuleKind};
use parking_lot::RwLock;
use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceW, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    None,
    Pin,
    Exclude,
}

/// Structured validation error returned when resolving a folder for pre-warming or folder rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrewarmError {
    /// Folder path is empty, relative, UNC, or missing a drive letter.
    InvalidPath,
    /// Folder resides on `actual_drive`, which is not one of the cached drive(s).
    WrongDrive { actual_drive: String, allowed_drives: Vec<String> },
    /// The cached drive has no mounted drive letter assigned.
    NoDriveLetter,
    /// Sandbox mode uses virtual disks without a mounted NTFS filesystem.
    SandboxMode,
    /// Folder does not exist on the cached drive.
    FolderNotFound,
    /// Path points to a file rather than a folder.
    NotADirectory,
}

impl fmt::Display for PrewarmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrewarmError::InvalidPath => write!(f, "invalid folder path"),
            PrewarmError::WrongDrive { actual_drive, allowed_drives } => write!(
                f,
                "folder on {actual_drive} is not on cached drive ({})",
                allowed_drives.join(", ")
            ),
            PrewarmError::NoDriveLetter => write!(f, "cached drive has no drive letter assigned"),
            PrewarmError::SandboxMode => write!(f, "folder pre-warming is not available in sandbox mode"),
            PrewarmError::FolderNotFound => write!(f, "folder does not exist"),
            PrewarmError::NotADirectory => write!(f, "path is not a folder"),
        }
    }
}

impl std::error::Error for PrewarmError {}

/// Set of merged half-open byte ranges.
#[derive(Default, Clone, Debug)]
pub struct IntervalSet(BTreeMap<u64, u64>);

impl IntervalSet {
    pub fn insert(&mut self, mut s: u64, mut e: u64) {
        if e <= s {
            return;
        }
        // merge with a predecessor that overlaps/touches
        if let Some((&ps, &pe)) = self.0.range(..=s).next_back() {
            if pe >= s {
                s = ps;
                e = e.max(pe);
            }
        }
        let overlapped: Vec<u64> = self.0.range(s..=e).map(|(&k, _)| k).collect();
        for k in overlapped {
            let v = self.0.remove(&k).unwrap();
            e = e.max(v);
        }
        self.0.insert(s, e);
    }
    pub fn overlaps(&self, s: u64, e: u64) -> bool {
        if e <= s {
            return false;
        }
        if let Some((_, &pe)) = self.0.range(..=s).next_back() {
            if pe > s {
                return true;
            }
        }
        self.0.range(s..e).next().is_some()
    }
    pub fn ranges(&self) -> Vec<(u64, u64)> {
        self.0.iter().map(|(&s, &e)| (s, e)).collect()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Default)]
struct Inner {
    rules: Vec<CacheRule>,
    next_id: u64,
    rule_extents: HashMap<u64, Vec<(u64, u64)>>,
    virtual_extents: Vec<(u64, u64, RuleAction)>,
    virtual_folders: HashMap<String, Vec<(u64, u64)>>,
    exclude: IntervalSet,
    pin: IntervalSet,
    /// Mounted NTFS volumes belonging to the cached drive: `(normalized_drive_letter, root_path, partition_offset)`.
    volumes: Vec<(String, PathBuf, u64)>,
    /// Normalized uppercase drive letters (e.g. `["D:"]`) belonging to the cached drive.
    allowed_drives: Vec<String>,
    sandbox_mode: bool,
}

impl Inner {
    fn rebuild(&mut self) {
        let mut ex = IntervalSet::default();
        let mut pin = IntervalSet::default();
        for r in self.rules.iter().filter(|r| r.enabled) {
            let target = match r.kind {
                CacheRuleKind::PinFolder(_) => &mut pin,
                _ => &mut ex,
            };
            if let Some(v) = self.rule_extents.get(&r.id) {
                for &(s, e) in v {
                    target.insert(s, e);
                }
            }
        }
        for &(s, l, a) in &self.virtual_extents {
            match a {
                RuleAction::Exclude => ex.insert(s, s + l),
                RuleAction::Pin => pin.insert(s, s + l),
                RuleAction::None => {}
            }
        }
        self.exclude = ex;
        self.pin = pin;
    }
}

pub struct RuleEngine {
    inner: RwLock<Inner>,
    /// Lock-free mirror of whether any active Exclude/Pin intervals exist (fast-paths `action_for`).
    has_active_intervals: AtomicBool,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    pub fn new() -> Self {
        RuleEngine {
            inner: RwLock::new(Inner { next_id: 1, ..Default::default() }),
            has_active_intervals: AtomicBool::new(false),
        }
    }

    fn sync_active_flag(&self, g: &Inner) {
        self.has_active_intervals
            .store(!g.exclude.is_empty() || !g.pin.is_empty(), Ordering::Release);
    }

    /// Marks whether this rule engine belongs to a sandbox (virtual-only) cache instance.
    pub fn set_sandbox_mode(&self, sandbox: bool) {
        self.inner.write().sandbox_mode = sandbox;
    }

    /// Real NTFS volume root (e.g. `D:\`) used to resolve rules to extents; `None` in the sandbox.
    pub fn set_volume(&self, root: Option<PathBuf>, partition_offset: u64) {
        match root {
            Some(r) => self.set_volumes(vec![(r, partition_offset)]),
            None => {
                let mut g = self.inner.write();
                g.volumes.clear();
                g.allowed_drives.clear();
            }
        }
    }

    /// Registers all mounted NTFS volumes belonging to the cached drive.
    pub fn set_volumes(&self, volumes: Vec<(PathBuf, u64)>) {
        let mut g = self.inner.write();
        g.volumes.clear();
        g.allowed_drives.clear();
        for (root, offset) in volumes {
            if let Some(drive) = extract_drive_letter(&root.to_string_lossy()) {
                if !g.allowed_drives.contains(&drive) {
                    g.allowed_drives.push(drive.clone());
                }
                g.volumes.push((drive, root, offset));
            }
        }
    }

    /// Sets the normalized drive letters belonging to the cached drive (used for validation
    /// even when no real NTFS volume is mounted, e.g. in sandbox mode).
    pub fn set_allowed_drives(&self, drives: Vec<String>) {
        let mut g = self.inner.write();
        let mut norm = Vec::new();
        for d in drives {
            if let Some(letter) = normalize_drive_letter(&d) {
                if !norm.contains(&letter) {
                    norm.push(letter);
                }
            }
        }
        g.allowed_drives = norm;
    }

    /// Returns the normalized drive letters belonging to the cached drive.
    pub fn allowed_drives(&self) -> Vec<String> {
        self.inner.read().allowed_drives.clone()
    }

    /// Validates that `folder` is an absolute path residing on one of the cached drive letters.
    pub fn validate_folder_drive(&self, folder: &str) -> Result<String, PrewarmError> {
        let g = self.inner.read();
        let drive = extract_drive_letter(folder).ok_or(PrewarmError::InvalidPath)?;
        // No registered cached drive means no folder can be valid (consistent with
        // `resolve_prewarm_source`, which fails without volumes).
        if g.allowed_drives.is_empty() {
            return Err(PrewarmError::NoDriveLetter);
        }
        if !g.allowed_drives.contains(&drive) {
            return Err(PrewarmError::WrongDrive {
                actual_drive: drive,
                allowed_drives: g.allowed_drives.clone(),
            });
        }
        Ok(drive)
    }

    pub fn add_rule(&self, kind: CacheRuleKind) -> CacheRule {
        self.add_rule_with_cancel(kind, &AtomicBool::new(false))
    }

    /// Adds a rule. The filesystem walk that resolves its extents runs WITHOUT the rule lock, so
    /// cache I/O (`action_for`) is never stalled by a large folder or extension rule.
    pub fn add_rule_with_cancel(&self, kind: CacheRuleKind, cancel: &AtomicBool) -> CacheRule {
        let (rule, volumes) = {
            let mut g = self.inner.write();
            let id = g.next_id;
            g.next_id += 1;
            let rule = CacheRule { id, kind, enabled: true };
            g.rules.push(rule.clone());
            (rule, g.volumes.clone())
        };
        let extents = resolve_rule_volumes(&volumes, &rule.kind, cancel);
        let mut g = self.inner.write();
        // The rule may have been removed while it was being resolved.
        if g.rules.iter().any(|r| r.id == rule.id) {
            g.rule_extents.insert(rule.id, extents);
            g.rebuild();
            self.sync_active_flag(&g);
        }
        rule
    }

    pub fn remove_rule(&self, id: u64) -> bool {
        let mut g = self.inner.write();
        let before = g.rules.len();
        g.rules.retain(|r| r.id != id);
        g.rule_extents.remove(&id);
        g.rebuild();
        self.sync_active_flag(&g);
        g.rules.len() != before
    }

    pub fn set_enabled(&self, id: u64, enabled: bool) -> bool {
        let mut g = self.inner.write();
        let mut found = false;
        for r in g.rules.iter_mut().filter(|r| r.id == id) {
            r.enabled = enabled;
            found = true;
        }
        g.rebuild();
        self.sync_active_flag(&g);
        found
    }

    pub fn list_rules(&self) -> Vec<CacheRule> {
        self.inner.read().rules.clone()
    }

    /// Re-resolves all rules (e.g. after USN journal changes).
    pub fn refresh(&self) {
        let never = AtomicBool::new(false);
        self.refresh_with_cancel(&never);
    }

    /// Re-resolves all rules without holding the rule lock during filesystem walks, aborting
    /// promptly if `cancel` becomes `true` (e.g. during service shutdown).
    pub fn refresh_with_cancel(&self, cancel: &AtomicBool) {
        let (volumes, ids): (Vec<(String, PathBuf, u64)>, Vec<(u64, CacheRuleKind)>) = {
            let g = self.inner.read();
            if g.volumes.is_empty() || g.rules.is_empty() {
                return;
            }
            (
                g.volumes.clone(),
                g.rules.iter().map(|r| (r.id, r.kind.clone())).collect(),
            )
        };
        let mut resolved: Vec<(u64, Vec<(u64, u64)>)> = Vec::with_capacity(ids.len());
        for (id, kind) in ids {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let e = resolve_rule_volumes(&volumes, &kind, cancel);
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            resolved.push((id, e));
        }
        let mut g = self.inner.write();
        for (id, e) in resolved {
            if g.rules.iter().any(|r| r.id == id) {
                g.rule_extents.insert(id, e);
            }
        }
        g.rebuild();
        self.sync_active_flag(&g);
    }

    /// Sandbox / unit-test helper: pretend a file occupies `[start, start+len)`.
    pub fn register_virtual_extent(&self, start: u64, len: u64, action: RuleAction) {
        let mut g = self.inner.write();
        g.virtual_extents.push((start, len, action));
        g.rebuild();
        self.sync_active_flag(&g);
    }

    pub fn clear_virtual_extents(&self) {
        let mut g = self.inner.write();
        g.virtual_extents.clear();
        g.virtual_folders.clear();
        g.rebuild();
        self.sync_active_flag(&g);
    }

    pub fn register_virtual_folder(&self, folder: &str, extents: Vec<(u64, u64)>) {
        self.inner.write().virtual_folders.insert(folder.to_string(), extents);
    }

    /// Strongest action affecting `[start, start+len)`: Exclude > Pin > None.
    pub fn action_for(&self, start: u64, len: u64) -> RuleAction {
        if !self.has_active_intervals.load(Ordering::Acquire) {
            return RuleAction::None;
        }
        let g = self.inner.read();
        let e = start + len;
        if g.exclude.overlaps(start, e) {
            RuleAction::Exclude
        } else if g.pin.overlaps(start, e) {
            RuleAction::Pin
        } else {
            RuleAction::None
        }
    }

    pub fn pinned_ranges(&self) -> Vec<(u64, u64)> {
        self.inner.read().pin.ranges()
    }

    /// Validates `folder` immediately and returns either virtual extents or a validated real NTFS root
    /// ready for background scanning, without performing the directory walk yet.
    pub fn resolve_prewarm_source(&self, folder: &str) -> io::Result<PrewarmSource> {
        let g = self.inner.read();
        let trimmed = folder.trim();
        if let Some(v) = g.virtual_folders.get(trimmed) {
            return Ok(PrewarmSource::Virtual { extents: v.clone() });
        }
        let drive = extract_drive_letter(trimmed)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, PrewarmError::InvalidPath))?;

        if !g.allowed_drives.is_empty() && !g.allowed_drives.contains(&drive) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                PrewarmError::WrongDrive {
                    actual_drive: drive,
                    allowed_drives: g.allowed_drives.clone(),
                },
            ));
        }

        if let Some((_, _, off)) = g.volumes.iter().find(|(vol_drive, _, _)| *vol_drive == drive) {
            let path = Path::new(trimmed);
            if !path.exists() {
                return Err(io::Error::new(io::ErrorKind::NotFound, PrewarmError::FolderNotFound));
            }
            if !path.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    PrewarmError::NotADirectory,
                ));
            }
            // Guard against junctions/symlinks that point off the cached drive, and scan the
            // resolved path (not the original one) so the check and the walk agree.
            let canon = std::fs::canonicalize(path)?;
            let canon_drive = extract_drive_letter(&canon.to_string_lossy())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, PrewarmError::InvalidPath))?;
            if canon_drive != drive {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    PrewarmError::WrongDrive {
                        actual_drive: canon_drive,
                        allowed_drives: g.allowed_drives.clone(),
                    },
                ));
            }
            let cluster = cluster_size(path)?;
            return Ok(PrewarmSource::Real {
                path: canon,
                part_offset: *off,
                cluster_size: cluster,
            });
        }

        if g.sandbox_mode {
            return Err(io::Error::new(io::ErrorKind::Unsupported, PrewarmError::SandboxMode));
        }
        if g.volumes.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, PrewarmError::NoDriveLetter));
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            PrewarmError::WrongDrive {
                actual_drive: drive,
                allowed_drives: g.allowed_drives.clone(),
            },
        ))
    }

    /// Snapshots enabled path/extension rules so background scanners can filter files without
    /// holding the `RuleEngine` lock.
    pub fn path_rule_matcher(&self) -> PathRuleMatcher {
        let g = self.inner.read();
        PathRuleMatcher::from_rules(&g.rules)
    }

    /// Extents `(start, len)` of all files below `folder` (for pre-warming).
    pub fn folder_extents(&self, folder: &str) -> io::Result<Vec<(u64, u64)>> {
        match self.resolve_prewarm_source(folder)? {
            PrewarmSource::Virtual { extents } => Ok(extents),
            PrewarmSource::Real { path, part_offset, cluster_size } => {
                Ok(walk_extents(&path, part_offset, cluster_size, &|_| true))
            }
        }
    }
}

/// Validated target for pre-warming returned by [`RuleEngine::resolve_prewarm_source`].
#[derive(Clone, Debug)]
pub enum PrewarmSource {
    Virtual { extents: Vec<(u64, u64)> },
    Real { path: PathBuf, part_offset: u64, cluster_size: u64 },
}

/// Snapshot of enabled Exclude/Pin rules for lock-free path matching during folder scanning.
#[derive(Clone, Debug, Default)]
pub struct PathRuleMatcher {
    exclude_exts: Vec<String>,
    exclude_dirs: Vec<String>,
    pin_dirs: Vec<String>,
}

fn normalize_win_path(p: &str) -> String {
    let trimmed = p.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let mut s = stripped.replace('/', "\\").to_ascii_lowercase();
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

fn path_under_dir(norm_path: &str, norm_dir: &str) -> bool {
    if norm_dir.is_empty() {
        return false;
    }
    if norm_path == norm_dir {
        return true;
    }
    if norm_dir.ends_with('\\') {
        norm_path.starts_with(norm_dir)
    } else {
        norm_path.starts_with(norm_dir)
            && norm_path.as_bytes().get(norm_dir.len()) == Some(&b'\\')
    }
}

impl PathRuleMatcher {
    pub fn from_rules(rules: &[CacheRule]) -> Self {
        let mut m = PathRuleMatcher::default();
        for r in rules.iter().filter(|r| r.enabled) {
            match &r.kind {
                CacheRuleKind::ExcludeExtension(ext) => {
                    let clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
                    if !clean.is_empty() {
                        m.exclude_exts.push(clean);
                    }
                }
                CacheRuleKind::ExcludeFolder(dir) => {
                    let norm = normalize_win_path(dir);
                    if !norm.is_empty() {
                        m.exclude_dirs.push(norm);
                    }
                }
                CacheRuleKind::PinFolder(dir) => {
                    let norm = normalize_win_path(dir);
                    if !norm.is_empty() {
                        m.pin_dirs.push(norm);
                    }
                }
            }
        }
        m
    }

    pub fn is_dir_excluded(&self, path: &Path) -> bool {
        if self.exclude_dirs.is_empty() {
            return false;
        }
        let norm = normalize_win_path(&path.to_string_lossy());
        self.exclude_dirs.iter().any(|d| path_under_dir(&norm, d))
    }

    pub fn is_file_excluded(&self, path: &Path) -> bool {
        if !self.exclude_exts.is_empty() {
            if let Some(ext) = path.extension() {
                let ext_l = ext.to_string_lossy().to_ascii_lowercase();
                if self.exclude_exts.iter().any(|e| e == &ext_l) {
                    return true;
                }
            }
        }
        self.is_dir_excluded(path)
    }

    pub fn is_pinned(&self, path: &Path) -> bool {
        if self.pin_dirs.is_empty() {
            return false;
        }
        let norm = normalize_win_path(&path.to_string_lossy());
        self.pin_dirs.iter().any(|d| path_under_dir(&norm, d))
    }
}

/// A candidate file discovered during pre-warm scanning, ranked by HDD→SSD caching efficiency.
#[derive(Clone, Debug)]
pub struct PrewarmCandidateFile {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub pinned: bool,
    /// Lower tier = higher HDD seek-avoidance value per byte of cache space (0 = highest).
    pub tier: u8,
}

/// Result of scanning a folder for pre-warm candidates.
#[derive(Clone, Debug, Default)]
pub struct PrewarmScanResult {
    pub files: Vec<PrewarmCandidateFile>,
    pub files_scanned: u64,
    pub files_excluded: u64,
    pub total_candidate_bytes: u64,
    pub cancelled: bool,
}

/// Classifies a file into an HDD→SSD efficiency tier (lower = higher speedup per cached byte):
/// - `0`: Explicitly covered by a Pin folder rule.
/// - `1`: High random-I/O value (executables, libraries, shaders, scripts, configs, databases,
///        indices) or small non-streaming files (<= 4 MiB) where HDD seek overhead dominates.
/// - `2`: Medium general data/assets (<= 256 MiB, non-streaming).
/// - `3`: Streaming media, disk images, compressed archives, or huge monolithic files (> 256 MiB).
pub fn classify_file_efficiency(path: &Path, size_bytes: u64, pinned: bool) -> u8 {
    if pinned {
        return 0;
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    const STREAMING_OR_ARCHIVE_EXTS: &[&str] = &[
        "mkv", "mp4", "avi", "mov", "m4v", "webm", "wmv", "ts", "m2ts", "mpg", "mpeg", "flv",
        "flac", "wav", "mp3", "ogg", "aac", "m4a", "opus",
        "iso", "img", "vhd", "vhdx", "vmdk", "qcow2",
        "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "zst", "bak",
    ];
    if STREAMING_OR_ARCHIVE_EXTS.contains(&ext.as_str()) {
        return 3;
    }

    const HIGH_VALUE_EXTS: &[&str] = &[
        "exe", "dll", "sys", "pyd", "so", "ocx", "cpl", "drv",
        "ini", "cfg", "conf", "json", "xml", "yaml", "yml", "toml", "manifest",
        "db", "sqlite", "sqlite3", "ldb", "idx", "toc", "cat", "dat", "bin",
        "cso", "spv", "hlsl", "glsl", "fx", "shader", "pso", "ushaderbytecode",
        "lua", "luac", "py", "pyc", "js", "ts", "cs", "rs", "h", "hpp", "c", "cpp",
        "esm", "esp", "esl", "bsa", "ba2", "vpk", "pak", "ucas", "utoc",
        "ttf", "otf", "woff", "woff2",
    ];

    const SMALL_FILE_THRESHOLD: u64 = 4 * 1024 * 1024; // 4 MiB
    const LARGE_FILE_THRESHOLD: u64 = 256 * 1024 * 1024; // 256 MiB

    if size_bytes <= SMALL_FILE_THRESHOLD {
        return 1;
    }
    if size_bytes > LARGE_FILE_THRESHOLD {
        return 3;
    }
    if HIGH_VALUE_EXTS.contains(&ext.as_str()) && size_bytes <= 64 * 1024 * 1024 {
        return 1;
    }
    2
}

/// Recursively walks `dir`, skips excluded folders/files, classifies files by caching efficiency,
/// and returns them sorted by `(tier, size_bytes)` (highest seek-avoidance value per byte first).
pub fn scan_prewarm_candidates<F>(
    dir: &Path,
    matcher: &PathRuleMatcher,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> PrewarmScanResult
where
    F: FnMut(u64, u64),
{
    let mut res = PrewarmScanResult::default();
    if matcher.is_dir_excluded(dir) {
        return res;
    }
    let mut stack = vec![dir.to_path_buf()];
    let mut since_report = 0u64;

    while let Some(d) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            res.cancelled = true;
            return res;
        }
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for ent in rd.flatten() {
            if cancel.load(Ordering::Relaxed) {
                res.cancelled = true;
                return res;
            }
            let Ok(ft) = ent.file_type() else { continue };
            let p = ent.path();
            if ft.is_dir() {
                if !matcher.is_dir_excluded(&p) {
                    stack.push(p);
                }
            } else if ft.is_file() {
                res.files_scanned += 1;
                since_report += 1;
                if matcher.is_file_excluded(&p) {
                    res.files_excluded += 1;
                } else if let Ok(meta) = ent.metadata() {
                    let size = meta.len();
                    if size > 0 {
                        let pinned = matcher.is_pinned(&p);
                        let tier = classify_file_efficiency(&p, size, pinned);
                        res.total_candidate_bytes = res.total_candidate_bytes.saturating_add(size);
                        res.files.push(PrewarmCandidateFile {
                            path: p,
                            size_bytes: size,
                            pinned,
                            tier,
                        });
                        if res.files.len() >= MAX_PREWARM_CANDIDATES {
                            stack.clear();
                            break;
                        }
                    }
                }
                if since_report >= 64 {
                    since_report = 0;
                    on_progress(res.files_scanned, res.files_excluded);
                }
            }
        }
    }

    on_progress(res.files_scanned, res.files_excluded);
    // Prioritize highest-efficiency tiers, and smallest files first within each tier
    // (maximizing HDD seeks eliminated per MiB of SSD cache space).
    res.files.sort_unstable_by_key(|f| (f.tier, f.size_bytes));
    res
}

fn resolve_rule_volumes(
    volumes: &[(String, PathBuf, u64)],
    kind: &CacheRuleKind,
    cancel: &AtomicBool,
) -> Vec<(u64, u64)> {
    if volumes.is_empty() || cancel.load(Ordering::Relaxed) {
        return vec![];
    }
    let ranges = match kind {
        CacheRuleKind::ExcludeExtension(ext) => {
            let want = ext.trim_start_matches('.').to_ascii_lowercase();
            let mut all = Vec::new();
            for (_, root, off) in volumes {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(cluster) = cluster_size(root) else { continue };
                all.extend(walk_extents_cancellable(
                    root,
                    *off,
                    cluster,
                    &|p: &Path| {
                        p.extension()
                            .is_some_and(|e| e.to_string_lossy().to_ascii_lowercase() == want)
                    },
                    cancel,
                ));
            }
            all
        }
        CacheRuleKind::ExcludeFolder(p) | CacheRuleKind::PinFolder(p) => {
            let trimmed = p.trim();
            let Some(drive) = extract_drive_letter(trimmed) else { return vec![] };
            let Some((_, _, off)) = volumes.iter().find(|(vd, _, _)| *vd == drive) else {
                return vec![];
            };
            let path = Path::new(trimmed);
            // Walk the resolved path, and only if it stays on the rule's drive.
            let Ok(canon) = std::fs::canonicalize(path) else { return vec![] };
            if extract_drive_letter(&canon.to_string_lossy()).as_deref() != Some(drive.as_str()) {
                return vec![];
            }
            let Ok(cluster) = cluster_size(path) else { return vec![] };
            walk_extents_cancellable(&canon, *off, cluster, &|_| true, cancel)
        }
    };
    ranges.into_iter().map(|(s, l)| (s, s + l)).collect()
}

/// Upper bound for extents collected by one folder/extension walk (memory bound of the service).
const MAX_WALK_EXTENTS: usize = 4_000_000;
/// Upper bound for pre-warm candidate files collected by one scan.
const MAX_PREWARM_CANDIDATES: usize = 1_000_000;

fn walk_extents(dir: &Path, part_off: u64, cluster: u64, filter: &dyn Fn(&Path) -> bool) -> Vec<(u64, u64)> {
    let never = AtomicBool::new(false);
    walk_extents_cancellable(dir, part_off, cluster, filter, &never)
}

fn walk_extents_cancellable(
    dir: &Path,
    part_off: u64,
    cluster: u64,
    filter: &dyn Fn(&Path) -> bool,
    cancel: &AtomicBool,
) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for ent in rd.flatten() {
            if cancel.load(Ordering::Relaxed) {
                return out;
            }
            let Ok(ft) = ent.file_type() else { continue };
            let p = ent.path();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() && filter(&p) {
                if let Ok(ex) = query_file_extents(&p, cluster) {
                    out.extend(ex.into_iter().filter_map(|(o, l)| o.checked_add(part_off).map(|o| (o, l))));
                }
                if out.len() >= MAX_WALK_EXTENTS {
                    return out;
                }
            }
        }
    }
    out
}

fn cluster_size(path: &Path) -> io::Result<u64> {
    let root: String = {
        let s = path.to_string_lossy();
        let b = s.as_bytes();
        if b.len() >= 2 && b[1] == b':' { format!("{}:\\", &s[..1]) } else { s.to_string() }
    };
    let w: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    let (mut spc, mut bps, mut _free, mut _total) = (0u32, 0u32, 0u32, 0u32);
    unsafe { GetDiskFreeSpaceW(PCWSTR(w.as_ptr()), Some(&mut spc), Some(&mut bps), Some(&mut _free), Some(&mut _total)) }
        .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))?;
    Ok(spc as u64 * bps as u64)
}

const FSCTL_GET_RETRIEVAL_POINTERS: u32 = 0x0009_0073;
const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const ERROR_MORE_DATA: i32 = 234;

fn open_attr(path: &Path) -> io::Result<HANDLE> {
    let w: Vec<u16> = path.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_BACKUP_SEMANTICS.0),
            HANDLE::default(),
        )
    }
    .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))
}

/// File-to-volume extents via `FSCTL_GET_RETRIEVAL_POINTERS`: `(volume byte offset, length)`.
pub fn query_file_extents(path: &Path, cluster: u64) -> io::Result<Vec<(u64, u64)>> {
    let h = open_attr(path)?;
    let mut result = Vec::new();
    let mut start_vcn: i64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let out = loop {
        let input = start_vcn.to_le_bytes();
        let mut ret = 0u32;
        let r = unsafe {
            DeviceIoControl(
                h,
                FSCTL_GET_RETRIEVAL_POINTERS,
                Some(input.as_ptr() as *const c_void),
                8,
                Some(buf.as_mut_ptr() as *mut c_void),
                buf.len() as u32,
                Some(&mut ret),
                None,
            )
        };
        let more = match &r {
            Ok(()) => false,
            Err(e) if (e.code().0 & 0xFFFF) == ERROR_MORE_DATA => true,
            Err(e) => break Err(io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32)),
        };
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "malformed retrieval pointers");
        let ret = (ret as usize).min(buf.len());
        if ret < 16 {
            break if more { Err(bad()) } else { Ok(()) };
        }
        // Only entries fully inside the returned bytes are valid (ERROR_MORE_DATA may truncate).
        let count = (u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize).min((ret - 16) / 16);
        let mut vcn = i64::from_le_bytes(buf[8..16].try_into().unwrap());
        let mut malformed = false;
        for i in 0..count {
            let o = 16 + i * 16;
            let next = i64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
            let lcn = i64::from_le_bytes(buf[o + 8..o + 16].try_into().unwrap());
            let Some(clusters) = next.checked_sub(vcn).filter(|d| *d > 0) else {
                malformed = true;
                break;
            };
            if lcn >= 0 {
                match ((lcn as u64).checked_mul(cluster), (clusters as u64).checked_mul(cluster)) {
                    (Some(off), Some(len)) => result.push((off, len)),
                    _ => {
                        malformed = true;
                        break;
                    }
                }
            }
            vcn = next;
        }
        if malformed {
            break Err(bad());
        }
        if !more {
            break Ok(());
        }
        // ERROR_MORE_DATA without progress would re-issue the same query forever.
        if vcn <= start_vcn {
            break Err(bad());
        }
        start_vcn = vcn;
    };
    unsafe {
        let _ = CloseHandle(h);
    }
    out.map(|_| result)
}

fn open_volume_read(path: &str) -> io::Result<HANDLE> {
    let w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            0x8000_0000, // GENERIC_READ (required for volume-level FSCTLs such as FSCTL_QUERY_USN_JOURNAL)
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsnState {
    pub journal_id: u64,
    pub next_usn: i64,
}

/// Queries the NTFS USN change journal on an already-open volume `HANDLE` (opened with at least
/// `GENERIC_READ`).
pub fn query_usn_journal_handle(h: HANDLE) -> io::Result<UsnState> {
    let mut out = [0u8; 80];
    let mut ret = 0u32;
    let r = unsafe {
        DeviceIoControl(
            h,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(out.as_mut_ptr() as *mut c_void),
            out.len() as u32,
            Some(&mut ret),
            None,
        )
    };
    r.map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))?;
    Ok(UsnState {
        journal_id: u64::from_le_bytes(out[0..8].try_into().unwrap()),
        next_usn: i64::from_le_bytes(out[16..24].try_into().unwrap()),
    })
}

/// Queries the volume's NTFS USN change journal position; a changed `next_usn` means rules
/// should be re-resolved with [`RuleEngine::refresh`].
pub fn poll_usn_journal(volume_root: &str) -> io::Result<UsnState> {
    let v = format!(r"\\.\{}", volume_root.trim_end_matches('\\'));
    let h = open_volume_read(&v)?;
    let res = query_usn_journal_handle(h);
    unsafe {
        let _ = CloseHandle(h);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_set_merges() {
        let mut s = IntervalSet::default();
        s.insert(10, 20);
        s.insert(30, 40);
        s.insert(20, 30);
        assert_eq!(s.ranges(), vec![(10, 40)]);
        s.insert(5, 12);
        assert_eq!(s.ranges(), vec![(5, 40)]);
        assert!(s.overlaps(39, 50));
        assert!(!s.overlaps(40, 50));
        assert!(!s.overlaps(0, 5));
        assert!(s.overlaps(0, 6));
    }

    #[test]
    fn exclude_beats_pin_beats_none() {
        let r = RuleEngine::new();
        r.register_virtual_extent(0, 100, RuleAction::Pin);
        r.register_virtual_extent(50, 100, RuleAction::Exclude);
        assert_eq!(r.action_for(0, 10), RuleAction::Pin);
        assert_eq!(r.action_for(60, 10), RuleAction::Exclude);
        assert_eq!(r.action_for(40, 20), RuleAction::Exclude); // spans both
        assert_eq!(r.action_for(200, 10), RuleAction::None);
        r.clear_virtual_extents();
        assert_eq!(r.action_for(60, 10), RuleAction::None);
    }

    #[test]
    fn rule_lifecycle() {
        let r = RuleEngine::new();
        let a = r.add_rule(CacheRuleKind::ExcludeExtension("mkv".into()));
        let b = r.add_rule(CacheRuleKind::PinFolder("D:\\Games".into()));
        assert_eq!(r.list_rules().len(), 2);
        assert!(r.set_enabled(a.id, false));
        assert!(!r.list_rules()[0].enabled);
        assert!(r.remove_rule(b.id));
        assert!(!r.remove_rule(b.id));
        assert_eq!(r.list_rules().len(), 1);
        assert!(r.folder_extents("D:\\Nope").is_err());
        r.register_virtual_folder("D:\\Games", vec![(0, 4096)]);
        assert_eq!(r.folder_extents("D:\\Games").unwrap(), vec![(0, 4096)]);
    }

    #[test]
    fn prewarm_enforces_cached_drive_and_sandbox_errors() {
        let r = RuleEngine::new();
        r.set_sandbox_mode(true);
        r.set_allowed_drives(vec!["d:".into()]);

        // Relative or UNC path -> InvalidPath
        let e = r.folder_extents("relative\\folder").unwrap_err();
        assert_eq!(e.get_ref().and_then(|x| x.downcast_ref::<PrewarmError>()), Some(&PrewarmError::InvalidPath));
        let e = r.folder_extents(r"\\server\share\dir").unwrap_err();
        assert_eq!(e.get_ref().and_then(|x| x.downcast_ref::<PrewarmError>()), Some(&PrewarmError::InvalidPath));

        // Wrong drive -> WrongDrive (even in sandbox mode!)
        let e = r.folder_extents(r"C:\Users\Test").unwrap_err();
        assert_eq!(
            e.get_ref().and_then(|x| x.downcast_ref::<PrewarmError>()),
            Some(&PrewarmError::WrongDrive {
                actual_drive: "C:".into(),
                allowed_drives: vec!["D:".into()],
            })
        );

        // Right drive in sandbox mode -> SandboxMode
        let e = r.folder_extents(r"d:\Games\Hot").unwrap_err();
        assert_eq!(e.get_ref().and_then(|x| x.downcast_ref::<PrewarmError>()), Some(&PrewarmError::SandboxMode));

        // Production mode with real volume set -> rejects wrong drive, non-existent folder, and non-directory
        let tmp = tempfile::tempdir().unwrap();
        let tmp_drive = extract_drive_letter(&tmp.path().to_string_lossy()).unwrap();
        let other_drive = if tmp_drive == "Z:" { "Y:" } else { "Z:" };
        let prod = RuleEngine::new();
        prod.set_sandbox_mode(false);
        prod.set_volume(Some(PathBuf::from(format!("{tmp_drive}\\"))), 1024 * 1024);

        let e = prod.folder_extents(&format!("{other_drive}\\Something")).unwrap_err();
        assert_eq!(
            e.get_ref().and_then(|x| x.downcast_ref::<PrewarmError>()),
            Some(&PrewarmError::WrongDrive {
                actual_drive: other_drive.into(),
                allowed_drives: vec![tmp_drive.clone()],
            })
        );

        let missing = tmp.path().join("does_not_exist_12345");
        let e = prod.folder_extents(&missing.to_string_lossy()).unwrap_err();
        assert_eq!(e.get_ref().and_then(|x| x.downcast_ref::<PrewarmError>()), Some(&PrewarmError::FolderNotFound));

        let file_path = tmp.path().join("sample.txt");
        std::fs::write(&file_path, b"hello").unwrap();
        let e = prod.folder_extents(&file_path.to_string_lossy()).unwrap_err();
        assert_eq!(e.get_ref().and_then(|x| x.downcast_ref::<PrewarmError>()), Some(&PrewarmError::NotADirectory));
    }

    #[test]
    fn efficiency_ranking_and_path_rules_prioritize_seek_heavy_files() {
        let tmp = tempfile::tempdir().unwrap();
        let sub_excl = tmp.path().join("Excluded");
        let sub_pin = tmp.path().join("Hot");
        std::fs::create_dir_all(&sub_excl).unwrap();
        std::fs::create_dir_all(&sub_pin).unwrap();

        std::fs::write(sub_excl.join("skip.dll"), vec![0u8; 4096]).unwrap();
        std::fs::write(sub_pin.join("pinned.pak"), vec![0u8; 32 * 1024]).unwrap();
        std::fs::write(tmp.path().join("tiny.ini"), vec![0u8; 1024]).unwrap();
        std::fs::write(tmp.path().join("game.exe"), vec![0u8; 16 * 1024]).unwrap();
        std::fs::write(tmp.path().join("movie.mkv"), vec![0u8; 8192]).unwrap();
        std::fs::write(tmp.path().join("ignored.tmp"), vec![0u8; 2048]).unwrap();

        let rules = vec![
            CacheRule { id: 1, kind: CacheRuleKind::ExcludeExtension("tmp".into()), enabled: true },
            CacheRule {
                id: 2,
                kind: CacheRuleKind::ExcludeFolder(sub_excl.to_string_lossy().into()),
                enabled: true,
            },
            CacheRule {
                id: 3,
                kind: CacheRuleKind::PinFolder(sub_pin.to_string_lossy().into()),
                enabled: true,
            },
        ];
        let matcher = PathRuleMatcher::from_rules(&rules);
        let cancel = AtomicBool::new(false);
        let scan = scan_prewarm_candidates(tmp.path(), &matcher, &cancel, |_, _| {});
        assert!(!scan.cancelled);
        assert_eq!(scan.files_excluded, 1); // ignored.tmp (Excluded dir was pruned before visiting)
        let names: Vec<String> = scan
            .files
            .iter()
            .map(|f| f.path.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        // Order: Tier 0 (pinned.pak) -> Tier 1 smallest-first (tiny.ini, game.exe) -> Tier 3 (movie.mkv)
        assert_eq!(names, vec!["pinned.pak", "tiny.ini", "game.exe", "movie.mkv"]);
        assert!(scan.files[0].pinned);
        assert!(!scan.files[1].pinned);
    }
}
