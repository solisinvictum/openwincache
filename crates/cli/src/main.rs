//! `openwincache-cli`: control, testing, benchmarking, and crash-fuzz CLI for OpenWinCache.

use anyhow::{bail, Result};
use clap::{Parser, Subcommand, ValueEnum};
use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::backend::windows_disk::{
    allow_physical_access, list_physical_disks, match_target_hdd, set_disk_offline, CacheFileStore,
};
use openwincache_engine::engine::store_has_dirty_journal;
use openwincache_engine::iscsi::{IscsiInitiatorClient, IscsiTargetServer, DEFAULT_TARGET_IQN};
use openwincache_engine::{BlockDevice, CacheEngine, CacheStore, EngineConfig};
use openwincache_protocol::{
    pipe, CacheBackendKind, CacheMode, CacheRuleKind, EnginePolicy, IpcRequest, IpcResponse,
    ServiceMode, SetupConfig, WorkloadProfile, DEFAULT_PIPE_NAME, SANDBOX_PIPE_NAME,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "openwincache-cli", about = "OpenWinCache CLI and sandbox test suite")]
struct Cli {
    /// Connect to the sandbox Named Pipe (\\.\pipe\openwincache-sandbox)
    #[arg(long, global = true)]
    sandbox: bool,
    /// Override Named Pipe path
    #[arg(long, global = true)]
    pipe: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum ServiceAction {
    Status,
    Start,
    Stop,
    /// Apply service settings `sc.exe` cannot set (used by the installer, needs administrator rights).
    Configure,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProfileArg {
    Balanced,
    Gaming,
    Media,
    Custom,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    WriteThrough,
    WriteBack,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BenchWorkload {
    Gaming,
    Media,
    Mixed,
    Scan,
}

#[derive(Subcommand)]
enum RuleSub {
    AddExt { ext: String },
    AddExcludeDir { path: String },
    AddPinDir { path: String },
    Remove { id: u64 },
    List,
}

#[derive(Subcommand)]
enum Cmd {
    Status,
    Watch {
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
    },
    Profile {
        profile: ProfileArg,
    },
    Mode {
        mode: ModeArg,
    },
    /// Fine-tune cache policy settings
    Policy {
        /// Skip caching large sequential reads (reduces SSD wear during big copies)
        #[arg(long)]
        seq_bypass: Option<bool>,
        /// Continuous read length in KB considered a large sequential transfer (64..4096)
        #[arg(long)]
        seq_threshold_kb: Option<u32>,
        /// Number of 64 KB blocks to preload ahead of sequential reads (0..16; 0 disables)
        #[arg(long)]
        readahead: Option<u32>,
        /// Percentage of cache reserved as trial space for newly read data (1..90)
        #[arg(long)]
        probation_pct: Option<u8>,
        /// Keep newly written files in the read cache (Write-back mode only)
        #[arg(long)]
        write_to_read: Option<bool>,
        /// Seconds to wait before flushing dirty writes to HDD (Write-back mode only; 0..300, 0 = immediate)
        #[arg(long)]
        defer_write_secs: Option<u32>,
        /// Usage history window in GB read before older popularity scores halve (0 disables)
        #[arg(long)]
        decay_gb: Option<u64>,
    },
    Rule {
        #[command(subcommand)]
        sub: RuleSub,
    },
    Prewarm {
        folder: String,
    },
    /// Cancel an active background folder pre-warm (keeps already-cached data)
    PrewarmCancel,
    Flush,
    Reset,
    Resize {
        mb: u64,
    },
    /// Gracefully flush dirty writes, detach loopback iSCSI, restore the HDD Online, and clear config
    Deactivate {
        /// Also delete the cache file (cache.owc) after all dirty data is cleanly flushed
        #[arg(long)]
        delete_cache: bool,
    },
    Disks,
    Shutdown,
    /// Query, start, or stop the installed OpenWinCache Windows Service via the SCM
    /// (waits for the requested state; stop flushes pending writes first)
    Service {
        #[arg(value_enum)]
        action: ServiceAction,
        /// Seconds to wait for the service to reach the requested state
        #[arg(long, default_value_t = 180)]
        timeout: u64,
        /// Keep the target physical HDD offline across `stop` (used by in-place upgrades so the
        /// warm read cache reloads instantaneously without bouncing the drive Online/Offline)
        #[arg(long)]
        keep_offline: bool,
    },
    /// End-to-end RFC 3720 loopback iSCSI verification (Discovery + Login + SCSI R/W/FUA/Sync)
    IscsiTest {
        #[arg(long, default_value = "127.0.0.1:13260")]
        addr: SocketAddr,
    },
    /// Benchmark cold vs cached latency & throughput over loopback iSCSI
    Bench {
        #[arg(long, default_value = "127.0.0.1:13260")]
        addr: SocketAddr,
        #[arg(long, value_enum, default_value_t = BenchWorkload::Gaming)]
        workload: BenchWorkload,
    },
    /// Self-contained zero-touch performance & restart-persistence benchmark (engine, IOCP temp file, iSCSI)
    PerfBench,
    /// Ephemeral crash-injection integrity fuzz harness (0 corruption gate, zero OS touch)
    CrashFuzz {
        #[arg(long, default_value_t = 200)]
        iterations: usize,
        #[arg(long, default_value_t = 8)]
        hdd_mb: u64,
        #[arg(long, default_value_t = 2)]
        cache_mb: u64,
    },
    /// Run a self-contained ephemeral sandbox (iSCSI + Named Pipe) in this terminal
    Sandbox {
        #[arg(long, default_value_t = 64)]
        hdd_mb: u64,
        #[arg(long, default_value_t = 16)]
        cache_mb: u64,
        #[arg(long, default_value_t = 4)]
        hdd_latency_ms: u64,
        #[arg(long, default_value_t = 13260)]
        port: u16,
        #[arg(long)]
        write_back: bool,
    },
    /// Production recovery: safely bring an offline physical disk back Online
    Recover {
        /// Physical drive number (optional if --from-config is specified)
        #[arg(long)]
        disk: Option<u32>,
        /// Read target disk & cache path from %ProgramData%\OpenWinCache\config.json
        #[arg(long)]
        from_config: bool,
        /// Optional override path to config.json
        #[arg(long)]
        config: Option<PathBuf>,
        /// Required explicit confirmation before touching a physical disk
        #[arg(long)]
        confirm_physical_disk: bool,
        /// Force bringing the disk Online even if the cache store has unflushed write-back records (DANGEROUS)
        #[arg(long)]
        force: bool,
    },
}

fn pipe_name(cli: &Cli) -> String {
    if let Some(p) = &cli.pipe {
        p.clone()
    } else if cli.sandbox {
        SANDBOX_PIPE_NAME.into()
    } else {
        DEFAULT_PIPE_NAME.into()
    }
}

fn send(pipe: &str, req: &IpcRequest) -> Result<IpcResponse> {
    send_timeout(pipe, req, Duration::from_secs(10))
}

fn send_timeout(pipe: &str, req: &IpcRequest, timeout: Duration) -> Result<IpcResponse> {
    let r = pipe::request(pipe, req, timeout)?;
    if let IpcResponse::Error { code, message } = &r {
        bail!("service error [{code}]: {message}");
    }
    Ok(r)
}

fn default_prod_config_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("OpenWinCache").join("config.json")
}

fn print_telemetry(t: &openwincache_protocol::TelemetrySnapshot) {
    println!("Mode: {:?} ({:?}) | Profile: {:?}", t.service_mode, t.cache_mode, t.profile);
    println!("iSCSI: {} ({} active sessions)", t.iscsi_endpoint, t.iscsi_connected_sessions);
    println!(
        "Cache: {:.2} / {:.2} MiB | HDD: {:.2} MiB | Hit rate: {:.1}% ({} hits / {} misses, {} dirty hits)",
        t.cache_used_bytes as f64 / 1_048_576.0,
        t.cache_capacity_bytes as f64 / 1_048_576.0,
        t.hdd_capacity_bytes as f64 / 1_048_576.0,
        t.hit_rate_pct,
        t.read_hits,
        t.read_misses,
        t.dirty_hits,
    );
    println!(
        "I/O: SSD read {:.2} MiB, SSD written {:.2} MiB | HDD read {:.2} MiB, HDD written {:.2} MiB",
        t.bytes_read_from_ssd as f64 / 1_048_576.0,
        t.bytes_written_to_ssd as f64 / 1_048_576.0,
        t.bytes_read_from_hdd as f64 / 1_048_576.0,
        t.bytes_written_to_hdd as f64 / 1_048_576.0,
    );
    println!(
        "Latency EWMA: HDD {} us, SSD {} us | Journal: {:.2} / {:.2} MiB ({:.1}%) | Evictions: {} | Bypasses: {} | Uptime: {}s",
        t.hdd_latency_ewma_us,
        t.ssd_latency_ewma_us,
        t.dirty_bytes as f64 / 1_048_576.0,
        t.journal_capacity_bytes as f64 / 1_048_576.0,
        t.journal_fill_pct,
        t.evictions,
        t.sequential_bypasses,
        t.uptime_secs,
    );
}

/// Exit codes: 0 = requested state reached, 1 = error, 2 = timed out, 3 = service not installed
/// (`status` exits 0 whenever the query itself succeeds). Used by the installer.
fn run_service_action(
    action: ServiceAction,
    timeout: Duration,
    keep_offline: bool,
    pipe: &str,
) -> Result<()> {
    use openwincache_protocol::svcctl::{self, ServiceState, SERVICE_NAME};
    let state = svcctl::query(SERVICE_NAME)?;
    match action {
        ServiceAction::Status => {
            println!("{SERVICE_NAME}: {}", state.label());
            return Ok(());
        }
        ServiceAction::Start => {
            if state == ServiceState::NotInstalled {
                eprintln!("{SERVICE_NAME} service is not installed");
                std::process::exit(3);
            }
            if state == ServiceState::StopPending {
                svcctl::wait_until(SERVICE_NAME, timeout, |s| s != ServiceState::StopPending)?;
            }
            svcctl::start(SERVICE_NAME)?;
            let st = svcctl::wait_until(SERVICE_NAME, timeout, |s| {
                matches!(s, ServiceState::Running | ServiceState::Stopped)
            })?;
            println!("{SERVICE_NAME}: {}", st.label());
            if st != ServiceState::Running {
                std::process::exit(2);
            }
        }
        ServiceAction::Configure => {
            if state == ServiceState::NotInstalled {
                eprintln!("{SERVICE_NAME} service is not installed");
                std::process::exit(3);
            }
            svcctl::set_preshutdown_timeout(SERVICE_NAME, svcctl::PRESHUTDOWN_TIMEOUT)?;
            println!("{SERVICE_NAME}: configured");
        }
        ServiceAction::Stop => {
            if state == ServiceState::NotInstalled {
                println!("{SERVICE_NAME}: not installed");
                return Ok(());
            }
            if keep_offline && state == ServiceState::Running {
                // Best-effort hint for in-place upgrades; ignored gracefully when upgrading from
                // older service builds that predate `PrepareForUpgrade`.
                let _ = pipe::request(pipe, &IpcRequest::PrepareForUpgrade, Duration::from_secs(2));
            }
            let st = svcctl::stop_and_wait(SERVICE_NAME, timeout)?;
            println!("{SERVICE_NAME}: {}", st.label());
            if !matches!(st, ServiceState::Stopped | ServiceState::NotInstalled) {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let pipe = pipe_name(&cli);

    match cli.cmd {
        Cmd::Status => {
            if let IpcResponse::Telemetry(t) = send(&pipe, &IpcRequest::GetTelemetry)? {
                print_telemetry(&t);
            }
        }
        Cmd::Watch { interval_ms } => loop {
            if let IpcResponse::Telemetry(t) = send(&pipe, &IpcRequest::GetTelemetry)? {
                println!("---");
                print_telemetry(&t);
            }
            std::thread::sleep(Duration::from_millis(interval_ms));
        },
        Cmd::Profile { profile } => {
            let p = match profile {
                ProfileArg::Balanced => WorkloadProfile::Balanced,
                ProfileArg::Gaming => WorkloadProfile::GamingAndApps,
                ProfileArg::Media => WorkloadProfile::MediaAndVideo,
                ProfileArg::Custom => WorkloadProfile::Custom,
            };
            if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::SetProfile(p))? {
                println!("{m}");
            }
        }
        Cmd::Mode { mode } => {
            let m = match mode {
                ModeArg::WriteThrough => CacheMode::WriteThrough,
                ModeArg::WriteBack => CacheMode::WriteBack,
            };
            if let IpcResponse::Ok(msg) = send(&pipe, &IpcRequest::SetCacheMode(m))? {
                println!("{msg}");
            }
        }
        Cmd::Policy {
            seq_bypass,
            seq_threshold_kb,
            readahead,
            probation_pct,
            write_to_read,
            defer_write_secs,
            decay_gb,
        } => {
            let mut cur = match send(&pipe, &IpcRequest::GetPolicy)? {
                IpcResponse::Policy { policy, .. } => policy,
                _ => EnginePolicy::default(),
            };
            if let Some(v) = seq_bypass { cur.sequential_bypass = v; }
            if let Some(v) = seq_threshold_kb { cur.sequential_threshold_kb = v; }
            if let Some(v) = readahead { cur.readahead_blocks = v; }
            if let Some(v) = probation_pct { cur.probation_ratio_pct = v; }
            if let Some(v) = write_to_read { cur.write_to_read_promotion = v; }
            if let Some(v) = defer_write_secs {
                cur.defer_write_secs = v.min(openwincache_protocol::MAX_DEFER_WRITE_SECS);
            }
            if let Some(v) = decay_gb { cur.decay_interval_gb = v; }
            if let IpcResponse::Ok(msg) = send(&pipe, &IpcRequest::SetPolicy(cur))? {
                println!("{msg}");
            }
        }
        Cmd::Rule { sub } => match sub {
            RuleSub::AddExt { ext } => {
                if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::AddRule(CacheRuleKind::ExcludeExtension(ext)))? {
                    println!("{m}");
                }
            }
            RuleSub::AddExcludeDir { path } => {
                if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::AddRule(CacheRuleKind::ExcludeFolder(path)))? {
                    println!("{m}");
                }
            }
            RuleSub::AddPinDir { path } => {
                if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::AddRule(CacheRuleKind::PinFolder(path)))? {
                    println!("{m}");
                }
            }
            RuleSub::Remove { id } => {
                if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::RemoveRule(id))? {
                    println!("{m}");
                }
            }
            RuleSub::List => {
                if let IpcResponse::Rules(rules) = send(&pipe, &IpcRequest::ListRules)? {
                    for r in rules {
                        println!("#{}: {:?} (enabled={})", r.id, r.kind, r.enabled);
                    }
                }
            }
        },
        Cmd::Prewarm { folder } => {
            if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::TriggerPrewarm { folder })? {
                println!("{m}");
                // Poll live pre-warm progress until the background job finishes.
                use openwincache_protocol::PrewarmPhase;
                use std::io::Write;
                loop {
                    std::thread::sleep(Duration::from_millis(250));
                    let Ok(IpcResponse::Telemetry(t)) = send(&pipe, &IpcRequest::GetTelemetry) else {
                        break;
                    };
                    let p = &t.prewarm;
                    match p.phase {
                        PrewarmPhase::Scanning => {
                            print!("\rScanning {} ({} files found)...          ", p.folder, p.files_scanned);
                            let _ = std::io::stdout().flush();
                        }
                        PrewarmPhase::Warming => {
                            let pct = if p.total_bytes == 0 {
                                100.0
                            } else {
                                (p.warmed_bytes as f64 * 100.0 / p.total_bytes as f64).min(100.0)
                            };
                            print!(
                                "\rPre-warming: {:.1} / {:.1} MiB ({:.0}%) | {} files selected          ",
                                p.warmed_bytes as f64 / 1_048_576.0,
                                p.total_bytes as f64 / 1_048_576.0,
                                pct,
                                p.files_selected
                            );
                            let _ = std::io::stdout().flush();
                        }
                        PrewarmPhase::Completed => {
                            let mut notes = Vec::new();
                            if p.replaced_bytes > 0 {
                                notes.push(format!(
                                    "replaced {:.1} MiB of older cold cache",
                                    p.replaced_bytes as f64 / 1_048_576.0
                                ));
                            }
                            if p.capped_by_capacity {
                                notes.push(format!(
                                    "{} lower-priority files skipped to protect hot/pinned cache",
                                    p.files_skipped
                                ));
                            }
                            let suffix = if notes.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", notes.join("; "))
                            };
                            println!(
                                "\rPre-warm completed: {:.1} MiB warmed across {} files{}.          ",
                                p.warmed_bytes as f64 / 1_048_576.0,
                                p.files_selected,
                                suffix
                            );
                            break;
                        }
                        PrewarmPhase::Cancelled => {
                            println!(
                                "\rPre-warm cancelled: {:.1} MiB kept in SSD cache.          ",
                                p.warmed_bytes as f64 / 1_048_576.0
                            );
                            break;
                        }
                        PrewarmPhase::CacheFull => {
                            println!("\rPre-warm skipped: cache is full of pinned or actively hot data.          ");
                            break;
                        }
                        PrewarmPhase::Failed => {
                            println!(
                                "\rPre-warm failed: {}          ",
                                p.error.as_deref().unwrap_or("unknown error")
                            );
                            break;
                        }
                        PrewarmPhase::Idle => break,
                    }
                }
            }
        }
        Cmd::PrewarmCancel => {
            if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::CancelPrewarm)? {
                println!("{m}");
            }
        }
        Cmd::Flush => {
            if let IpcResponse::Ok(m) = send_timeout(&pipe, &IpcRequest::FlushDirty, Duration::from_secs(180))? {
                println!("{m}");
            }
        }
        Cmd::Reset => {
            if let IpcResponse::Ok(m) = send_timeout(&pipe, &IpcRequest::ResetCache, Duration::from_secs(180))? {
                println!("{m}");
            }
        }
        Cmd::Resize { mb } => {
            if let IpcResponse::Ok(m) = send_timeout(
                &pipe,
                &IpcRequest::ResizeCache {
                    new_size_bytes: mb.checked_mul(1024 * 1024).ok_or_else(|| anyhow::anyhow!("--mb {mb} is too large"))?,
                },
                Duration::from_secs(180),
            )? {
                println!("{m}");
            }
        }
        Cmd::Deactivate { delete_cache } => {
            if let IpcResponse::Ok(m) = send_timeout(
                &pipe,
                &IpcRequest::DeactivateWithCleanup { delete_cache_file: delete_cache },
                Duration::from_secs(180),
            )? {
                println!("{m}");
            }
        }
        Cmd::Disks => {
            if let IpcResponse::Disks(ds) = send(&pipe, &IpcRequest::ListDisks)? {
                for d in ds {
                    println!(
                        "Disk {} | {} | {:.1} MiB | system={} offline={} virtual={} letters={:?} guid={} serial={}",
                        d.disk_number, d.model, d.size_bytes as f64 / 1_048_576.0,
                        d.is_system_or_boot, d.is_offline, d.is_virtual, d.drive_letters,
                        d.disk_guid, d.serial_number
                    );
                }
            }
        }
        Cmd::Shutdown => {
            if let IpcResponse::Ok(m) = send(&pipe, &IpcRequest::Shutdown)? {
                println!("{m}");
            }
        }
        Cmd::Service { action, timeout, keep_offline } => {
            run_service_action(action, Duration::from_secs(timeout), keep_offline, &pipe)?;
        }
        Cmd::IscsiTest { addr } => run_iscsi_test(addr)?,
        Cmd::Bench { addr, workload } => run_bench(addr, workload)?,
        Cmd::PerfBench => run_perf_bench()?,
        Cmd::CrashFuzz { iterations, hdd_mb, cache_mb } => run_crash_fuzz(iterations, hdd_mb, cache_mb)?,
        Cmd::Sandbox { hdd_mb, cache_mb, hdd_latency_ms, port, write_back } => {
            run_inline_sandbox(hdd_mb, cache_mb, hdd_latency_ms, port, write_back)?;
        }
        Cmd::Recover { disk, from_config, config, confirm_physical_disk, force } => {
            if !confirm_physical_disk {
                bail!("refusing to touch any physical disk without --confirm-physical-disk");
            }
            allow_physical_access();
            let cfg_opt: Option<SetupConfig> = if from_config || disk.is_none() {
                let cfg_path = config.unwrap_or_else(default_prod_config_path);
                match std::fs::read_to_string(&cfg_path) {
                    Ok(raw) => Some(serde_json::from_str(&raw)?),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                }
            } else {
                None
            };

            // Safety gate: verify cache file has no uncommitted Write-Back journal records before
            // bringing the raw HDD Online unless the caller explicitly passed --force.
            if !force {
                if let Some(ref cfg) = cfg_opt {
                    if let CacheBackendKind::CacheFile { ref path } = cfg.cache_backend {
                        let p = PathBuf::from(path);
                        if p.exists() {
                            // Fail closed: a cache file that cannot be opened (service still running,
                            // file locked) or whose journal cannot be parsed may hold dirty data.
                            // Below 1 MiB no cache layout fits, so there is no journal to lose.
                            let meta = std::fs::metadata(&p)?;
                            if meta.len() >= 1024 * 1024 {
                                let dirty = CacheFileStore::open(&p, meta.len(), 0, false)
                                    .map_err(anyhow::Error::from)
                                    .and_then(|store| store_has_dirty_journal(Arc::new(store)).map_err(Into::into));
                                match dirty {
                                    Ok(false) => {}
                                    Ok(true) => bail!(
                                        "cache file {} still contains unflushed Write-Back data! \
                                         Start the OpenWinCache service to flush it cleanly first, \
                                         or re-run with --force only if you accept potential data loss.",
                                        p.display()
                                    ),
                                    Err(e) => bail!(
                                        "cannot check cache file {} for unflushed Write-Back data ({e:#}); \
                                         stop the OpenWinCache service first, or re-run with --force only if \
                                         you accept potential data loss.",
                                        p.display()
                                    ),
                                }
                            }
                        }
                    }
                }
            }

            let target_disk = if let Some(d) = disk {
                d
            } else if let Some(ref cfg) = cfg_opt {
                let disks = list_physical_disks().unwrap_or_default();
                match match_target_hdd(&disks, cfg) {
                    Ok(matched) => matched.disk_number,
                    Err(_) => cfg.target_hdd_disk,
                }
            } else {
                println!("No saved OpenWinCache configuration found; nothing to recover.");
                return Ok(());
            };

            set_disk_offline(target_disk, false)?;
            println!("PhysicalDrive{target_disk} brought back Online.");
        }
    }
    Ok(())
}

fn run_iscsi_test(addr: SocketAddr) -> Result<()> {
    let targets = IscsiInitiatorClient::discover(addr)?;
    println!("Discovered targets: {targets:?}");
    let iqn = targets.first().map(|t| t.0.as_str()).unwrap_or(DEFAULT_TARGET_IQN);
    let mut c = IscsiInitiatorClient::connect(addr, iqn)?;
    c.nop_ping()?;
    c.test_unit_ready()?;
    let inq = c.inquiry()?;
    println!("INQUIRY vendor/product: {}", String::from_utf8_lossy(&inq[8..32]));
    let (sectors, sec_sz) = c.read_capacity()?;
    println!("Capacity: {} sectors x {} bytes ({:.2} MiB)", sectors, sec_sz, (sectors * sec_sz as u64) as f64 / 1_048_576.0);
    // Test small immediate write + large multi-R2T write (128 KiB) + FUA + Sync + Read verify
    let lba = 64u64;
    let payload: Vec<u8> = (0..(256 * sec_sz as usize)).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    c.write_blocks(lba, &payload, sec_sz, true)?;
    c.synchronize_cache()?;
    let got = c.read_blocks(lba, 256, sec_sz)?;
    if got != payload {
        bail!("iSCSI readback mismatch!");
    }
    // Second read should be a warm cache hit
    let got2 = c.read_blocks(lba, 256, sec_sz)?;
    if got2 != payload {
        bail!("iSCSI warm readback mismatch!");
    }
    c.logout()?;
    println!("iSCSI loopback test PASSED (discovery, login, inquiry, 128 KiB R2T write+FUA, sync, cold+warm reads).");
    Ok(())
}

fn run_bench(addr: SocketAddr, workload: BenchWorkload) -> Result<()> {
    let targets = IscsiInitiatorClient::discover(addr)?;
    let iqn = targets.first().map(|t| t.0.as_str()).unwrap_or(DEFAULT_TARGET_IQN);
    let mut c = IscsiInitiatorClient::connect(addr, iqn)?;
    let (sectors, sec_sz) = c.read_capacity()?;
    let max_lba = sectors.saturating_sub(256).max(1);

    let (iters, blocks_per_op, is_seq) = match workload {
        BenchWorkload::Gaming => (40, 8u32, false),   // 4 KiB random asset reads
        BenchWorkload::Media => (24, 128u32, true),   // 64 KiB sequential stream
        BenchWorkload::Mixed => (30, 32u32, false),   // 16 KiB mixed
        BenchWorkload::Scan => (40, 128u32, true),    // streaming scan
    };
    let mut lbas = Vec::with_capacity(iters);
    let mut rng = StdRng::seed_from_u64(0x5EED);
    for i in 0..iters {
        let lba = if is_seq {
            ((i as u64 * blocks_per_op as u64) % max_lba).max(1)
        } else {
            // 80% hot working set (first 4 MiB)
            let span = (4 * 1024 * 1024 / sec_sz as u64).min(max_lba);
            rng.gen_range(0..span) / 128 * 128
        };
        lbas.push(lba);
    }

    let t0 = Instant::now();
    for &lba in &lbas {
        let _ = c.read_blocks(lba, blocks_per_op, sec_sz)?;
    }
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

    std::thread::sleep(Duration::from_millis(80)); // allow async promoter to finish

    let t1 = Instant::now();
    for &lba in &lbas {
        let _ = c.read_blocks(lba, blocks_per_op, sec_sz)?;
    }
    let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;
    c.logout()?;

    let total_kb = (iters * blocks_per_op as usize * sec_sz as usize) as f64 / 1024.0;
    println!(
        "Benchmark ({:?}, {} ops, {:.1} KiB): Cold = {:.2} ms ({:.2} MiB/s) | Warm = {:.2} ms ({:.2} MiB/s) | Speedup = {:.2}x",
        workload,
        iters,
        total_kb,
        cold_ms,
        (total_kb / 1024.0) / (cold_ms / 1000.0).max(1e-6),
        warm_ms,
        (total_kb / 1024.0) / (warm_ms / 1000.0).max(1e-6),
        cold_ms / warm_ms.max(0.01),
    );
    Ok(())
}

/// Generates a verifiable 512-byte sector tagged with `(lba, generation, crc32c)`.
fn make_sector(lba: u64, gen: u64) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..8].copy_from_slice(&lba.to_le_bytes());
    s[8..16].copy_from_slice(&gen.to_le_bytes());
    let pat = (lba ^ gen.wrapping_mul(0x9E37_79B9)) as u8;
    s[16..508].fill(pat);
    let crc = crc32c::crc32c(&s[0..508]);
    s[508..512].copy_from_slice(&crc.to_le_bytes());
    s
}

fn verify_sector(lba: u64, data: &[u8]) -> Option<u64> {
    if data.len() != 512 {
        return None;
    }
    if data.iter().all(|&b| b == 0) {
        return Some(0); // never written
    }
    let got_lba = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let gen = u64::from_le_bytes(data[8..16].try_into().ok()?);
    let crc = u32::from_le_bytes(data[508..512].try_into().ok()?);
    if got_lba != lba || crc32c::crc32c(&data[0..508]) != crc {
        return None;
    }
    Some(gen)
}

fn run_crash_fuzz(iterations: usize, hdd_mb: u64, cache_mb: u64) -> Result<()> {
    let hdd_bytes = hdd_mb.checked_mul(1024 * 1024).ok_or_else(|| anyhow::anyhow!("--hdd-mb too large"))?;
    let cache_bytes = cache_mb.checked_mul(1024 * 1024).ok_or_else(|| anyhow::anyhow!("--cache-mb too large"))?;
    let sectors = usize::try_from(hdd_bytes / 512)?;
    if sectors <= 256 {
        bail!("--hdd-mb must be at least 1");
    }
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: hdd_bytes,
        sector_size: 512,
        backing: Backing::Memory,
        volatile_write_cache: true,
        ..Default::default()
    })?;
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: cache_bytes,
        backing: Backing::Memory,
        volatile_write_cache: false,
        ..Default::default()
    })?;

    let mut oracle_gen = vec![0u64; sectors];
    let mut allowed_inflight: Vec<Vec<u64>> = vec![Vec::new(); sectors];
    let mut rng = StdRng::seed_from_u64(0xCAFE_BABE);
    let mut gen_counter = 1u64;

    for iter in 0..iterations {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: CacheMode::WriteBack,
                policy: EnginePolicy { defer_write_secs: 0, ..EnginePolicy::default() },
                iscsi_endpoint: "127.0.0.1:0".into(),
                fg_idle_gap: Duration::from_millis(0),
                ..Default::default()
            },
        )?;

        let ops = rng.gen_range(8..24);
        let crash_mid_op = rng.gen_bool(0.5);
        for op in 0..ops {
            let lba = rng.gen_range(0..sectors.saturating_sub(256)) as u64;
            let count = rng.gen_range(1..=160) as usize; // 512B to 80 KiB (crosses block boundaries)
            let mut payload = Vec::with_capacity(count * 512);
            let mut gens = Vec::with_capacity(count);
            for s in 0..count {
                let g = gen_counter;
                gen_counter += 1;
                payload.extend_from_slice(&make_sector(lba + s as u64, g));
                gens.push(g);
                allowed_inflight[lba as usize + s].push(g);
            }
            if crash_mid_op && op == ops - 1 {
                // Inject crash inside write or flusher
                if rng.gen_bool(0.5) {
                    hdd.faults().fail_after_writes(rng.gen_range(0..=2));
                } else {
                    ssd.faults().fail_after_writes(rng.gen_range(0..=1));
                }
            }
            let fua = rng.gen_bool(0.35);
            match eng.write(lba * 512, &payload, fua) {
                Ok(()) => {
                    for (s, g) in gens.into_iter().enumerate() {
                        oracle_gen[lba as usize + s] = g;
                        allowed_inflight[lba as usize + s].clear();
                    }
                }
                Err(_) => break,
            }
            if rng.gen_bool(0.25) {
                let mut rbuf = vec![0u8; count * 512];
                if eng.read(lba * 512, &mut rbuf).is_ok() {
                    for s in 0..count {
                        let g = verify_sector(lba + s as u64, &rbuf[s * 512..(s + 1) * 512])
                            .ok_or_else(|| anyhow::anyhow!("iter {iter}: sector checksum error at lba {}", lba + s as u64))?;
                        let idx = lba as usize + s;
                        if g != oracle_gen[idx] && !allowed_inflight[idx].contains(&g) {
                            bail!("iter {iter}: read mismatch at lba {}", idx);
                        }
                    }
                }
            }
        }
        // Abruptly drop engine WITHOUT calling eng.shutdown() (simulates SIGKILL / BSOD)
        drop(eng);
        hdd.drop_unflushed_and_reset(iter as u64 + 1);
        ssd.faults().revive();
    }

    // Final recovery + flush + full-disk integrity check
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig {
            service_mode: ServiceMode::Sandbox,
            cache_mode: CacheMode::WriteBack,
            policy: EnginePolicy::default(),
            iscsi_endpoint: "127.0.0.1:0".into(),
            fg_idle_gap: Duration::from_millis(0),
            ..Default::default()
        },
    )?;
    eng.flush_all_dirty()?;
    eng.shutdown()?;

    let disk = hdd.snapshot_committed();
    for s in 0..sectors {
        let slice = &disk[s * 512..(s + 1) * 512];
        let got = verify_sector(s as u64, slice)
            .ok_or_else(|| anyhow::anyhow!("corrupted sector checksum at LBA {s}"))?;
        if got != oracle_gen[s] && !allowed_inflight[s].contains(&got) {
            bail!("lost/stale completed write at LBA {s}: got gen {got}, expected {} or {:?}", oracle_gen[s], allowed_inflight[s]);
        }
    }
    println!("Crash-fuzz integrity gate PASSED: {iterations} crash iterations, {sectors} sectors verified, 0 errors.");
    Ok(())
}

fn run_inline_sandbox(
    hdd_mb: u64,
    cache_mb: u64,
    hdd_latency_ms: u64,
    port: u16,
    write_back: bool,
) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let _ = ctrlc::set_handler(move || {
        s2.store(true, Ordering::SeqCst);
    });
    let hdd: Arc<dyn BlockDevice> = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: hdd_mb * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        seek_latency_us: hdd_latency_ms * 1000,
        ..Default::default()
    })?;
    let ssd: Arc<dyn CacheStore> = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: cache_mb * 1024 * 1024,
        backing: Backing::Memory,
        latency_us: 50,
        ..Default::default()
    })?;
    let engine = CacheEngine::new(
        hdd,
        ssd,
        EngineConfig {
            service_mode: ServiceMode::Sandbox,
            cache_mode: if write_back { CacheMode::WriteBack } else { CacheMode::WriteThrough },
            policy: EnginePolicy::default(),
            iscsi_endpoint: format!("127.0.0.1:{port}"),
            fg_idle_gap: Duration::from_millis(15),
            ..Default::default()
        },
    )?;
    let target = IscsiTargetServer::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        DEFAULT_TARGET_IQN,
        engine.clone(),
    )?;
    let addr = target.local_addr().to_string();
    let eng_c = engine.clone();
    let stop_c = stop.clone();
    let addr_c = addr.clone();
    let pipe_srv = pipe::serve(
        SANDBOX_PIPE_NAME,
        false,
        Arc::new(move |req| match req {
            IpcRequest::Ping => IpcResponse::Pong,
            IpcRequest::GetStatus => IpcResponse::Status {
                running: !stop_c.load(Ordering::Relaxed),
                mode: ServiceMode::Sandbox,
                iscsi_addr: addr_c.clone(),
                pipe_name: SANDBOX_PIPE_NAME.into(),
            },
            IpcRequest::GetTelemetry => IpcResponse::Telemetry(eng_c.telemetry()),
            IpcRequest::GetPolicy => {
                let (profile, policy) = eng_c.policy();
                IpcResponse::Policy { profile, policy }
            }
            IpcRequest::ListRules => IpcResponse::Rules(eng_c.list_rules()),
            IpcRequest::ListDisks => IpcResponse::Disks(vec![]),
            IpcRequest::SetProfile(p) => {
                let _ = eng_c.set_profile(p);
                IpcResponse::Ok(format!("profile {p:?}"))
            }
            IpcRequest::SetPolicy(pol) => {
                let p = eng_c.set_policy(pol);
                IpcResponse::Ok(format!("policy {p:?}"))
            }
            IpcRequest::SetCacheMode(m) => match eng_c.set_cache_mode(m) {
                Ok(()) => IpcResponse::Ok(format!("mode {m:?}")),
                Err(e) => IpcResponse::Error { code: "err".into(), message: e.to_string() },
            },
            IpcRequest::AddRule(k) => {
                let r = eng_c.add_rule(k);
                IpcResponse::Ok(format!("added #{}", r.id))
            }
            IpcRequest::RemoveRule(id) => IpcResponse::Ok(format!("removed={}", eng_c.remove_rule(id))),
            IpcRequest::FlushDirty => match eng_c.flush_all_dirty() {
                Ok(()) => IpcResponse::Ok("flushed".into()),
                Err(e) => IpcResponse::Error { code: "err".into(), message: e.to_string() },
            },
            IpcRequest::ResetCache => match eng_c.reset_cache() {
                Ok(()) => IpcResponse::Ok("reset".into()),
                Err(e) => IpcResponse::Error { code: "err".into(), message: e.to_string() },
            },
            IpcRequest::Shutdown => {
                stop_c.store(true, Ordering::SeqCst);
                IpcResponse::Ok("shutting down".into())
            }
            other => IpcResponse::Error {
                code: "unsupported".into(),
                message: format!("not supported by the sandbox: {other:?}"),
            },
        }),
    )?;
    println!("Sandbox running: iSCSI={addr}, Pipe={SANDBOX_PIPE_NAME}. Press Ctrl+C to stop and clean up.");
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
    }
    pipe_srv.shutdown();
    target.shutdown();
    engine.shutdown()?;
    println!("Sandbox exited cleanly.");
    Ok(())
}

fn run_perf_bench() -> Result<()> {
    println!("=== OpenWinCache Sandbox Performance & Persistence Benchmark ===");

    // 1. Pure engine lookup & hit overhead (0 us virtual memory HDD/SSD)
    {
        let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: 32 * 1024 * 1024,
            sector_size: 512,
            backing: Backing::Memory,
            ..Default::default()
        })?;
        for b in 0..256u64 {
            hdd.write_at(b * 65536, &vec![(b as u8).wrapping_mul(31); 65536])?;
        }
        let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
            capacity_bytes: 32 * 1024 * 1024,
            backing: Backing::Memory,
            latency_us: 0,
            ..Default::default()
        })?;
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: CacheMode::WriteThrough,
                policy: EnginePolicy::default(),
                iscsi_endpoint: "127.0.0.1:0".into(),
                fg_idle_gap: Duration::from_millis(0),
                ..Default::default()
            },
        )?;
        // Warm 256 blocks (16 MiB)
        let mut warm_buf = vec![0u8; 65536];
        for b in 0..256u64 {
            eng.read(b * 65536, &mut warm_buf)?;
        }
        assert!(eng.wait_promotions_idle(Duration::from_secs(10)));

        // 1a. QD1 4 KiB random hits (100,000 ops)
        let qd1_ops = 100_000usize;
        let mut rng = StdRng::seed_from_u64(0x1111);
        let offsets: Vec<u64> = (0..qd1_ops)
            .map(|_| (rng.gen_range(0..256u64) * 65536) + (rng.gen_range(0..16u64) * 4096))
            .collect();
        let mut buf4k = vec![0u8; 4096];
        let hdd_before = hdd.stats().reads();
        let t0 = Instant::now();
        for &off in &offsets {
            eng.read(off, &mut buf4k)?;
        }
        let dt = t0.elapsed().as_secs_f64();
        let hdd_after = hdd.stats().reads();
        println!(
            "[1a] Engine 4K random hit (QD1, {qd1_ops} ops): {:.0} IOPS | {:.2} us/op | HDD misses={}",
            qd1_ops as f64 / dt,
            dt * 1e6 / qd1_ops as f64,
            hdd_after - hdd_before,
        );

        // 1b. QD8 4 KiB random hits (8 threads x 50,000 = 400,000 ops)
        let threads = 8usize;
        let per_thread = 50_000usize;
        let t0 = Instant::now();
        std::thread::scope(|s| {
            for tid in 0..threads {
                let eng_ref = &eng;
                s.spawn(move || {
                    let mut rng = StdRng::seed_from_u64(0x2222 + tid as u64);
                    let mut b = vec![0u8; 4096];
                    for _ in 0..per_thread {
                        let off = rng.gen_range(0..256u64) * 65536 + rng.gen_range(0..16u64) * 4096;
                        eng_ref.read(off, &mut b).unwrap();
                    }
                });
            }
        });
        let dt = t0.elapsed().as_secs_f64();
        let total_qd8 = threads * per_thread;
        println!(
            "[1b] Engine 4K random hit (QD8, {total_qd8} ops): {:.0} IOPS | {:.2} us/op",
            total_qd8 as f64 / dt,
            dt * 1e6 / total_qd8 as f64,
        );

        // 1c. 256 KiB contiguous multi-block hits (10,000 ops = 2.5 GiB)
        let seq_ops = 10_000usize;
        let mut buf256k = vec![0u8; 256 * 1024];
        let ssd_reads_before = ssd.stats().reads();
        let t0 = Instant::now();
        for i in 0..seq_ops {
            let off = ((i as u64 * 4) % 252) * 65536;
            eng.read(off, &mut buf256k)?;
        }
        let dt = t0.elapsed().as_secs_f64();
        let ssd_reads = ssd.stats().reads() - ssd_reads_before;
        let mib = (seq_ops * 256) as f64 / 1024.0;
        println!(
            "[1c] Engine 256K multi-block hit ({seq_ops} ops): {:.1} MiB/s | {:.2} us/op | SSD read calls={ssd_reads}",
            mib / dt,
            dt * 1e6 / seq_ops as f64,
        );

        // 1d. Restart persistence check (shutdown + reopen over same VirtualCacheStore)
        let used_before = eng.telemetry().cache_used_bytes;
        eng.shutdown()?;
        let t_reload = Instant::now();
        let eng2 = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: CacheMode::WriteThrough,
                policy: EnginePolicy::default(),
                iscsi_endpoint: "127.0.0.1:0".into(),
                fg_idle_gap: Duration::from_millis(0),
                ..Default::default()
            },
        )?;
        let reload_ms = t_reload.elapsed().as_secs_f64() * 1000.0;
        let used_after = eng2.telemetry().cache_used_bytes;
        let hdd_before_re = hdd.stats().reads();
        for b in 0..256u64 {
            eng2.read(b * 65536, &mut warm_buf)?;
            assert_eq!(warm_buf[0], (b as u8).wrapping_mul(31));
        }
        let hdd_reads_after_restart = hdd.stats().reads() - hdd_before_re;
        println!(
            "[1d] Restart persistence (256 blocks = {:.1} MiB): reload={reload_ms:.2} ms | used_after={:.1} MiB | post-restart HDD reads={hdd_reads_after_restart}/256",
            used_before as f64 / 1_048_576.0,
            used_after as f64 / 1_048_576.0,
        );
        eng2.shutdown()?;
    }

    // 2. Real unbuffered Windows IOCP CacheFileStore on delete-on-close temp file (zero physical disk touch)
    {
        let dir = tempfile::tempdir()?;
        let cache_path = dir.path().join("bench_cache.owc");
        let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: 32 * 1024 * 1024,
            sector_size: 512,
            backing: Backing::Memory,
            ..Default::default()
        })?;
        for b in 0..256u64 {
            hdd.write_at(b * 65536, &vec![(b as u8).wrapping_add(7); 65536])?;
        }
        let store: Arc<dyn CacheStore> = Arc::new(CacheFileStore::open(&cache_path, 32 * 1024 * 1024, 0, true)?);
        let eng = CacheEngine::new(
            hdd.clone(),
            store,
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: CacheMode::WriteThrough,
                policy: EnginePolicy::default(),
                iscsi_endpoint: "127.0.0.1:0".into(),
                fg_idle_gap: Duration::from_millis(0),
                ..Default::default()
            },
        )?;
        let mut buf64k = vec![0u8; 65536];
        for b in 0..256u64 {
            eng.read(b * 65536, &mut buf64k)?;
        }
        assert!(eng.wait_promotions_idle(Duration::from_secs(10)));

        let ops64 = 2000usize;
        let t0 = Instant::now();
        for i in 0..ops64 {
            eng.read(((i as u64) % 256) * 65536, &mut buf64k)?;
        }
        let dt64 = t0.elapsed().as_secs_f64();

        let ops256 = 500usize;
        let mut buf256k = vec![0u8; 256 * 1024];
        let t1 = Instant::now();
        for i in 0..ops256 {
            eng.read((((i as u64) * 4) % 252) * 65536, &mut buf256k)?;
        }
        let dt256 = t1.elapsed().as_secs_f64();
        println!(
            "[2 ] Real IOCP CacheFileStore hits: 64K={:.1} MiB/s ({:.1} us/op) | 256K={:.1} MiB/s ({:.1} us/op)",
            (ops64 * 64) as f64 / 1024.0 / dt64,
            dt64 * 1e6 / ops64 as f64,
            (ops256 * 256) as f64 / 1024.0 / dt256,
            dt256 * 1e6 / ops256 as f64,
        );
        eng.shutdown()?;
    }

    // 3. Full RFC 3720 Loopback iSCSI warm throughput (0 us virtual SSD)
    {
        let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: 32 * 1024 * 1024,
            sector_size: 512,
            backing: Backing::Memory,
            ..Default::default()
        })?;
        let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
            capacity_bytes: 32 * 1024 * 1024,
            backing: Backing::Memory,
            latency_us: 0,
            ..Default::default()
        })?;
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd,
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: CacheMode::WriteThrough,
                policy: EnginePolicy::default(),
                iscsi_endpoint: "127.0.0.1:0".into(),
                fg_idle_gap: Duration::from_millis(0),
                ..Default::default()
            },
        )?;
        let mut wbuf = vec![0u8; 65536];
        for b in 0..256u64 {
            eng.read(b * 65536, &mut wbuf)?;
        }
        assert!(eng.wait_promotions_idle(Duration::from_secs(10)));

        let srv = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            eng.clone(),
        )?;
        let mut client = IscsiInitiatorClient::connect(srv.local_addr(), DEFAULT_TARGET_IQN)?;
        let ops64 = 2000usize;
        let t0 = Instant::now();
        for i in 0..ops64 {
            let lba = ((i as u64) % 256) * 128;
            let _ = client.read_blocks(lba, 128, 512)?;
        }
        let dt64 = t0.elapsed().as_secs_f64();

        let ops256 = 500usize;
        let t1 = Instant::now();
        for i in 0..ops256 {
            let lba = (((i as u64) * 4) % 252) * 128;
            let _ = client.read_blocks(lba, 512, 512)?;
        }
        let dt256 = t1.elapsed().as_secs_f64();
        client.logout()?;
        srv.shutdown();
        eng.shutdown()?;
        println!(
            "[3 ] Loopback iSCSI warm hits:      64K={:.1} MiB/s ({:.1} us/op) | 256K={:.1} MiB/s ({:.1} us/op)",
            (ops64 * 64) as f64 / 1024.0 / dt64,
            dt64 * 1e6 / ops64 as f64,
            (ops256 * 256) as f64 / 1024.0 / dt256,
            dt256 * 1e6 / ops256 as f64,
        );
    }

    // 4. Write-Back sustained write + flush + clean-shutdown benchmark (real IOCP CacheFileStore
    //    over a realistic 150 MB/s simulated HDD with 4 ms seek latency — zero physical disks)
    {
        let dir = tempfile::tempdir()?;
        let cache_path = dir.path().join("bench_wb.owc");
        let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: 128 * 1024 * 1024,
            sector_size: 512,
            backing: Backing::Memory,
            seek_latency_us: 4_000,
            bandwidth_mb_s: Some(150),
            ..Default::default()
        })?;
        let store: Arc<dyn CacheStore> =
            Arc::new(CacheFileStore::open(&cache_path, 64 * 1024 * 1024, 0, true)?);
        let eng = CacheEngine::new(
            hdd.clone(),
            store,
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: CacheMode::WriteBack,
                policy: EnginePolicy { defer_write_secs: 0, ..EnginePolicy::default() },
                iscsi_endpoint: "127.0.0.1:0".into(),
                fg_idle_gap: Duration::from_millis(15),
                ..Default::default()
            },
        )?;

        // Write 32 MiB in 256 KiB sequential chunks (exceeds ~7.7 MiB journal -> exercises
        // continuous background flushing + backpressure pacing!)
        let chunk = vec![0x5Au8; 256 * 1024];
        let total_chunks = 128usize; // 32 MiB
        let t_w = Instant::now();
        let mut max_write_stall_ms = 0.0f64;
        for i in 0..total_chunks {
            let op_t = Instant::now();
            eng.write((i * chunk.len()) as u64, &chunk, false)?;
            let ms = op_t.elapsed().as_secs_f64() * 1000.0;
            if ms > max_write_stall_ms {
                max_write_stall_ms = ms;
            }
        }
        let write_dt = t_w.elapsed().as_secs_f64();
        let dirty_after = eng.telemetry().dirty_bytes;

        let t_drain = Instant::now();
        eng.flush_all_dirty()?;
        let drain_dt = t_drain.elapsed().as_secs_f64();

        let t_shut = Instant::now();
        eng.shutdown()?;
        let shut_ms = t_shut.elapsed().as_secs_f64() * 1000.0;

        let total_mib = (total_chunks * chunk.len()) as f64 / 1_048_576.0;
        println!(
            "[4 ] Write-Back 32 MiB sustained (150 MB/s HDD, IOCP SSD): write={:.1} MiB/s (max_stall={:.1} ms, left_dirty={:.1} MiB) | drain={:.1} ms | hdd_flushes={} | clean_shutdown={:.2} ms",
            total_mib / write_dt,
            max_write_stall_ms,
            dirty_after as f64 / 1_048_576.0,
            drain_dt * 1000.0,
            hdd.stats().flushes(),
            shut_ms,
        );
    }

    Ok(())
}
