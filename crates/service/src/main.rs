//! `openwincache-svc`: headless cache service (Sandbox, Windows SCM Service, or Console Production).

mod chap_secret;
mod config;
mod ipc_handler;
mod logging;
mod msiscsi;
mod recovery;
mod runtime;
mod scm;

use anyhow::Result;
use clap::Parser;
use openwincache_engine::backend::windows_disk::allow_physical_access;
use openwincache_protocol::{
    pipe, CacheBackendKind, CacheMode, EnginePolicy, ServiceMode, SetupConfig, WorkloadProfile,
    DEFAULT_ISCSI_PORT, DEFAULT_PIPE_NAME, SANDBOX_PIPE_NAME,
};
use runtime::{SandboxDefaults, ServiceRuntime};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "openwincache-svc", about = "OpenWinCache headless cache service")]
struct Args {
    /// Run in safe virtual sandbox mode (virtual HDD + virtual SSD, zero admin, zero OS touch)
    #[arg(long)]
    sandbox: bool,
    /// Run as Windows SCM service (production)
    #[arg(long)]
    service: bool,
    /// Run production mode in foreground console
    #[arg(long)]
    console_prod: bool,
    /// Start in AwaitingSetup state so the user can configure drives from the desktop UI
    #[arg(long)]
    await_setup: bool,
    /// Override persistent config.json path (production mode)
    #[arg(long)]
    config: Option<PathBuf>,

    // Sandbox options
    #[arg(long, default_value_t = 64)]
    hdd_mb: u64,
    #[arg(long, default_value_t = 16)]
    cache_mb: u64,
    #[arg(long, default_value_t = 4)]
    hdd_latency_ms: u64,
    #[arg(long, default_value_t = 50)]
    ssd_latency_us: u64,
    #[arg(long)]
    temp_file: bool,

    // Common / networking
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    pipe: Option<String>,
    #[arg(long)]
    write_back: bool,

    // Optional production CLI overrides (otherwise loaded from config.json or configured via UI)
    #[arg(long)]
    physical_disk: Option<u32>,
    #[arg(long)]
    cache_file: Option<PathBuf>,
    #[arg(long)]
    cache_partition_disk: Option<u32>,
    #[arg(long)]
    cache_partition_num: Option<u32>,
    #[arg(long, default_value_t = 1024)]
    prod_cache_mb: u64,
    #[arg(long)]
    attach_msiscsi: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    logging::init(args.service || args.console_prod, args.service);

    if args.service {
        return scm::run_as_service(move |stop| {
            run_production(args, stop).map_err(std::io::Error::other)
        })
        .map_err(Into::into);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let _ = ctrlc::set_handler(move || {
        s2.store(true, Ordering::SeqCst);
    });

    if args.console_prod {
        run_production(args, stop)
    } else {
        // Default to safe Sandbox mode unless production/service was explicitly requested.
        run_sandbox(args, stop)
    }
}

fn run_sandbox(args: Args, stop: Arc<AtomicBool>) -> Result<()> {
    let port = args.port.unwrap_or(DEFAULT_ISCSI_PORT);
    let pipe_name = args.pipe.unwrap_or_else(|| SANDBOX_PIPE_NAME.into());
    let mode = if args.write_back { CacheMode::WriteBack } else { CacheMode::WriteThrough };

    let defaults = SandboxDefaults {
        hdd_mb: args.hdd_mb,
        cache_mb: args.cache_mb,
        hdd_latency_ms: args.hdd_latency_ms,
        ssd_latency_us: args.ssd_latency_us,
        temp_file: args.temp_file,
        port,
    };
    let runtime = ServiceRuntime::new(ServiceMode::Sandbox, false, None, defaults);

    if !args.await_setup {
        let default_cfg = SetupConfig {
            cache_backend: if args.temp_file {
                CacheBackendKind::VirtualTempFile
            } else {
                CacheBackendKind::VirtualMemory
            },
            target_hdd_disk: 2,
            target_hdd_label: "Virtual Secondary Games HDD (D:)".into(),
            target_drive_letters: vec!["D:".into()],
            cache_size_gb: 0, // Use SandboxDefaults::cache_mb directly
            cache_mode: mode,
            profile: WorkloadProfile::Balanced,
            policy: EnginePolicy::default(),
            rules: Vec::new(),
            attach_msiscsi: false,
            iscsi_port: port,
            ram_cache_mib: 0,
            ..Default::default()
        };
        runtime.apply_setup(default_cfg)?;
    } else {
        tracing::info!(
            pipe = %pipe_name,
            "OpenWinCache SANDBOX service started in AwaitingSetup mode (zero physical disks touched)"
        );
    }

    let handler = ipc_handler::build_handler(runtime.clone(), pipe_name.clone(), stop.clone());
    let pipe_srv = pipe::serve(&pipe_name, false, handler)?;

    tracing::info!(
        pipe = %pipe_name,
        iscsi = %runtime.iscsi_addr(),
        await_setup = args.await_setup,
        "OpenWinCache SANDBOX IPC ready"
    );

    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }

    tracing::info!("shutting down sandbox service...");
    pipe_srv.shutdown();
    runtime.shutdown();
    tracing::info!("sandbox service exited cleanly");
    Ok(())
}

fn build_cli_prod_config(args: &Args, disk_num: u32) -> Result<SetupConfig> {
    let cache_backend = if let Some(ref path) = args.cache_file {
        CacheBackendKind::CacheFile { path: path.to_string_lossy().into_owned() }
    } else if let Some(pdisk) = args.cache_partition_disk {
        CacheBackendKind::DedicatedPartition {
            disk_number: pdisk,
            partition_number: args.cache_partition_num.unwrap_or(1),
        }
    } else {
        anyhow::bail!("either --cache-file or --cache-partition-disk is required with --physical-disk");
    };

    let mode = if args.write_back { CacheMode::WriteBack } else { CacheMode::WriteThrough };
    // Round up to whole GiB without overflow, then require the result to fit u32.
    let rounded_gb = args
        .prod_cache_mb
        .checked_add(1023)
        .ok_or_else(|| anyhow::anyhow!("--prod-cache-mb {} overflows the GiB rounding", args.prod_cache_mb))?
        / 1024;
    let cache_size_gb = u32::try_from(rounded_gb.max(1)).map_err(|_| {
        anyhow::anyhow!("--prod-cache-mb {} yields {} GiB, which does not fit u32", args.prod_cache_mb, rounded_gb)
    })?;
    Ok(SetupConfig {
        cache_backend,
        target_hdd_disk: disk_num,
        target_hdd_label: format!("PhysicalDrive{disk_num}"),
        target_drive_letters: Vec::new(),
        cache_size_gb,
        cache_mode: mode,
        profile: WorkloadProfile::Balanced,
        policy: EnginePolicy::default(),
        rules: Vec::new(),
        attach_msiscsi: args.attach_msiscsi,
        iscsi_port: args.port.unwrap_or(DEFAULT_ISCSI_PORT),
        ram_cache_mib: openwincache_protocol::DEFAULT_RAM_CACHE_MIB,
        ..Default::default()
    })
}

fn run_production(args: Args, stop: Arc<AtomicBool>) -> Result<()> {
    allow_physical_access();
    let config_path = args.config.clone().unwrap_or_else(config::default_config_path);
    let pipe_name = args.pipe.clone().unwrap_or_else(|| DEFAULT_PIPE_NAME.into());
    let runtime = ServiceRuntime::new(
        ServiceMode::Production,
        args.service,
        Some(config_path.clone()),
        SandboxDefaults::default(),
    );

    if let Some(disk_num) = args.physical_disk {
        let cfg = build_cli_prod_config(&args, disk_num)?;
        runtime.apply_setup(cfg)?;
    } else if !args.await_setup {
        match config::load_config(&config_path) {
            Ok(Some(cfg)) => {
                let delays: Vec<Duration> =
                    runtime::BOOT_RETRY_DELAYS_SECS.iter().map(|&s| Duration::from_secs(s)).collect();
                runtime.start_saved_config(cfg, &delays);
            }
            Ok(None) => {
                tracing::info!(
                    path = %config_path.display(),
                    "no config.json found; starting in AwaitingSetup state"
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to load config.json; awaiting setup via UI");
                runtime.set_last_error(Some(format!("Failed to load saved config: {e}")));
            }
        }
    }

    let handler = ipc_handler::build_handler(runtime.clone(), pipe_name.clone(), stop.clone());
    let pipe_srv = pipe::serve(&pipe_name, true, handler)?;

    if args.service {
        scm::notify_running();
    }

    tracing::info!(
        pipe = %pipe_name,
        iscsi = %runtime.iscsi_addr(),
        configured = runtime.setup_state().configured,
        "OpenWinCache production service started"
    );

    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }

    pipe_srv.shutdown();
    runtime.shutdown_with_reboot_hint(args.service && scm::is_os_shutdown());
    Ok(())
}
