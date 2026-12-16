//! IPC request dispatcher shared across sandbox, console-prod, and SCM service modes.

use crate::runtime::ServiceRuntime;
use openwincache_engine::rules::PrewarmError;
use openwincache_protocol::{
    CacheMode, CacheRuleKind, IpcRequest, IpcResponse, PrewarmPhase, WorkloadProfile,
};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn profile_label(p: WorkloadProfile) -> &'static str {
    match p {
        WorkloadProfile::Balanced => "Balanced",
        WorkloadProfile::GamingAndApps => "Gaming & apps",
        WorkloadProfile::MediaAndVideo => "Media & video",
        WorkloadProfile::Custom => "Custom",
    }
}

fn cache_mode_label(m: CacheMode) -> &'static str {
    match m {
        CacheMode::WriteBack => "Write-back",
        CacheMode::WriteThrough => "Write-through",
    }
}

pub fn build_handler(
    runtime: Arc<ServiceRuntime>,
    pipe_name: String,
    shutdown_flag: Arc<AtomicBool>,
) -> Arc<openwincache_protocol::pipe::Handler> {
    Arc::new(move |req: IpcRequest| match req {
        IpcRequest::Ping => IpcResponse::Pong,
        IpcRequest::GetStatus => IpcResponse::Status {
            running: runtime.engine().is_some() && !shutdown_flag.load(Ordering::Relaxed),
            mode: runtime.mode(),
            iscsi_addr: runtime.iscsi_addr(),
            pipe_name: pipe_name.clone(),
        },
        IpcRequest::GetSetupState => IpcResponse::SetupState(runtime.setup_state()),
        IpcRequest::ListDisks => match runtime.list_disks() {
            Ok(d) => IpcResponse::Disks(d),
            Err(e) => IpcResponse::Error { code: "disk_query".into(), message: e.to_string() },
        },
        IpcRequest::ListVolumes => match runtime.list_volumes() {
            Ok(v) => IpcResponse::Volumes(v),
            Err(e) => IpcResponse::Error { code: "volume_query".into(), message: e.to_string() },
        },
        IpcRequest::ListPartitions => match runtime.list_partitions() {
            Ok(p) => IpcResponse::Partitions(p),
            Err(e) => {
                IpcResponse::Error { code: "partition_query".into(), message: e.to_string() }
            }
        },
        IpcRequest::ApplySetup(cfg) => match runtime.apply_setup(cfg) {
            Ok(msg) => IpcResponse::Ok(msg),
            Err(e) => {
                tracing::error!(error = %e, "IPC ApplySetup failed");
                IpcResponse::Error { code: "setup_error".into(), message: e.to_string() }
            }
        },
        IpcRequest::DeactivateSetup => match runtime.deactivate() {
            Ok(()) => IpcResponse::Ok("OpenWinCache deactivated.".into()),
            Err(e) => {
                tracing::error!(error = %e, "IPC DeactivateSetup failed");
                IpcResponse::Error { code: "deactivate_error".into(), message: e.to_string() }
            }
        },
        IpcRequest::DeactivateWithCleanup { delete_cache_file } => {
            match runtime.deactivate_with_cleanup(delete_cache_file) {
                Ok(()) => IpcResponse::Ok(if delete_cache_file {
                    "OpenWinCache deactivated and cache file removed.".into()
                } else {
                    "OpenWinCache deactivated.".into()
                }),
                Err(e) => {
                    tracing::error!(error = %e, delete_cache_file, "IPC DeactivateWithCleanup failed");
                    IpcResponse::Error { code: "deactivate_error".into(), message: e.to_string() }
                }
            }
        }
        IpcRequest::ResizeCache { new_size_bytes } => {
            match runtime.resize_cache(new_size_bytes) {
                Ok(msg) => IpcResponse::Ok(msg),
                Err(e) => {
                    tracing::error!(error = %e, new_size_bytes, "IPC ResizeCache failed");
                    IpcResponse::Error { code: "resize_error".into(), message: e.to_string() }
                }
            }
        }
        IpcRequest::PrepareForUpgrade => {
            runtime.prepare_for_upgrade();
            IpcResponse::Ok("Prepared for in-place upgrade (target disk will remain offline across stop).".into())
        }
        IpcRequest::Shutdown => {
            shutdown_flag.store(true, Ordering::SeqCst);
            IpcResponse::Ok("Shutting down.".into())
        }
        other => {
            let Some(engine) = runtime.engine() else {
                return IpcResponse::Error {
                    code: "not_configured".into(),
                    message: "OpenWinCache is awaiting initial setup".into(),
                };
            };
            match other {
                IpcRequest::GetTelemetry => IpcResponse::Telemetry(engine.telemetry()),
                IpcRequest::GetPolicy => {
                    let (profile, policy) = engine.policy();
                    IpcResponse::Policy { profile, policy }
                }
                IpcRequest::ListRules => IpcResponse::Rules(engine.list_rules()),
                IpcRequest::SetProfile(p) => {
                    let _ = engine.set_profile(p);
                    runtime.sync_live_config();
                    IpcResponse::Ok(format!("Workload profile set to {}.", profile_label(p)))
                }
                IpcRequest::SetPolicy(pol) => {
                    let p = engine.set_policy(pol);
                    runtime.sync_live_config();
                    IpcResponse::Ok(format!(
                        "Performance settings applied ({} profile).",
                        profile_label(p)
                    ))
                }
                IpcRequest::SetCacheMode(m) => match engine.set_cache_mode(m) {
                    Ok(()) => {
                        runtime.sync_live_config();
                        IpcResponse::Ok(format!("Caching mode set to {}.", cache_mode_label(m)))
                    }
                    Err(e) => {
                        IpcResponse::Error { code: "mode_error".into(), message: e.to_string() }
                    }
                },
                IpcRequest::AddRule(kind) => {
                    if let CacheRuleKind::ExcludeFolder(ref p) | CacheRuleKind::PinFolder(ref p) =
                        kind
                    {
                        runtime.ensure_production_rule_volumes();
                        if let Err(e) = engine.rules().validate_folder_drive(p) {
                            let code = match e {
                                PrewarmError::WrongDrive { .. } => "rule_wrong_drive",
                                _ => "rule_invalid_path",
                            };
                            return IpcResponse::Error {
                                code: code.into(),
                                message: e.to_string(),
                            };
                        }
                    }
                    let r = engine.add_rule(kind);
                    runtime.sync_live_config();
                    IpcResponse::Ok(format!("Added rule #{}.", r.id))
                }
                IpcRequest::RemoveRule(id) => {
                    if engine.remove_rule(id) {
                        runtime.sync_live_config();
                        IpcResponse::Ok(format!("Removed rule #{id}."))
                    } else {
                        IpcResponse::Error {
                            code: "not_found".into(),
                            message: format!("rule {id} not found"),
                        }
                    }
                }
                IpcRequest::TriggerPrewarm { folder } => {
                    runtime.ensure_production_rule_volumes();
                    match engine.start_prewarm(&folder) {
                        Ok(status) if status.phase == PrewarmPhase::CacheFull => IpcResponse::Ok(
                            "Cache is full of pinned or actively hot data; nothing was evicted."
                                .into(),
                        ),
                        Ok(_) => IpcResponse::Ok(format!("Started pre-warming {folder}.")),
                        Err(e) => {
                            let code = match e.get_ref().and_then(|r| r.downcast_ref::<PrewarmError>())
                            {
                                Some(PrewarmError::InvalidPath) => "prewarm_invalid_path",
                                Some(PrewarmError::WrongDrive { .. }) => "prewarm_wrong_drive",
                                Some(PrewarmError::NoDriveLetter) => "prewarm_no_drive_letter",
                                Some(PrewarmError::SandboxMode) => "prewarm_sandbox_unsupported",
                                Some(PrewarmError::FolderNotFound) => "prewarm_not_found",
                                Some(PrewarmError::NotADirectory) => "prewarm_not_a_directory",
                                None if e.kind() == io::ErrorKind::AlreadyExists => {
                                    "prewarm_already_running"
                                }
                                None => "prewarm_error",
                            };
                            IpcResponse::Error { code: code.into(), message: e.to_string() }
                        }
                    }
                }
                IpcRequest::CancelPrewarm => {
                    if engine.cancel_prewarm() {
                        IpcResponse::Ok("Cancelling pre-warm…".into())
                    } else {
                        IpcResponse::Ok("No pre-warm is currently running.".into())
                    }
                }
                IpcRequest::FlushDirty => match engine.flush_all_dirty() {
                    Ok(()) => IpcResponse::Ok("Flushed all pending writes to the hard drive.".into()),
                    Err(e) => {
                        IpcResponse::Error { code: "flush_error".into(), message: e.to_string() }
                    }
                },
                IpcRequest::ResetCache => match engine.reset_cache() {
                    Ok(()) => IpcResponse::Ok("Cache cleared.".into()),
                    Err(e) => {
                        IpcResponse::Error { code: "reset_error".into(), message: e.to_string() }
                    }
                },
                _ => unreachable!(),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::SandboxDefaults;
    use openwincache_protocol::{CacheBackendKind, CacheMode, ServiceMode, SetupConfig, WorkloadProfile};

    #[test]
    fn ipc_prewarm_and_folder_rule_enforce_cached_drive_with_structured_codes() {
        let rt = ServiceRuntime::new(
            ServiceMode::Sandbox,
            false,
            None,
            SandboxDefaults {
                hdd_mb: 16,
                cache_mb: 8,
                hdd_latency_ms: 1,
                ssd_latency_us: 10,
                temp_file: false,
                port: 0,
            },
        );
        rt.apply_setup(SetupConfig {
            cache_backend: CacheBackendKind::VirtualMemory,
            target_hdd_disk: 2, // Virtual Secondary Games HDD -> D:
            target_hdd_label: "Disk 2 — Virtual Secondary Games HDD (D:)".into(),
            cache_size_gb: 16,
            cache_mode: CacheMode::WriteThrough,
            profile: WorkloadProfile::Balanced,
            iscsi_port: 0,
            ram_cache_mib: 0,
            ..Default::default()
        })
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let handler = build_handler(rt.clone(), r"\\.\pipe\test".into(), stop);

        // Wrong drive for prewarm -> prewarm_wrong_drive
        match handler(IpcRequest::TriggerPrewarm { folder: r"C:\Users\Test".into() }) {
            IpcResponse::Error { code, message } => {
                assert_eq!(code, "prewarm_wrong_drive");
                assert!(message.contains("C:"));
                assert!(message.contains("D:"));
            }
            other => panic!("expected prewarm_wrong_drive, got {other:?}"),
        }

        // Invalid path for prewarm -> prewarm_invalid_path
        match handler(IpcRequest::TriggerPrewarm { folder: "relative\\dir".into() }) {
            IpcResponse::Error { code, .. } => assert_eq!(code, "prewarm_invalid_path"),
            other => panic!("expected prewarm_invalid_path, got {other:?}"),
        }

        // Right drive in sandbox -> prewarm_sandbox_unsupported
        match handler(IpcRequest::TriggerPrewarm { folder: r"D:\Games\Hot".into() }) {
            IpcResponse::Error { code, .. } => assert_eq!(code, "prewarm_sandbox_unsupported"),
            other => panic!("expected prewarm_sandbox_unsupported, got {other:?}"),
        }

        // Folder rule on wrong drive -> rule_wrong_drive
        match handler(IpcRequest::AddRule(CacheRuleKind::PinFolder(r"C:\Windows".into()))) {
            IpcResponse::Error { code, .. } => assert_eq!(code, "rule_wrong_drive"),
            other => panic!("expected rule_wrong_drive, got {other:?}"),
        }

        // Folder rule on cached drive -> Ok
        match handler(IpcRequest::AddRule(CacheRuleKind::PinFolder(r"D:\Games".into()))) {
            IpcResponse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }

        // Extension rule is drive-agnostic -> Ok
        match handler(IpcRequest::AddRule(CacheRuleKind::ExcludeExtension("mkv".into()))) {
            IpcResponse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }

        // PrepareForUpgrade hint returns Ok
        match handler(IpcRequest::PrepareForUpgrade) {
            IpcResponse::Ok(_) => {}
            other => panic!("expected Ok, got {other:?}"),
        }

        rt.shutdown();
    }
}
