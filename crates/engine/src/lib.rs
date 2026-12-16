//! OpenWinCache cache engine: block-level SSD cache for a slower HDD.

pub mod aligned;
pub mod backend;
pub mod engine;
pub mod eviction;
pub mod flusher;
pub mod iscsi;
pub mod journal;
pub mod ram_cache;
pub mod ram_flusher;
pub mod regions;
pub mod rules;
pub mod seq_detect;
pub mod sketch;
pub mod superblock;
pub mod traits;

pub use engine::{CacheEngine, EngineConfig, IndexReloadReason};
pub use traits::{BlockDevice, CacheStore};
