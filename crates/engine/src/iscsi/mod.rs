//! Loopback iSCSI target (RFC 3720 + SCSI SBC-3/SPC-4) and built-in test initiator.

pub mod chap;
pub mod initiator;
pub mod pdu;
pub mod scsi;
pub mod target;
pub mod timing;

pub use initiator::IscsiInitiatorClient;
pub use target::IscsiTargetServer;

pub const DEFAULT_TARGET_IQN: &str = "iqn.2026-04.org.openwincache:disk0";
