//! Sequential-stream detection and the policy decisions built on it.

use crate::rules::RuleAction;
use openwincache_protocol::EnginePolicy;
use parking_lot::Mutex;

const MAX_STREAMS: usize = 32;
/// A single read at least this large is treated as streaming even if it has no predecessor.
const BIG_READ: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    pub is_sequential: bool,
    /// Bytes of the run including the current request.
    pub run_bytes: u64,
}

struct Stream {
    next: u64,
    run_bytes: u64,
    last_access: u64,
}

pub struct SequentialDetector {
    inner: Mutex<(Vec<Stream>, u64)>,
}

impl Default for SequentialDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl SequentialDetector {
    pub fn new() -> Self {
        SequentialDetector { inner: Mutex::new((Vec::with_capacity(MAX_STREAMS), 0)) }
    }

    /// Forgets all tracked streams.
    pub fn reset(&self) {
        let mut g = self.inner.lock();
        g.0.clear();
    }

    pub fn observe(&self, offset: u64, len: u64) -> StreamInfo {
        let mut g = self.inner.lock();
        g.1 = g.1.wrapping_add(1);
        let tick = g.1;
        let streams = &mut g.0;
        if let Some(s) = streams.iter_mut().find(|s| s.next == offset) {
            s.run_bytes = s.run_bytes.saturating_add(len);
            s.next = offset.saturating_add(len);
            s.last_access = tick;
            return StreamInfo { is_sequential: true, run_bytes: s.run_bytes };
        }
        let st = Stream { next: offset.saturating_add(len), run_bytes: len, last_access: tick };
        if streams.len() < MAX_STREAMS {
            streams.push(st);
        } else if let Some(victim) = streams.iter_mut().min_by_key(|s| s.last_access) {
            *victim = st;
        }
        StreamInfo { is_sequential: len >= BIG_READ, run_bytes: len }
    }
}

/// Whether a read miss should be admitted to the SSD cache.
/// Precedence: rule (Exclude > Pin) overrides the workload profile.
pub fn should_cache_read(stream: StreamInfo, freq_estimate: u8, policy: &EnginePolicy, rule: RuleAction) -> bool {
    match rule {
        RuleAction::Exclude => return false,
        RuleAction::Pin => return true,
        RuleAction::None => {}
    }
    if stream.is_sequential && stream.run_bytes >= policy.sequential_threshold_kb as u64 * 1024 {
        if policy.sequential_bypass {
            return false;
        }
        return freq_estimate >= policy.sequential_promotion_hits;
    }
    true
}

/// Number of blocks to read ahead after the current request.
pub fn readahead_blocks(stream: StreamInfo, policy: &EnginePolicy, rule: RuleAction) -> u32 {
    if rule == RuleAction::Exclude || policy.readahead_blocks == 0 || !stream.is_sequential {
        return 0;
    }
    if policy.sequential_bypass {
        return 0;
    }
    policy.readahead_blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwincache_protocol::WorkloadProfile;

    #[test]
    fn detects_sequential_runs() {
        let d = SequentialDetector::new();
        let a = d.observe(0, 65536);
        assert!(!a.is_sequential);
        let b = d.observe(65536, 65536);
        assert!(b.is_sequential);
        assert_eq!(b.run_bytes, 131072);
        let c = d.observe(10_000_000, 4096);
        assert!(!c.is_sequential);
        assert!(d.observe(131072, 65536).is_sequential); // interleaved stream still tracked
        assert!(d.observe(50_000_000, 1 << 20).is_sequential); // big single read
    }

    #[test]
    fn profile_policies() {
        let long = StreamInfo { is_sequential: true, run_bytes: 10 << 20 };
        let small = StreamInfo { is_sequential: false, run_bytes: 4096 };
        let gaming = EnginePolicy::for_profile(WorkloadProfile::GamingAndApps);
        let media = EnginePolicy::for_profile(WorkloadProfile::MediaAndVideo);
        let bal = EnginePolicy::for_profile(WorkloadProfile::Balanced);
        assert!(!should_cache_read(long, 5, &gaming, RuleAction::None));
        assert!(should_cache_read(small, 1, &gaming, RuleAction::None));
        assert!(should_cache_read(long, 1, &media, RuleAction::None));
        assert!(!should_cache_read(long, 1, &bal, RuleAction::None));
        assert!(should_cache_read(long, 2, &bal, RuleAction::None));
        assert_eq!(readahead_blocks(long, &media, RuleAction::None), 4);
        assert_eq!(readahead_blocks(long, &gaming, RuleAction::None), 0);
        assert_eq!(readahead_blocks(small, &media, RuleAction::None), 0);
    }

    #[test]
    fn rules_override_profile() {
        let long = StreamInfo { is_sequential: true, run_bytes: 10 << 20 };
        let gaming = EnginePolicy::for_profile(WorkloadProfile::GamingAndApps);
        let media = EnginePolicy::for_profile(WorkloadProfile::MediaAndVideo);
        assert!(should_cache_read(long, 0, &gaming, RuleAction::Pin));
        assert!(!should_cache_read(long, 9, &media, RuleAction::Exclude));
        assert_eq!(readahead_blocks(long, &media, RuleAction::Exclude), 0);
    }
}
