//! Background thread that flushes deferred writes held in the RAM L1 (see `ram_cache.rs`).
//!
//! The thread only schedules: every `interval` (or when kicked) it runs the tick closure supplied
//! by the engine, which picks due blocks, writes them to the lower tier and cleans them. After a
//! failed tick it backs off exponentially (100 ms .. 30 s) and ignores kicks meanwhile, so a
//! failing lower tier is not hammered by writers waiting for space.

use parking_lot::{Condvar, Mutex};
use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub use openwincache_protocol::RamFlushMode;

/// Result of one flush tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    /// Nothing was due.
    Idle,
    /// Something was flushed; run again right away.
    Progress,
    /// The lower tier failed; back off.
    Failed,
    /// The engine is gone or shutting down.
    Exit,
}

#[derive(Default)]
struct State {
    stop: bool,
    kicked: bool,
}

/// Wake-up handle shared by the engine (kick on write pressure) and the flusher thread.
#[derive(Default)]
pub struct RamFlusherCtl {
    state: Mutex<State>,
    cv: Condvar,
}

impl RamFlusherCtl {
    /// Asks the flusher to run a tick now (urgent flush on write pressure).
    pub fn kick(&self) {
        let mut st = self.state.lock();
        if !st.kicked {
            st.kicked = true;
            self.cv.notify_all();
        }
    }

    fn stop(&self) {
        let mut st = self.state.lock();
        st.stop = true;
        self.cv.notify_all();
    }
}

pub struct RamFlusher {
    ctl: Arc<RamFlusherCtl>,
    thread: Option<JoinHandle<()>>,
}

impl RamFlusher {
    pub fn start<F>(ctl: Arc<RamFlusherCtl>, interval: Duration, mut tick: F) -> io::Result<RamFlusher>
    where
        F: FnMut() -> Tick + Send + 'static,
    {
        let c = ctl.clone();
        let thread = std::thread::Builder::new().name("owc-ram-flusher".into()).spawn(move || {
            let mut backoff = Duration::ZERO;
            let mut again = false;
            loop {
                {
                    let mut st = c.state.lock();
                    if !backoff.is_zero() {
                        // Back off without reacting to kicks; only stop ends the wait early.
                        let until = Instant::now() + backoff;
                        while !st.stop {
                            let now = Instant::now();
                            if now >= until {
                                break;
                            }
                            c.cv.wait_for(&mut st, until - now);
                        }
                    } else if !again && !st.kicked && !st.stop {
                        c.cv.wait_for(&mut st, interval);
                    }
                    if st.stop {
                        break;
                    }
                    st.kicked = false;
                }
                again = false;
                match tick() {
                    Tick::Exit => break,
                    Tick::Idle => backoff = Duration::ZERO,
                    Tick::Progress => {
                        backoff = Duration::ZERO;
                        again = true;
                    }
                    Tick::Failed => {
                        backoff = (backoff * 2).clamp(Duration::from_millis(100), Duration::from_secs(30));
                    }
                }
            }
        })?;
        Ok(RamFlusher { ctl, thread: Some(thread) })
    }

    /// Stops the thread and waits for it (unless called from the flusher thread itself, which can
    /// happen when the tick held the last engine reference).
    pub fn stop(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.ctl.stop();
        if let Some(t) = self.thread.take() {
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for RamFlusher {
    // Joins too, so no tick keeps writing to the lower tiers after the owner is gone
    // (Drop simulates a crash in the tests).
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// Foreground I/O pause after which the disk counts as idle.
pub const IDLE_AFTER_MS: u64 = 1000;
/// Upper bound of the averaging window of [`RamFlushMode::Average`].
pub const AVERAGE_WINDOW_MAX_MS: u64 = 120_000;

/// State the flush policy decides on (all sizes in dirty blocks).
#[derive(Clone, Copy, Debug)]
pub struct FlushInput {
    pub mode: RamFlushMode,
    pub dirty: usize,
    /// Write space (maximum number of dirty blocks).
    pub cap: usize,
    pub now_ms: u64,
    /// Start of the current latency interval (Native timer).
    pub period_start_ms: u64,
    pub latency_ms: u64,
    /// No foreground I/O for [`IDLE_AFTER_MS`].
    pub idle: bool,
    /// Intelligent/Buffer: threshold flushes also while busy.
    pub ignore_idle: bool,
    /// Interval between two flusher ticks.
    pub tick_ms: u64,
}

/// What one tick flushes: the `count` oldest dirty blocks. `period_due` means the latency
/// interval expired; the caller restarts it after the flush succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlushPlan {
    pub count: usize,
    pub period_due: bool,
}

/// Flush policy of the write modes (modelled on PrimoCache, see [`RamFlushMode`]).
///
/// Every mode flushes urgently when the write space is at least 95 % full (down to 80 %), so
/// writers waiting for space make progress even while the threshold flushes wait for idle.
pub fn flush_plan(i: &FlushInput) -> FlushPlan {
    let (dirty, cap) = (i.dirty, i.cap.max(1));
    if dirty == 0 {
        return FlushPlan { count: 0, period_due: false };
    }
    let urgent = if dirty * 20 >= cap * 19 { dirty.saturating_sub(cap * 4 / 5) } else { 0 };
    let gate = i.idle || i.ignore_idle;
    let mut count = urgent;
    let mut period_due = false;
    match i.mode {
        RamFlushMode::Average => {
            let window = i.latency_ms.clamp(1, AVERAGE_WINDOW_MAX_MS);
            let share = (dirty as u64 * i.tick_ms.max(1)).div_ceil(window) as usize;
            count = count.max(share.max(1));
        }
        mode => {
            period_due = i.now_ms.saturating_sub(i.period_start_ms) >= i.latency_ms;
            if period_due {
                count = dirty;
            }
            match mode {
                RamFlushMode::Intelligent if gate && dirty * 10 >= cap * 9 => {
                    count = count.max((cap * 15).div_ceil(100));
                }
                RamFlushMode::IdleFlush if i.idle => count = dirty,
                RamFlushMode::Buffer if gate && dirty * 10 >= cap * 4 => {
                    count = count.max(dirty.saturating_sub(cap / 5));
                }
                _ => {}
            }
        }
    }
    FlushPlan { count: count.min(dirty), period_due }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn inp(mode: RamFlushMode, dirty: usize, age_ms: u64, idle: bool) -> FlushInput {
        FlushInput {
            mode,
            dirty,
            cap: 1000,
            now_ms: 100_000 + age_ms,
            period_start_ms: 100_000,
            latency_ms: 10_000,
            idle,
            ignore_idle: false,
            tick_ms: 1000,
        }
    }

    #[test]
    fn native_flushes_everything_when_the_interval_expires() {
        use RamFlushMode::*;
        for m in [Native, Intelligent, IdleFlush, Buffer] {
            assert_eq!(flush_plan(&inp(m, 100, 9_999, false)).count, 0, "{m:?}");
            assert_eq!(flush_plan(&inp(m, 100, 10_000, false)), FlushPlan { count: 100, period_due: true }, "{m:?}");
        }
        assert_eq!(flush_plan(&inp(Native, 300, 0, true)).count, 0, "Native ignores idle");
    }

    #[test]
    fn urgent_flush_in_every_mode() {
        use RamFlushMode::*;
        for m in [Native, Intelligent, IdleFlush, Buffer, Average] {
            assert!(flush_plan(&inp(m, 950, 0, false)).count >= 150, "{m:?}");
            if m != Average {
                assert_eq!(flush_plan(&inp(m, 949, 0, false)).count, 0, "{m:?}");
            }
        }
    }

    #[test]
    fn intelligent_threshold_waits_for_idle_unless_ignored() {
        let p = inp(RamFlushMode::Intelligent, 900, 0, false);
        assert_eq!(flush_plan(&p).count, 0);
        assert_eq!(flush_plan(&FlushInput { idle: true, ..p }).count, 150);
        assert_eq!(flush_plan(&FlushInput { ignore_idle: true, ..p }).count, 150);
        assert_eq!(flush_plan(&inp(RamFlushMode::Intelligent, 899, 0, true)).count, 0);
    }

    #[test]
    fn idle_flush_empties_when_idle() {
        assert_eq!(flush_plan(&inp(RamFlushMode::IdleFlush, 7, 0, true)).count, 7);
        assert_eq!(flush_plan(&inp(RamFlushMode::IdleFlush, 7, 0, false)).count, 0);
    }

    #[test]
    fn buffer_keeps_80_percent_free() {
        assert_eq!(flush_plan(&inp(RamFlushMode::Buffer, 400, 0, true)).count, 200);
        assert_eq!(flush_plan(&inp(RamFlushMode::Buffer, 399, 0, true)).count, 0);
        assert_eq!(flush_plan(&inp(RamFlushMode::Buffer, 600, 0, false)).count, 0);
    }

    #[test]
    fn average_spreads_over_the_window() {
        // 10 s latency, 1 s ticks: a tenth per tick, at least one block, no interval burst.
        assert_eq!(flush_plan(&inp(RamFlushMode::Average, 500, 0, false)).count, 50);
        assert_eq!(flush_plan(&inp(RamFlushMode::Average, 3, 0, false)).count, 1);
        assert_eq!(flush_plan(&inp(RamFlushMode::Average, 500, 50_000, false)), FlushPlan { count: 50, period_due: false });
        // The window is capped at 120 s.
        let p = FlushInput { latency_ms: 3_600_000, ..inp(RamFlushMode::Average, 600, 0, false) };
        assert_eq!(flush_plan(&p).count, 5);
        assert_eq!(flush_plan(&inp(RamFlushMode::Average, 0, 0, true)).count, 0);
    }

    #[test]
    fn kick_runs_tick_and_progress_repeats() {
        let ctl = Arc::new(RamFlusherCtl::default());
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let f = RamFlusher::start(ctl.clone(), Duration::from_secs(3600), move || {
            let k = n2.fetch_add(1, Ordering::SeqCst);
            if k < 3 {
                Tick::Progress
            } else {
                Tick::Idle
            }
        })
        .unwrap();
        ctl.kick();
        let t0 = Instant::now();
        while n.load(Ordering::SeqCst) < 4 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(n.load(Ordering::SeqCst), 4);
        f.stop();
    }

    #[test]
    fn failed_tick_backs_off() {
        let ctl = Arc::new(RamFlusherCtl::default());
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let f = RamFlusher::start(ctl.clone(), Duration::from_millis(1), move || {
            n2.fetch_add(1, Ordering::SeqCst);
            Tick::Failed
        })
        .unwrap();
        for _ in 0..50 {
            ctl.kick();
            std::thread::sleep(Duration::from_millis(5));
        }
        // 250 ms with backoff 100, 200, ... allows only a handful of attempts.
        assert!(n.load(Ordering::SeqCst) <= 4, "no backoff: {}", n.load(Ordering::SeqCst));
        f.stop();
    }
}
