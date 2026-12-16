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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
