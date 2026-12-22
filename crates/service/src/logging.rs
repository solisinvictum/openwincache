//! Lightweight size-capped rolling file logger for `openwincache-svc` (zero extra crate deps).
//!
//! When running as a Windows SCM service (`--service`), stdout/stderr are discarded by Windows.
//! This module tees tracing logs to `%ProgramData%\OpenWinCache\logs\openwincache-svc.log`
//! (rotating to `.log.1` above 5 MiB) while keeping stderr output for console/sandbox runs.

use parking_lot::Mutex;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::fmt::MakeWriter;

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

pub fn default_log_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("OpenWinCache").join("logs").join("openwincache-svc.log")
}

struct RotatingFile {
    path: PathBuf,
    file: Option<File>,
    written: u64,
    also_stderr: bool,
}

impl RotatingFile {
    fn open(path: &Path, also_stderr: bool) -> Self {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = fs::create_dir_all(parent);
        }
        let existing_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let file = OpenOptions::new().create(true).append(true).open(path).ok();
        RotatingFile {
            path: path.to_path_buf(),
            file,
            written: existing_len,
            also_stderr,
        }
    }

    fn rotate_if_needed(&mut self) {
        if self.written < MAX_LOG_BYTES {
            return;
        }
        let backup = self.path.with_extension("log.1");
        let _ = fs::remove_file(&backup);
        match fs::rename(&self.path, &backup) {
            Ok(()) => {
                self.file = OpenOptions::new().create(true).append(true).open(&self.path).ok();
                self.written = 0;
            }
            Err(_) => {
                // Rename failed (e.g. a holder without FILE_SHARE_DELETE): truncate the live file
                // in place so it cannot grow unbounded while rotation keeps being retried.
                let truncated = self.file.as_ref().map_or(Ok(()), |f| f.set_len(0));
                match truncated {
                    Ok(()) => self.written = 0,
                    Err(_) => {
                        // Truncate failed too: stop writing to the file (stderr still works) and
                        // re-sync `written` from the real size so rotation is retried next write.
                        self.file = None;
                        self.written = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
                    }
                }
            }
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) {
        if self.also_stderr {
            let _ = io::stderr().write_all(buf);
        }
        self.rotate_if_needed();
        if let Some(ref mut f) = self.file {
            if f.write_all(buf).is_ok() {
                self.written += buf.len() as u64;
            }
        }
    }
}

#[derive(Clone)]
struct LogMakeWriter {
    inner: Arc<Mutex<RotatingFile>>,
}

struct LogWriter {
    inner: Arc<Mutex<RotatingFile>>,
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.lock().write_bytes(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        let mut g = self.inner.lock();
        if g.also_stderr {
            let _ = io::stderr().flush();
        }
        if let Some(ref mut f) = g.file {
            let _ = f.flush();
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogMakeWriter {
    type Writer = LogWriter;
    fn make_writer(&'a self) -> Self::Writer {
        LogWriter { inner: self.inner.clone() }
    }
}

/// Initializes tracing subscriber. When `log_to_file` is true (production / SCM service),
/// writes to `%ProgramData%\OpenWinCache\logs\openwincache-svc.log` (and stderr if `!is_scm`).
pub fn init(log_to_file: bool, is_scm: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info".into());
    if log_to_file {
        let path = default_log_path();
        let writer = LogMakeWriter {
            inner: Arc::new(Mutex::new(RotatingFile::open(&path, !is_scm))),
        };
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(!is_scm)
            .with_writer(writer)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}
