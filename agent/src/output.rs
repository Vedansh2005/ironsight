//! Where events and alerts go: JSON lines on stdout, optionally a file, and the WebSocket
//! stream. Each value is serialized once and the same line is reused for every output.

use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Stdout, Write},
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use serde::Serialize;
use tokio::sync::broadcast;

pub struct Output {
    stdout: BufWriter<Stdout>,
    file: Option<BufWriter<File>>,
    stream: broadcast::Sender<Arc<str>>,
}

impl Output {
    pub fn new(
        log_file: Option<&Path>,
        stream: broadcast::Sender<Arc<str>>,
    ) -> anyhow::Result<Self> {
        let file = log_file
            .map(|p| {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .with_context(|| format!("opening {}", p.display()))
            })
            .transpose()?;
        Ok(Self {
            stdout: BufWriter::new(std::io::stdout()),
            file: file.map(BufWriter::new),
            stream,
        })
    }

    pub fn emit<T: Serialize>(&mut self, value: &T) -> anyhow::Result<()> {
        let line = serde_json::to_string(value)?;
        writeln!(self.stdout, "{line}")?;
        if let Some(f) = &mut self.file {
            writeln!(f, "{line}")?;
        }
        // An error only means no WebSocket client is connected right now.
        let _ = self.stream.send(line.into());
        Ok(())
    }

    /// Called after each batch of events, so output is buffered but never stale.
    pub fn flush(&mut self) -> std::io::Result<()> {
        self.stdout.flush()?;
        if let Some(f) = &mut self.file {
            f.flush()?;
        }
        Ok(())
    }
}

/// Turns kernel timestamps (ns since boot) into wall-clock time.
pub struct Clock {
    /// Unix time of boot, in milliseconds.
    boot_ms: u64,
}

impl Clock {
    /// shortcut: boot time is computed once from /proc/uptime (10 ms resolution); NTP
    /// adjustments after startup are not followed. Fine for log timestamps.
    pub fn new() -> anyhow::Result<Self> {
        let uptime: f64 = std::fs::read_to_string("/proc/uptime")?
            .split_whitespace()
            .next()
            .context("empty /proc/uptime")?
            .parse()?;
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        Ok(Self {
            boot_ms: now_ms - (uptime * 1000.0) as u64,
        })
    }

    pub fn time(&self, ts_ns: u64) -> String {
        rfc3339(self.boot_ms + ts_ns / 1_000_000)
    }
}

/// Unix milliseconds as UTC RFC 3339, e.g. `2026-12-21T04:27:33.123Z`.
fn rfc3339(unix_ms: u64) -> String {
    let (secs, ms) = (unix_ms / 1000, unix_ms % 1000);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::rfc3339;

    #[test]
    fn formats_utc_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_735_000_000_123), "2024-12-24T00:26:40.123Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z"); // leap day
        assert_eq!(rfc3339(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
    }
}
