//! Prometheus metrics, rendered in the text exposition format by hand (a few lines, no
//! dependency). Updated by the main loop, read by the HTTP server.

use std::{
    collections::BTreeMap,
    fmt::Write,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use crate::{event::Detail, rules::Severity};

#[derive(Default)]
pub struct Metrics {
    /// Indexed like [`Detail::KINDS`].
    pub events: [AtomicU64; 4],
    pub events_per_sec: [AtomicU64; 4],
    pub dropped: AtomicU64,
    pub ring_backlog: AtomicU64,
    pub ring_capacity: AtomicU64,
    pub open_unreadable: AtomicU64,
    pub open_retried: AtomicU64,
    pub processes: AtomicU64,
    pub rules: AtomicU64,
    pub alerts: Mutex<BTreeMap<(String, Severity), u64>>,
}

impl Metrics {
    pub fn alert(&self, rule: &str, severity: Severity) {
        *self
            .alerts
            .lock()
            .unwrap()
            .entry((rule.to_string(), severity))
            .or_default() += 1;
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let mut family = |name: &str, kind: &str, help: &str| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} {kind}");
        };
        family(
            "ironsight_events_total",
            "counter",
            "Events received from the kernel, by type.",
        );
        family(
            "ironsight_events_per_second",
            "gauge",
            "Events received in the last second, by type.",
        );
        family(
            "ironsight_events_dropped_total",
            "counter",
            "Events lost in the kernel because the ring buffer was full.",
        );
        family(
            "ironsight_ringbuf_backlog_bytes",
            "gauge",
            "Bytes in the ring buffer not yet read by the agent.",
        );
        family(
            "ironsight_ringbuf_capacity_bytes",
            "gauge",
            "Size of the ring buffer.",
        );
        family(
            "ironsight_open_paths_unreadable_total",
            "counter",
            "File opens whose path couldn't be read from the process, even at syscall exit.",
        );
        family(
            "ironsight_open_path_retries_total",
            "counter",
            "File opens whose path couldn't be read at syscall entry and was retried at exit.",
        );
        family(
            "ironsight_processes",
            "gauge",
            "Processes in the agent's process table.",
        );
        family(
            "ironsight_rules_loaded",
            "gauge",
            "Detection rules currently active.",
        );
        family(
            "ironsight_alerts_total",
            "counter",
            "Alerts raised, by rule and severity.",
        );
        for (i, kind) in Detail::KINDS.iter().enumerate() {
            let _ = writeln!(
                s,
                "ironsight_events_total{{type=\"{kind}\"}} {}",
                self.events[i].load(Relaxed)
            );
            let _ = writeln!(
                s,
                "ironsight_events_per_second{{type=\"{kind}\"}} {}",
                self.events_per_sec[i].load(Relaxed)
            );
        }
        for (name, v) in [
            ("ironsight_events_dropped_total", &self.dropped),
            ("ironsight_ringbuf_backlog_bytes", &self.ring_backlog),
            ("ironsight_ringbuf_capacity_bytes", &self.ring_capacity),
            (
                "ironsight_open_paths_unreadable_total",
                &self.open_unreadable,
            ),
            ("ironsight_open_path_retries_total", &self.open_retried),
            ("ironsight_processes", &self.processes),
            ("ironsight_rules_loaded", &self.rules),
        ] {
            let _ = writeln!(s, "{name} {}", v.load(Relaxed));
        }
        for ((rule, severity), n) in self.alerts.lock().unwrap().iter() {
            let _ = writeln!(
                s,
                "ironsight_alerts_total{{rule=\"{}\",severity=\"{}\"}} {n}",
                escape(rule),
                severity.as_str()
            );
        }
        s
    }
}

/// Label values may not contain raw backslashes, quotes or newlines.
fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_text() {
        let m = Metrics::default();
        m.events[0].store(5, Relaxed);
        m.alert("reverse_shell", Severity::Critical);
        m.alert("reverse_shell", Severity::Critical);
        m.alert("odd\"name", Severity::Low);
        let text = m.render();
        assert!(text.contains("ironsight_events_total{type=\"exec\"} 5\n"));
        assert!(
            text.contains(
                "ironsight_alerts_total{rule=\"reverse_shell\",severity=\"critical\"} 2\n"
            )
        );
        assert!(text.contains("rule=\"odd\\\"name\""));
        assert!(text.contains("# TYPE ironsight_events_dropped_total counter\n"));
    }
}
