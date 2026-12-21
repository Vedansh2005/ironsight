//! Settings from command-line flags and an optional TOML file. A flag given on the command
//! line wins over the file, and the file wins over the built-in default.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::Context as _;
use clap::{Parser, ValueEnum};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines.
    #[default]
    Text,
    /// One JSON object per line, for log collectors.
    Json,
}

/// eBPF runtime security agent: watches process, file and network activity in the kernel,
/// enriches it and raises alerts from YAML rules.
#[derive(Parser, Debug, Default)]
#[command(version)]
pub struct Cli {
    /// TOML config file. Flags given here override its values.
    #[arg(long, short)]
    pub config: Option<PathBuf>,
    /// Detection rules file (YAML), reloaded when it changes [default: rules/default.yaml]
    #[arg(long)]
    pub rules: Option<PathBuf>,
    /// Also append every event and alert as JSON lines to this file.
    #[arg(long)]
    pub log_file: Option<PathBuf>,
    /// Address for the dashboard, /metrics and /ws [default: 127.0.0.1:9090]
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    /// Built dashboard to serve at / [default: dashboard/dist]
    #[arg(long)]
    pub dashboard_dir: Option<PathBuf>,
    /// Filter file opens in userspace instead of the kernel (same output, more work;
    /// for benchmarking in-kernel filtering).
    #[arg(long)]
    pub no_kernel_filter: bool,
    /// Format of the agent's own log on stderr [default: text]
    #[arg(long)]
    pub log_format: Option<LogFormat>,
}

/// The config file: every key is optional.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    rules: Option<PathBuf>,
    log_file: Option<PathBuf>,
    listen: Option<SocketAddr>,
    dashboard_dir: Option<PathBuf>,
    kernel_filter: Option<bool>,
    log_format: Option<LogFormat>,
}

/// Final settings.
#[derive(Debug, PartialEq)]
pub struct Config {
    pub rules: PathBuf,
    pub log_file: Option<PathBuf>,
    pub listen: SocketAddr,
    pub dashboard_dir: PathBuf,
    pub kernel_filter: bool,
    pub log_format: LogFormat,
}

impl Config {
    pub fn load() -> anyhow::Result<Self> {
        let cli = Cli::parse();
        let file = match &cli.config {
            Some(path) => read(path)?,
            None => File::default(),
        };
        Ok(merge(cli, file))
    }
}

fn read(path: &Path) -> anyhow::Result<File> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("in {}", path.display()))
}

fn merge(cli: Cli, file: File) -> Config {
    Config {
        rules: cli
            .rules
            .or(file.rules)
            .unwrap_or_else(|| "rules/default.yaml".into()),
        log_file: cli.log_file.or(file.log_file),
        listen: cli
            .listen
            .or(file.listen)
            .unwrap_or(([127, 0, 0, 1], 9090).into()),
        dashboard_dir: cli
            .dashboard_dir
            .or(file.dashboard_dir)
            .unwrap_or_else(|| "dashboard/dist".into()),
        kernel_filter: !cli.no_kernel_filter && file.kernel_filter.unwrap_or(true),
        log_format: cli.log_format.or(file.log_format).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_file_and_flag_precedence() {
        let defaults = merge(Cli::default(), File::default());
        assert_eq!(defaults.listen.to_string(), "127.0.0.1:9090");
        assert!(defaults.kernel_filter);

        let file: File = toml::from_str(
            "listen = \"0.0.0.0:9100\"\nrules = \"/etc/ironsight/rules.yaml\"\nlog_format = \"json\"\nkernel_filter = false",
        )
        .unwrap();
        let cli = Cli {
            listen: Some("127.0.0.1:1".parse().unwrap()),
            ..Cli::default()
        };
        let c = merge(cli, file);
        assert_eq!(c.listen.to_string(), "127.0.0.1:1"); // flag beats file
        assert_eq!(c.rules, PathBuf::from("/etc/ironsight/rules.yaml")); // file beats default
        assert_eq!(c.log_format, LogFormat::Json);
        assert!(!c.kernel_filter);
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(toml::from_str::<File>("listne = \"0.0.0.0:1\"").is_err());
        assert!(toml::from_str::<File>("listen = \"not an address\"").is_err());
        assert!(toml::from_str::<File>("log_format = \"xml\"").is_err());
    }

    #[test]
    fn example_config_parses() {
        toml::from_str::<File>(include_str!("../../deploy/ironsight.toml")).unwrap();
    }
}
