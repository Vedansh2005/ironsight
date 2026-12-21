//! Detection rules: YAML files of conditions on enriched events, checked against every event.
//!
//! ```yaml
//! - name: shell_spawned_by_web_server
//!   severity: high
//!   event: exec
//!   match:                    # every condition must hold
//!     - field: process.name
//!       in: [sh, bash]
//!     - field: parent.name
//!       in: [nginx, apache2, httpd, node]
//! ```

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Context as _, bail};
use serde::{Deserialize, Deserializer, Serialize};

use crate::event::{Detail, Record};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventType {
    Exec,
    Exit,
    Open,
    Connect,
}

impl EventType {
    fn of(d: &Detail) -> Self {
        match d {
            Detail::Exec { .. } => Self::Exec,
            Detail::Exit => Self::Exit,
            Detail::Open { .. } => Self::Open,
            Detail::Connect { .. } => Self::Connect,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    pub event: EventType,
    #[serde(rename = "match", default)]
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Condition {
    pub field: Field,
    #[serde(flatten)]
    pub op: Op,
}

/// Each operator takes a list; numbers and booleans in it are compared as text.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Some value equals some list item.
    In(#[serde(deserialize_with = "texts")] Vec<String>),
    /// No value equals any list item.
    NotIn(#[serde(deserialize_with = "texts")] Vec<String>),
    /// Some value starts with some list item.
    StartsWith(#[serde(deserialize_with = "texts")] Vec<String>),
    /// Some value contains some list item.
    Contains(#[serde(deserialize_with = "texts")] Vec<String>),
}

/// The event fields rules can test. `ancestors.*` has one value per ancestor and matches if
/// any of them does. Missing values (no user name, no container) are the empty string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Field {
    #[serde(rename = "process.name")]
    ProcessName,
    #[serde(rename = "process.exe")]
    ProcessExe,
    #[serde(rename = "process.cmdline")]
    ProcessCmdline,
    #[serde(rename = "process.user")]
    ProcessUser,
    #[serde(rename = "process.uid")]
    ProcessUid,
    #[serde(rename = "process.container_id")]
    ContainerId,
    #[serde(rename = "parent.name")]
    ParentName,
    #[serde(rename = "parent.exe")]
    ParentExe,
    #[serde(rename = "ancestors.name")]
    AncestorName,
    #[serde(rename = "ancestors.exe")]
    AncestorExe,
    #[serde(rename = "file.path")]
    FilePath,
    #[serde(rename = "file.write")]
    FileWrite,
    #[serde(rename = "net.daddr")]
    NetDaddr,
    #[serde(rename = "net.dport")]
    NetDport,
    #[serde(rename = "net.established")]
    NetEstablished,
}

impl Field {
    /// The event type a field belongs to, if it isn't common to all events.
    fn only_for(self) -> Option<EventType> {
        match self {
            Self::FilePath | Self::FileWrite => Some(EventType::Open),
            Self::NetDaddr | Self::NetDport | Self::NetEstablished => Some(EventType::Connect),
            _ => None,
        }
    }

    fn values<'a>(self, r: &'a Record) -> Vec<Cow<'a, str>> {
        let p = &r.process;
        let parent = r.ancestors.first();
        let one = |s: &'a str| vec![Cow::Borrowed(s)];
        match (self, &r.detail) {
            (Self::ProcessName, _) => one(&p.name),
            (Self::ProcessExe, _) => one(&p.exe),
            (Self::ProcessCmdline, _) => one(&p.cmdline),
            (Self::ProcessUser, _) => one(p.user.as_deref().unwrap_or("")),
            (Self::ProcessUid, _) => vec![p.uid.to_string().into()],
            (Self::ContainerId, _) => one(p.container_id.as_deref().unwrap_or("")),
            (Self::ParentName, _) => one(parent.map_or("", |a| a.name.as_str())),
            (Self::ParentExe, _) => one(parent.map_or("", |a| a.exe.as_str())),
            (Self::AncestorName, _) => r.ancestors.iter().map(|a| a.name.as_str().into()).collect(),
            (Self::AncestorExe, _) => r.ancestors.iter().map(|a| a.exe.as_str().into()).collect(),
            (Self::FilePath, Detail::Open { file }) => one(&file.path),
            (Self::FileWrite, Detail::Open { file }) => vec![file.write.to_string().into()],
            (Self::NetDaddr, Detail::Connect { net }) => vec![net.daddr.to_string().into()],
            (Self::NetDport, Detail::Connect { net }) => vec![net.dport.to_string().into()],
            (Self::NetEstablished, Detail::Connect { net }) => {
                vec![net.established.to_string().into()]
            }
            _ => vec![],
        }
    }
}

impl Condition {
    fn matches(&self, r: &Record) -> bool {
        let values = self.field.values(r);
        let any = |f: &dyn Fn(&str, &str) -> bool, list: &[String]| {
            values.iter().any(|v| list.iter().any(|x| f(v, x)))
        };
        match &self.op {
            Op::In(list) => any(&|v, x| v == x, list),
            Op::NotIn(list) => !any(&|v, x| v == x, list),
            Op::StartsWith(list) => any(&|v, x| v.starts_with(x), list),
            Op::Contains(list) => any(&|v, x| v.contains(x), list),
        }
    }
}

impl Rule {
    pub fn matches(&self, r: &Record) -> bool {
        self.event == EventType::of(&r.detail) && self.conditions.iter().all(|c| c.matches(r))
    }
}

/// What the agent emits when a rule matches.
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub rule: String,
    pub severity: Severity,
    pub description: String,
    pub event: Record,
}

/// Parses and validates a rules file's contents.
pub fn parse(yaml: &str) -> anyhow::Result<Vec<Rule>> {
    let rules: Vec<Rule> = serde_yaml_ng::from_str(yaml)?;
    for (i, rule) in rules.iter().enumerate() {
        if rules[..i].iter().any(|r| r.name == rule.name) {
            bail!("duplicate rule name {:?}", rule.name);
        }
        for c in &rule.conditions {
            if let Some(t) = c.field.only_for()
                && t != rule.event
            {
                bail!(
                    "rule {:?}: field {:?} only exists on {t:?} events",
                    rule.name,
                    c.field
                );
            }
        }
    }
    Ok(rules)
}

/// The active rules plus the file they came from, for hot reload.
pub struct RuleSet {
    path: PathBuf,
    modified: Option<SystemTime>,
    rules: Vec<Rule>,
}

impl RuleSet {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            modified: mtime(path),
            rules: read_rules(path)?,
        })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Reloads if the file changed since the last load. On a bad edit the old rules stay
    /// active, so a typo never leaves the host unprotected.
    /// shortcut: polls the modification time instead of inotify; fine at a 2 s interval.
    pub fn reload_if_changed(&mut self) -> Option<anyhow::Result<usize>> {
        let modified = mtime(&self.path);
        if modified == self.modified {
            return None;
        }
        // Also on error: remember this version so a bad file isn't retried every tick.
        self.modified = modified;
        Some(read_rules(&self.path).map(|rules| {
            self.rules = rules;
            self.rules.len()
        }))
    }

    pub fn evaluate(&self, r: &Record) -> Vec<Alert> {
        self.rules
            .iter()
            .filter(|rule| rule.matches(r))
            .map(|rule| Alert {
                kind: "alert",
                rule: rule.name.clone(),
                severity: rule.severity,
                description: rule.description.clone(),
                event: r.clone(),
            })
            .collect()
    }
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn read_rules(path: &Path) -> anyhow::Result<Vec<Rule>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse(&text).with_context(|| format!("in {}", path.display()))
}

fn texts<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Scalar {
        Int(i64),
        Bool(bool),
        Text(String),
    }
    Ok(Vec::<Scalar>::deserialize(d)?
        .into_iter()
        .map(|s| match s {
            Scalar::Int(n) => n.to_string(),
            Scalar::Bool(b) => b.to_string(),
            Scalar::Text(s) => s,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::*;
    use crate::event::{Ancestor, FileInfo, NetInfo, ProcInfo};

    fn record(name: &str, ancestors: &[&str], detail: Detail) -> Record {
        Record {
            detail,
            time: String::new(),
            ts_ns: 0,
            process: ProcInfo {
                name: name.into(),
                exe: format!("/usr/bin/{name}"),
                ..Default::default()
            },
            ancestors: ancestors
                .iter()
                .enumerate()
                .map(|(i, a)| Ancestor {
                    pid: i as u32 + 1,
                    name: a.to_string(),
                    exe: String::new(),
                })
                .collect(),
        }
    }

    fn exec(name: &str, ancestors: &[&str]) -> Record {
        record(
            name,
            ancestors,
            Detail::Exec {
                filename: String::new(),
            },
        )
    }

    fn cond(field: Field, op: Op) -> Condition {
        Condition { field, op }
    }

    fn rule(event: EventType, conditions: Vec<Condition>) -> Rule {
        Rule {
            name: "r".into(),
            description: String::new(),
            severity: Severity::High,
            event,
            conditions,
        }
    }

    #[test]
    fn default_rules_file_is_valid() {
        let rules = parse(include_str!("../../rules/default.yaml")).unwrap();
        assert!(rules.len() >= 5);
    }

    #[test]
    fn web_server_shell_rule() {
        let rules = parse(include_str!("../../rules/default.yaml")).unwrap();
        let fired = |r: &Record| -> Vec<String> {
            rules
                .iter()
                .filter(|x| x.matches(r))
                .map(|x| x.name.clone())
                .collect()
        };
        assert_eq!(
            fired(&exec("sh", &["nginx", "systemd"])),
            ["shell_spawned_by_web_server"]
        );
        assert!(fired(&exec("sh", &["bash", "nginx"])).is_empty()); // nginx is not the parent
        assert!(fired(&exec("ls", &["nginx"])).is_empty());
    }

    #[test]
    fn rejects_bad_rules() {
        let bad = [
            "- {name: a, severity: high, event: exec, match: [{field: file.path, in: [x]}]}",
            "- {name: a, severity: high, event: exec, match: [{field: nope, in: [x]}]}",
            "- {name: a, severity: urgent, event: exec}",
            "- {name: a, severity: high, event: exec, match: [{field: process.name, like: [x]}]}",
            "- {name: a, severity: high, event: exec}\n- {name: a, severity: low, event: exec}",
            "- {name: a, severity: high, event: exec, typo: 1}",
        ];
        for y in bad {
            assert!(parse(y).is_err(), "{y}");
        }
    }

    #[test]
    fn fields_on_open_and_connect() {
        let open = record(
            "cat",
            &[],
            Detail::Open {
                file: FileInfo {
                    path: "/etc/shadow".into(),
                    flags: 1,
                    write: true,
                },
            },
        );
        let r = rule(
            EventType::Open,
            vec![cond(Field::FileWrite, Op::In(vec!["true".into()]))],
        );
        assert!(r.matches(&open));

        let net = NetInfo {
            saddr: Ipv4Addr::LOCALHOST.into(),
            sport: 1,
            daddr: Ipv4Addr::new(10, 0, 0, 1).into(),
            dport: 3333,
            established: true,
        };
        let conn = record("xmrig", &[], Detail::Connect { net });
        let r = rule(
            EventType::Connect,
            vec![cond(Field::NetDport, Op::In(vec!["3333".into()]))],
        );
        assert!(r.matches(&conn));
        assert!(!r.matches(&open)); // wrong event type never matches
    }

    proptest! {
        #[test]
        fn in_matches_exactly_when_value_is_listed(v in "[a-z]{1,6}", list in prop::collection::vec("[a-z]{1,6}", 0..5)) {
            let r = exec(&v, &[]);
            let in_ = cond(Field::ProcessName, Op::In(list.clone())).matches(&r);
            let not_in = cond(Field::ProcessName, Op::NotIn(list.clone())).matches(&r);
            prop_assert_eq!(in_, list.contains(&v));
            prop_assert_eq!(not_in, !in_);
        }

        #[test]
        fn starts_with_and_contains(prefix in "[a-z/]{0,6}", rest in "[a-z/]{0,6}", other in "[A-Z]{1,4}") {
            let r = exec(&format!("{prefix}{rest}"), &[]);
            prop_assert!(cond(Field::ProcessName, Op::StartsWith(vec![prefix.clone()])).matches(&r));
            prop_assert!(cond(Field::ProcessName, Op::Contains(vec![rest.clone()])).matches(&r));
            // Uppercase never appears in the lowercase name.
            prop_assert!(!cond(Field::ProcessName, Op::Contains(vec![other])).matches(&r));
        }

        #[test]
        fn ancestors_match_if_any_ancestor_does(names in prop::collection::vec("[a-z]{1,5}", 0..6), wanted in "[a-z]{1,5}") {
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let r = exec("sh", &refs);
            let m = cond(Field::AncestorName, Op::In(vec![wanted.clone()])).matches(&r);
            prop_assert_eq!(m, names.contains(&wanted));
            let parent = cond(Field::ParentName, Op::In(vec![wanted.clone()])).matches(&r);
            prop_assert_eq!(parent, names.first() == Some(&wanted));
        }

        #[test]
        fn rule_is_and_of_its_conditions(lists in prop::collection::vec(prop::collection::vec("[a-c]", 0..3), 0..4), v in "[a-c]") {
            let r = exec(&v, &[]);
            let conds: Vec<_> = lists.iter().map(|l| cond(Field::ProcessName, Op::In(l.clone()))).collect();
            let expected = conds.iter().all(|c| c.matches(&r));
            prop_assert_eq!(rule(EventType::Exec, conds).matches(&r), expected);
        }

        #[test]
        fn parser_never_panics(s in "\\PC{0,200}") {
            let _ = parse(&s);
        }
    }
}
