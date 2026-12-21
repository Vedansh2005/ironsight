//! Userspace process table: pid -> what we know about the process, so every event can say
//! who did it (exe, cmdline, user, container) and who started them (the ancestor chain).
//!
//! Kept up to date from exec/exit events. Processes we have never seen (started before the
//! agent, or forked without exec) are loaded lazily from `/proc`.

use std::{collections::HashMap, fs, path::Path};

use crate::event::{Ancestor, Detail, Event, ProcInfo, Record};

/// How far up the process tree each event reports.
const MAX_ANCESTORS: usize = 8;

#[derive(Default)]
pub struct ProcessTable {
    procs: HashMap<u32, ProcInfo>,
    /// uid -> user name, from /etc/passwd. shortcut: LDAP/SSSD users show as null.
    users: HashMap<u32, String>,
}

impl ProcessTable {
    /// Loads user names and a snapshot of every running process.
    pub fn load() -> Self {
        let users = fs::read_to_string("/etc/passwd")
            .map(|s| parse_passwd(&s))
            .unwrap_or_default();
        let mut table = Self {
            procs: HashMap::new(),
            users,
        };
        for pid in proc_pids() {
            if let Some(p) = table.load_proc(pid) {
                table.procs.insert(pid, p);
            }
        }
        table
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    /// Turns a kernel event into an enriched record and updates the table.
    pub fn record(&mut self, ev: Event) -> Record {
        let process = match &ev.detail {
            Detail::Exec { filename } => {
                let ppid = if ev.ppid != 0 {
                    ev.ppid
                } else {
                    self.get(ev.pid).map_or(0, |p| p.ppid)
                };
                let info = ProcInfo {
                    pid: ev.pid,
                    ppid,
                    uid: ev.uid,
                    user: self.user(ev.uid),
                    name: ev.comm.clone(),
                    exe: filename.clone(),
                    // shortcut: read from /proc after the fact; a very short-lived process may
                    // already be gone, then we fall back to the executed path.
                    cmdline: read_cmdline(ev.pid).unwrap_or_else(|| filename.clone()),
                    container_id: read_container_id(ev.pid)
                        .or_else(|| self.procs.get(&ppid).and_then(|p| p.container_id.clone())),
                };
                self.procs.insert(ev.pid, info.clone());
                info
            }
            Detail::Exit => match self.procs.remove(&ev.pid) {
                Some(p) => p,
                None => self.forked_child(&ev),
            },
            Detail::Open { .. } | Detail::Connect { .. } => {
                // Identity can change after exec (setuid, prctl), so trust the event for those.
                let mut info = match self.get(ev.pid) {
                    Some(p) => p,
                    None => self.forked_child(&ev),
                };
                info.uid = ev.uid;
                info.user = self.user(ev.uid);
                info.name = ev.comm.clone();
                info
            }
        };
        let ancestors = self.ancestors(process.ppid);
        Record {
            detail: ev.detail,
            time: String::new(), // filled in by the caller, which owns the clock
            ts_ns: ev.ts_ns,
            process,
            ancestors,
        }
    }

    /// Drops processes that no longer exist. Exit events normally do this; the sweep catches
    /// any whose exit event was lost (e.g. ring buffer full), so the table can't grow forever.
    pub fn sweep(&mut self) -> usize {
        let before = self.procs.len();
        self.procs
            .retain(|pid, _| Path::new(&format!("/proc/{pid}")).exists());
        before - self.procs.len()
    }

    /// A process that is in neither the table nor /proc was forked without exec and is gone
    /// already. Until it calls exec, a forked child runs its parent's program, so describe it
    /// with the parent's exe, command line and container.
    fn forked_child(&mut self, ev: &Event) -> ProcInfo {
        let parent = if ev.ppid != 0 {
            self.get(ev.ppid)
        } else {
            None
        };
        ProcInfo {
            pid: ev.pid,
            ppid: ev.ppid,
            uid: ev.uid,
            user: self.user(ev.uid),
            name: ev.comm.clone(),
            ..parent.unwrap_or_default()
        }
    }

    /// Table entry, loading it from /proc the first time we see the pid.
    fn get(&mut self, pid: u32) -> Option<ProcInfo> {
        if let Some(p) = self.procs.get(&pid) {
            return Some(p.clone());
        }
        let p = self.load_proc(pid)?;
        self.procs.insert(pid, p.clone());
        Some(p)
    }

    fn ancestors(&mut self, mut pid: u32) -> Vec<Ancestor> {
        let mut out = Vec::new();
        while pid != 0 && out.len() < MAX_ANCESTORS {
            let Some(p) = self.get(pid) else { break };
            out.push(Ancestor {
                pid,
                name: p.name,
                exe: p.exe,
            });
            pid = p.ppid;
        }
        out
    }

    fn user(&self, uid: u32) -> Option<String> {
        self.users.get(&uid).cloned()
    }

    fn load_proc(&self, pid: u32) -> Option<ProcInfo> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let field = |key: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .map(str::trim)
        };
        let uid = field("Uid:")?.split_whitespace().next()?.parse().ok()?;
        Some(ProcInfo {
            pid,
            ppid: field("PPid:")?.parse().ok()?,
            uid,
            user: self.user(uid),
            name: field("Name:")?.to_string(),
            // Kernel threads have no executable.
            exe: fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            cmdline: read_cmdline(pid).unwrap_or_default(),
            container_id: read_container_id(pid),
        })
    }
}

fn proc_pids() -> Vec<u32> {
    fs::read_dir("/proc")
        .map(|dir| {
            dir.flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Arguments joined by spaces (they are NUL-separated in /proc).
fn read_cmdline(pid: u32) -> Option<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let s = String::from_utf8_lossy(&raw)
        .replace('\0', " ")
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

fn read_container_id(pid: u32) -> Option<String> {
    container_id_from_cgroup(&fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?)
}

/// Container runtimes put the 64-hex-char container ID in the cgroup path, e.g.
/// `/system.slice/docker-<id>.scope`, `/docker/<id>`, `.../cri-containerd-<id>.scope`.
fn container_id_from_cgroup(cgroup: &str) -> Option<String> {
    cgroup
        .split(['/', '-', '.', ':', '\n'])
        .find(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_string)
}

fn parse_passwd(s: &str) -> HashMap<u32, String> {
    s.lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "4c01db0b339c4e2a9f3f16cb4f2e9e5a4b1b4f8d0b1e2c3d4e5f60718293a4b5";

    #[test]
    fn container_ids_from_common_runtimes() {
        for cg in [
            format!("0::/system.slice/docker-{ID}.scope"),
            format!("12:memory:/docker/{ID}\n11:cpu:/docker/{ID}"),
            format!("0::/kubepods.slice/kubepods-besteffort.slice/cri-containerd-{ID}.scope"),
            format!("0::/machine.slice/libpod-{ID}.scope"),
        ] {
            assert_eq!(container_id_from_cgroup(&cg).as_deref(), Some(ID), "{cg}");
        }
        assert_eq!(
            container_id_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope"),
            None
        );
    }

    #[test]
    fn passwd_names() {
        let users = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\nbad line\nalice:x:1000:1000::/home/alice:/bin/sh",
        );
        assert_eq!(users.get(&0).map(String::as_str), Some("root"));
        assert_eq!(users.get(&1000).map(String::as_str), Some("alice"));
        assert_eq!(users.len(), 2);
    }

    // PIDs above the kernel's maximum (2^22) never exist in /proc, so these tests only
    // exercise the event-driven path.
    const BASE: u32 = 5_000_000;

    fn exec(pid: u32, ppid: u32, name: &str) -> Event {
        Event {
            ts_ns: 1,
            pid,
            ppid,
            uid: 0,
            comm: name.into(),
            detail: Detail::Exec {
                filename: format!("/usr/bin/{name}"),
            },
        }
    }

    #[test]
    fn tracks_ancestors_and_forgets_exited_processes() {
        let mut t = ProcessTable::default();
        t.record(exec(BASE + 1, 0, "nginx"));
        t.record(exec(BASE + 2, BASE + 1, "sh"));
        let rec = t.record(exec(BASE + 3, BASE + 2, "curl"));
        let chain: Vec<_> = rec.ancestors.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(chain, ["sh", "nginx"]);
        assert_eq!(rec.process.exe, "/usr/bin/curl");
        assert_eq!(t.len(), 3);

        let exit = Event {
            detail: Detail::Exit,
            ..exec(BASE + 3, BASE + 2, "curl")
        };
        let rec = t.record(exit);
        assert_eq!(rec.process.name, "curl");
        assert_eq!(t.len(), 2);

        // A child forked by sh (no exec, already gone) connects out: it runs sh's program.
        let net = crate::event::NetInfo {
            saddr: std::net::Ipv4Addr::LOCALHOST.into(),
            sport: 1,
            daddr: std::net::Ipv4Addr::LOCALHOST.into(),
            dport: 9001,
            established: true,
        };
        let connect = Event {
            detail: Detail::Connect { net },
            ..exec(BASE + 4, BASE + 2, "sh")
        };
        let rec = t.record(connect);
        assert_eq!(rec.process.exe, "/usr/bin/sh");
        assert_eq!(rec.ancestors[0].name, "sh");
        assert_eq!(t.len(), 2, "a gone process is not added to the table");

        // None of these pids exist in /proc, so the sweep removes the rest.
        assert_eq!(t.sweep(), 2);
        assert_eq!(t.len(), 0);
    }
}
