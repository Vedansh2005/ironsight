//! Event types: what the kernel sends ([`Event`]) and what the agent outputs ([`Record`]).
//! Decoding is safe parsing instead of pointer casts: every read is bounds-checked and taken
//! at the field's #[repr(C)] offset.

use std::{
    mem::offset_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use agent_common::{
    AF_INET6, COMM_LEN, ConnectEvent, EventKind, ExecEvent, ExitEvent, FILENAME_LEN, Header,
    OpenEvent,
};
use serde::Serialize;

// Every event starts with its Header, so the header can be read the same way for all kinds.
const _: () = assert!(offset_of!(ExecEvent, header) == 0);
const _: () = assert!(offset_of!(ExitEvent, header) == 0);
const _: () = assert!(offset_of!(OpenEvent, header) == 0);
const _: () = assert!(offset_of!(ConnectEvent, header) == 0);

/// One decoded kernel event: the process that caused it plus kind-specific detail.
#[derive(Debug, Clone)]
pub struct Event {
    pub ts_ns: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub detail: Detail,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Detail {
    /// The executed path becomes `process.exe` in the output.
    Exec {
        #[serde(skip)]
        filename: String,
    },
    Exit,
    Open {
        file: FileInfo,
    },
    Connect {
        net: NetInfo,
    },
}

impl Detail {
    /// Event type names, in the order of [`Detail::index`].
    pub const KINDS: [&'static str; 4] = ["exec", "exit", "open", "connect"];

    pub fn index(&self) -> usize {
        match self {
            Self::Exec { .. } => 0,
            Self::Exit => 1,
            Self::Open { .. } => 2,
            Self::Connect { .. } => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileInfo {
    pub path: String,
    /// `O_*` flags; 0 is read-only.
    pub flags: u32,
    /// Opened for writing (O_WRONLY or O_RDWR).
    pub write: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetInfo {
    pub saddr: IpAddr,
    pub sport: u16,
    pub daddr: IpAddr,
    pub dport: u16,
    /// false: the connection attempt failed.
    pub established: bool,
}

/// A process as the agent knows it (from events and `/proc`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub user: Option<String>,
    /// Process name (kernel `comm`, max 15 chars).
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub container_id: Option<String>,
}

/// One step up the process tree.
#[derive(Debug, Clone, Serialize)]
pub struct Ancestor {
    pub pid: u32,
    pub name: String,
    pub exe: String,
}

/// An enriched event: what the agent prints, streams and matches rules against.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    #[serde(flatten)]
    pub detail: Detail,
    /// Wall-clock time of the event (UTC, RFC 3339).
    pub time: String,
    /// Nanoseconds since boot: precise ordering between events.
    pub ts_ns: u64,
    pub process: ProcInfo,
    /// Parent first, then grandparent, ...
    pub ancestors: Vec<Ancestor>,
}

/// Decodes one ring-buffer record; `None` if it is truncated or of an unknown kind.
pub fn parse(b: &[u8]) -> Option<Event> {
    let detail = match EventKind::from_u32(u32_at(b, offset_of!(Header, kind))?)? {
        EventKind::Exec => Detail::Exec {
            filename: cstr(b, offset_of!(ExecEvent, filename), FILENAME_LEN)?,
        },
        // An exit is just the header, which is length-checked below.
        EventKind::Exit => Detail::Exit,
        EventKind::Open => {
            let flags = u32_at(b, offset_of!(OpenEvent, flags))?;
            Detail::Open {
                file: FileInfo {
                    path: cstr(b, offset_of!(OpenEvent, filename), FILENAME_LEN)?,
                    flags,
                    write: flags & 3 != 0,
                },
            }
        }
        EventKind::Connect => {
            let family = u16_at(b, offset_of!(ConnectEvent, family))?;
            Detail::Connect {
                net: NetInfo {
                    saddr: ip(family, bytes(b, offset_of!(ConnectEvent, saddr))?),
                    sport: u16_at(b, offset_of!(ConnectEvent, sport))?,
                    daddr: ip(family, bytes(b, offset_of!(ConnectEvent, daddr))?),
                    dport: u16_at(b, offset_of!(ConnectEvent, dport))?,
                    established: bytes::<1>(b, offset_of!(ConnectEvent, established))?[0] != 0,
                },
            }
        }
    };
    Some(Event {
        ts_ns: u64::from_ne_bytes(bytes(b, offset_of!(Header, ts_ns))?),
        pid: u32_at(b, offset_of!(Header, pid))?,
        ppid: u32_at(b, offset_of!(Header, ppid))?,
        uid: u32_at(b, offset_of!(Header, uid))?,
        comm: cstr(b, offset_of!(Header, comm), COMM_LEN)?,
        detail,
    })
}

fn bytes<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at + N)?.try_into().ok()
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    bytes(b, at).map(u16::from_ne_bytes)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    bytes(b, at).map(u32::from_ne_bytes)
}

/// NUL-terminated bytes to a String (invalid UTF-8 becomes U+FFFD).
fn cstr(b: &[u8], at: usize, len: usize) -> Option<String> {
    let s = b.get(at..at + len)?;
    let end = s.iter().position(|&c| c == 0).unwrap_or(len);
    Some(String::from_utf8_lossy(&s[..end]).into_owned())
}

fn ip(family: u16, a: [u8; 16]) -> IpAddr {
    if family == AF_INET6 {
        Ipv6Addr::from(a).into()
    } else {
        Ipv4Addr::new(a[0], a[1], a[2], a[3]).into()
    }
}

#[cfg(test)]
mod tests {
    use agent_common::AF_INET;

    use super::*;

    /// Raw bytes of a struct, as the kernel would send them. Test-only `unsafe`: sound because
    /// the event structs are #[repr(C)] with no hidden padding (sizes asserted below).
    fn raw<T>(v: &T) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts((v as *const T).cast::<u8>(), size_of::<T>()) }.to_vec()
    }

    fn fixed<const N: usize>(s: &str) -> [u8; N] {
        let mut a = [0; N];
        a[..s.len()].copy_from_slice(s.as_bytes());
        a
    }

    fn hdr(kind: EventKind) -> Header {
        Header {
            kind: kind as u32,
            pid: 100,
            ts_ns: 42,
            uid: 1000,
            ppid: 1,
            comm: fixed("cat"),
        }
    }

    #[test]
    fn layout_has_no_hidden_padding() {
        assert_eq!(size_of::<Header>(), 40);
        assert_eq!(size_of::<ExecEvent>(), 296);
        assert_eq!(size_of::<ExitEvent>(), 40);
        assert_eq!(size_of::<OpenEvent>(), 304);
        assert_eq!(size_of::<ConnectEvent>(), 80);
    }

    #[test]
    fn parses_exec_exit_and_open() {
        let exec = ExecEvent {
            header: hdr(EventKind::Exec),
            filename: fixed("/usr/bin/cat"),
        };
        let ev = parse(&raw(&exec)).unwrap();
        assert_eq!(
            (ev.ts_ns, ev.pid, ev.ppid, ev.uid, ev.comm.as_str()),
            (42, 100, 1, 1000, "cat")
        );
        assert!(matches!(ev.detail, Detail::Exec { ref filename } if filename == "/usr/bin/cat"));

        let exit = ExitEvent {
            header: hdr(EventKind::Exit),
        };
        assert!(matches!(parse(&raw(&exit)).unwrap().detail, Detail::Exit));

        let open = OpenEvent {
            header: hdr(EventKind::Open),
            flags: 0o1101, // O_WRONLY|O_CREAT|O_TRUNC
            filename: fixed("/etc/shadow"),
            _pad: 0,
        };
        let Detail::Open { file } = parse(&raw(&open)).unwrap().detail else {
            panic!()
        };
        assert_eq!((file.path.as_str(), file.write), ("/etc/shadow", true));
    }

    #[test]
    fn parses_connect_v4_and_v6() {
        let mut ev = ConnectEvent {
            header: hdr(EventKind::Connect),
            family: AF_INET,
            sport: 5000,
            dport: 443,
            established: 1,
            _pad: 0,
            saddr: [0; 16],
            daddr: [0; 16],
        };
        ev.saddr[..4].copy_from_slice(&[10, 0, 0, 2]);
        ev.daddr[..4].copy_from_slice(&[1, 1, 1, 1]);
        let Detail::Connect { net } = parse(&raw(&ev)).unwrap().detail else {
            panic!()
        };
        assert_eq!(
            (net.saddr.to_string(), net.daddr.to_string()),
            ("10.0.0.2".into(), "1.1.1.1".into())
        );
        assert_eq!((net.dport, net.established), (443, true));

        ev.family = agent_common::AF_INET6;
        ev.daddr = Ipv6Addr::LOCALHOST.octets();
        let Detail::Connect { net } = parse(&raw(&ev)).unwrap().detail else {
            panic!()
        };
        assert_eq!(net.daddr.to_string(), "::1");
    }

    #[test]
    fn rejects_truncated_and_unknown() {
        let exec = ExecEvent {
            header: hdr(EventKind::Exec),
            filename: fixed("/bin/ls"),
        };
        let b = raw(&exec);
        assert!(parse(&b[..100]).is_none());
        assert!(parse(&b[..20]).is_none());
        let mut bad = b.clone();
        bad[0] = 99;
        assert!(parse(&bad).is_none());
    }
}
