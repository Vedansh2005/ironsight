//! Decoding raw ring-buffer bytes into events. Safe parsing instead of pointer casts:
//! every read is bounds-checked and taken at the field's #[repr(C)] offset.

use std::{
    mem::offset_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use agent_common::{
    AF_INET6, COMM_LEN, ConnectEvent, EventKind, ExecEvent, FILENAME_LEN, Header, OpenEvent,
};
use serde::Serialize;

// Every event starts with its Header, so the header can be read the same way for all kinds.
const _: () = assert!(offset_of!(ExecEvent, header) == 0);
const _: () = assert!(offset_of!(OpenEvent, header) == 0);
const _: () = assert!(offset_of!(ConnectEvent, header) == 0);

/// The process that caused an event.
#[derive(Debug, Clone, Serialize)]
pub struct Proc {
    pub ts_ns: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Event {
    Exec {
        #[serde(flatten)]
        proc: Proc,
        filename: String,
    },
    Open {
        #[serde(flatten)]
        proc: Proc,
        path: String,
        flags: u32,
    },
    Connect {
        #[serde(flatten)]
        proc: Proc,
        saddr: IpAddr,
        sport: u16,
        daddr: IpAddr,
        dport: u16,
        established: bool,
    },
}

/// Decodes one ring-buffer record; `None` if it is truncated or of an unknown kind.
pub fn parse(b: &[u8]) -> Option<Event> {
    let proc = header(b)?;
    Some(
        match EventKind::from_u32(u32_at(b, offset_of!(Header, kind))?)? {
            EventKind::Exec => Event::Exec {
                proc,
                filename: cstr(b, offset_of!(ExecEvent, filename), FILENAME_LEN)?,
            },
            EventKind::Open => Event::Open {
                proc,
                path: cstr(b, offset_of!(OpenEvent, filename), FILENAME_LEN)?,
                flags: u32_at(b, offset_of!(OpenEvent, flags))?,
            },
            EventKind::Connect => {
                let family = u16_at(b, offset_of!(ConnectEvent, family))?;
                Event::Connect {
                    proc,
                    saddr: ip(family, bytes::<16>(b, offset_of!(ConnectEvent, saddr))?),
                    sport: u16_at(b, offset_of!(ConnectEvent, sport))?,
                    daddr: ip(family, bytes::<16>(b, offset_of!(ConnectEvent, daddr))?),
                    dport: u16_at(b, offset_of!(ConnectEvent, dport))?,
                    established: bytes::<1>(b, offset_of!(ConnectEvent, established))?[0] != 0,
                }
            }
        },
    )
}

fn header(b: &[u8]) -> Option<Proc> {
    Some(Proc {
        ts_ns: u64::from_ne_bytes(bytes(b, offset_of!(Header, ts_ns))?),
        pid: u32_at(b, offset_of!(Header, pid))?,
        ppid: u32_at(b, offset_of!(Header, ppid))?,
        uid: u32_at(b, offset_of!(Header, uid))?,
        comm: cstr(b, offset_of!(Header, comm), COMM_LEN)?,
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
        assert_eq!(size_of::<OpenEvent>(), 304);
        assert_eq!(size_of::<ConnectEvent>(), 80);
    }

    #[test]
    fn parses_exec_and_open() {
        let exec = ExecEvent {
            header: hdr(EventKind::Exec),
            filename: fixed("/usr/bin/cat"),
        };
        let Some(Event::Exec { proc, filename }) = parse(&raw(&exec)) else {
            panic!()
        };
        assert_eq!(
            (proc.ts_ns, proc.pid, proc.ppid, proc.uid),
            (42, 100, 1, 1000)
        );
        assert_eq!(
            (proc.comm.as_str(), filename.as_str()),
            ("cat", "/usr/bin/cat")
        );

        let open = OpenEvent {
            header: hdr(EventKind::Open),
            flags: 1,
            filename: fixed("/etc/shadow"),
            _pad: 0,
        };
        let Some(Event::Open { path, flags, .. }) = parse(&raw(&open)) else {
            panic!()
        };
        assert_eq!((path.as_str(), flags), ("/etc/shadow", 1));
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
        let Some(Event::Connect {
            saddr,
            daddr,
            dport,
            established,
            ..
        }) = parse(&raw(&ev))
        else {
            panic!()
        };
        assert_eq!(
            (saddr.to_string(), daddr.to_string()),
            ("10.0.0.2".into(), "1.1.1.1".into())
        );
        assert_eq!((dport, established), (443, true));

        ev.family = AF_INET6;
        ev.daddr = Ipv6Addr::LOCALHOST.octets();
        let Some(Event::Connect { daddr, .. }) = parse(&raw(&ev)) else {
            panic!()
        };
        assert_eq!(daddr.to_string(), "::1");
    }

    #[test]
    fn rejects_truncated_and_unknown() {
        let exec = ExecEvent {
            header: hdr(EventKind::Exec),
            filename: fixed("/bin/ls"),
        };
        let b = raw(&exec);
        assert!(parse(&b[..100]).is_none());
        let mut bad = b.clone();
        bad[0] = 99;
        assert!(parse(&bad).is_none());
    }
}
