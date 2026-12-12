//! What the exit's daemon (`fips-exitd`) and the client's
//! (`fips-exit-client`) share: the tunnel's two raw sockets and its TUN, the
//! fips address of the mesh interface, the inner IPv4 address both ends
//! derive, the addresses that no reply of the internet's comes from, and the
//! fips address that follows from an npub (`identity`).
//!
//! The tunnel is plain IP-in-IPv6 (RFC 2473): a packet is the payload of a
//! mesh packet with next-header 4 (IPv4) or 41 (IPv6), from the client's fips
//! address to the exit's. See `docs/how-it-works.md`.
//!
//! Only what is the same on both ends is here. The TUN is opened on Linux
//! alone so far; the other systems the client is meant for (FreeBSD, macOS)
//! get theirs with their phase (`docs/client.md`), and say so until then.

pub mod identity;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::OnceLock;

pub const PROTO_IPV4: i32 = 4; // IPPROTO_IPIP
pub const PROTO_IPV6: i32 = 41; // IPPROTO_IPV6

/// The largest inner packet: the TUN's MTU, and the IPv6 minimum.
pub const TUN_MTU: i32 = 1280;

/// The IPv4 address a client has inside the tunnel: `100.64.0.0/10` with
/// the low 22 bits of the three bytes after the `fd` of its fips address.
/// The client derives the same; this is the contract with fips2go
/// (`shim/src/exit.rs`, `inner_ipv4`) and its exit container, and must not
/// change on one side only.
///
/// ```text
/// inner = 0x64400000 | ((a[1] << 16 | a[2] << 8 | a[3]) & 0x3fffff)
/// ```
///
/// Carrier-grade NAT space rather than `10/8`: a client's address must not
/// fall inside a LAN the exit or the client is on, and `10/8` is the range
/// most LANs use.
pub fn inner_ipv4(fips_addr: &[u8; 16]) -> [u8; 4] {
    let bits = (u32::from(fips_addr[1]) << 16 | u32::from(fips_addr[2]) << 8 | u32::from(fips_addr[3])) & 0x003f_ffff;
    (0x6440_0000 | bits).to_be_bytes()
}

// ---- What no reply of the internet's comes from ------------------------------

/// Where the exit never sends a client, whatever its packet says
/// (`BLOCKED_V4` in the `fips-exit` script, which applies them with
/// nftables, and which a test here holds this list equal to). So no reply
/// that the exit passes on from the internet has one of them as its source:
/// the client refuses a packet from the exit that does. Such a packet is the
/// exit, or someone who has it, making a packet pass for a mesh node or a
/// host on the client's LAN.
pub const BLOCKED_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
];

/// The same for IPv6 (`BLOCKED_V6` in the script): reserved, NAT64 and the
/// other prefixes that carry an IPv4 address, documentation, unique-local
/// (the mesh among them), link-local, site-local, multicast.
pub const BLOCKED_V6: &[&str] = &[
    "::/8",
    "100::/64",
    "2001::/32",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

fn prefixes_v4() -> &'static [(u32, u32)] {
    static P: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    P.get_or_init(|| {
        BLOCKED_V4
            .iter()
            .map(|p| {
                let (net, len) = p.split_once('/').expect("a prefix");
                let len: u32 = len.parse().expect("a length");
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                (u32::from(net.parse::<Ipv4Addr>().expect("an address")) & mask, mask)
            })
            .collect()
    })
}

fn prefixes_v6() -> &'static [(u128, u128)] {
    static P: OnceLock<Vec<(u128, u128)>> = OnceLock::new();
    P.get_or_init(|| {
        BLOCKED_V6
            .iter()
            .map(|p| {
                let (net, len) = p.split_once('/').expect("a prefix");
                let len: u32 = len.parse().expect("a length");
                let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
                (u128::from(net.parse::<Ipv6Addr>().expect("an address")) & mask, mask)
            })
            .collect()
    })
}

/// Is `addr` in one of [`BLOCKED_V4`]?
pub fn blocked_v4(addr: [u8; 4]) -> bool {
    let a = u32::from_be_bytes(addr);
    prefixes_v4().iter().any(|&(net, mask)| a & mask == net)
}

/// Is `addr` in one of [`BLOCKED_V6`]?
pub fn blocked_v6(addr: &[u8; 16]) -> bool {
    let a = u128::from_be_bytes(*addr);
    prefixes_v6().iter().any(|&(net, mask)| a & mask == net)
}

// ---- The sockets and the TUN ------------------------------------------------

pub fn last_error(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Issue an ioctl with a platform-correct request argument.
///
/// `libc::ioctl`'s request parameter is `c_ulong` on glibc and `c_int` on musl,
/// while the consts (`TUNSETIFF`, `SIOCSIFMTU`, …) are unsigned. Casting at each
/// call site either truncates on musl or fails to compile on glibc, so every
/// call goes through here and this is the only place that knows the difference.
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[inline]
fn ioctl_req(request: libc::c_ulong) -> libc::c_int {
    request as libc::c_int
}

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
#[inline]
fn ioctl_req(request: libc::c_ulong) -> libc::c_ulong {
    request
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    /// The union: flags (i16) or MTU (i32) in its first bytes.
    data: [u8; 24],
}

#[cfg(target_os = "linux")]
impl IfReq {
    fn new(name: &str) -> io::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
        }
        let mut req = Self { name: [0; libc::IFNAMSIZ], data: [0; 24] };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        Ok(req)
    }
}

/// Create the TUN device (no packet-info header), set its MTU, bring it up.
#[cfg(target_os = "linux")]
pub fn open_tun(name: &str) -> io::Result<OwnedFd> {
    use std::os::fd::AsRawFd;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_error("open /dev/net/tun"));
    }
    let tun = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut req = IfReq::new(name)?;
    let flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
    req.data[..2].copy_from_slice(&flags.to_ne_bytes());
    if unsafe { libc::ioctl(tun.as_raw_fd(), ioctl_req(TUNSETIFF), &req) } < 0 {
        return Err(last_error("create TUN device"));
    }

    let ctl = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if ctl < 0 {
        return Err(last_error("control socket"));
    }
    let ctl = unsafe { OwnedFd::from_raw_fd(ctl) };
    let mut req = IfReq::new(name)?;
    req.data[..4].copy_from_slice(&TUN_MTU.to_ne_bytes());
    if unsafe { libc::ioctl(ctl.as_raw_fd(), ioctl_req(libc::SIOCSIFMTU), &req) } < 0 {
        return Err(last_error("set TUN MTU"));
    }
    let mut req = IfReq::new(name)?;
    if unsafe { libc::ioctl(ctl.as_raw_fd(), ioctl_req(libc::SIOCGIFFLAGS), &mut req) } < 0 {
        return Err(last_error("read TUN flags"));
    }
    let flags = i16::from_ne_bytes([req.data[0], req.data[1]]) | libc::IFF_UP as i16;
    req.data[..2].copy_from_slice(&flags.to_ne_bytes());
    if unsafe { libc::ioctl(ctl.as_raw_fd(), ioctl_req(libc::SIOCSIFFLAGS), &req) } < 0 {
        return Err(last_error("bring TUN up"));
    }
    Ok(tun)
}

/// Not yet on this system: its TUN comes with its phase (`docs/client.md`).
#[cfg(not(target_os = "linux"))]
pub fn open_tun(_name: &str) -> io::Result<OwnedFd> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "no TUN on this system yet (docs/client.md, Phases)"))
}

/// The fips address (`fd…`) of interface `name`, if it has one yet.
pub fn mesh_address(name: &str) -> Option<[u8; 16]> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut at = list;
    while !at.is_null() {
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        if entry.ifa_addr.is_null()
            || unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes() != name.as_bytes()
            || i32::from(unsafe { (*entry.ifa_addr).sa_family }) != libc::AF_INET6
        {
            continue;
        }
        let addr = unsafe { (*(entry.ifa_addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr };
        if addr[0] == 0xfd {
            found = Some(addr);
            break;
        }
    }
    unsafe { libc::freeifaddrs(list) };
    found
}

pub fn sockaddr(addr: &[u8; 16]) -> libc::sockaddr_in6 {
    let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    // The BSDs, macOS among them, carry the length in the address too.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        sa.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
    }
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_addr.s6_addr = *addr;
    sa
}

/// A socket that is not inherited by a program the process runs. Linux and
/// FreeBSD say so when it is made; macOS has no `SOCK_CLOEXEC`, and is told
/// at once after.
pub fn socket_cloexec(domain: i32, kind: i32, proto: i32) -> io::Result<OwnedFd> {
    #[cfg(not(target_os = "macos"))]
    let fd = unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, proto) };
    #[cfg(target_os = "macos")]
    let fd = unsafe { libc::socket(domain, kind, proto) };
    if fd < 0 {
        return Err(last_error("socket"));
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    #[cfg(target_os = "macos")]
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(last_error("close-on-exec"));
    }
    Ok(socket)
}

/// Take only what arrives on the mesh interface `mesh_if`, and send only
/// by it (`SO_BINDTODEVICE`), then throw away what came before.
///
/// A socket bound to the fips address alone is not enough: Linux takes a
/// packet for a local address on any interface, so a neighbour on the LAN
/// could send to that address, from any source it likes, and IPv6 has no
/// reverse-path check to stop it. fips vouches for the source of what comes
/// over the mesh only. What the socket had received before it was bound is
/// read off and dropped, for the same reason. The socket is bound to the
/// interface that has the name now: [`follow_interface`] keeps it on one
/// that fips makes again.
#[cfg(target_os = "linux")]
pub fn bind_to_device(fd: std::os::fd::RawFd, mesh_if: &str) -> io::Result<()> {
    set_device(fd, mesh_if)?;
    // A datagram at a time; more than a new socket's buffer holds, so that
    // traffic arriving meanwhile over the mesh cannot keep this going.
    let mut byte = 0u8;
    for _ in 0..4096 {
        if unsafe { libc::recv(fd, (&raw mut byte).cast(), 1, libc::MSG_DONTWAIT) } < 0 {
            break;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_device(fd: std::os::fd::RawFd, mesh_if: &str) -> io::Result<()> {
    if mesh_if.is_empty() || mesh_if.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
    }
    let set = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            mesh_if.as_ptr().cast(),
            mesh_if.len() as libc::socklen_t,
        )
    };
    if set < 0 {
        return Err(last_error(&format!("bind the socket to {mesh_if}")));
    }
    Ok(())
}

/// Whether the socket is bound to the interface that is called `mesh_if`
/// now. Not when that interface is gone: the kernel then has no name for
/// the index the socket holds, and says so.
#[cfg(target_os = "linux")]
fn on_device(fd: std::os::fd::RawFd, mesh_if: &str) -> bool {
    let mut name = [0u8; libc::IFNAMSIZ];
    let mut len = name.len() as libc::socklen_t;
    let got =
        unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_mut_ptr().cast(), &mut len) };
    let name = &name[..(len as usize).min(name.len())];
    got == 0 && name.split(|&b| b == 0).next() == Some(mesh_if.as_bytes())
}

/// Keep `sockets` on the mesh interface `mesh_if` when fips makes it again.
///
/// `SO_BINDTODEVICE` holds the interface's index, not its name, and fips
/// makes a new interface when it starts again (a crash, procd or systemd
/// starting it again without its dependents): a socket left on the old
/// index would hear nothing and send nothing again. Once a second, in a
/// thread of its own, each socket that is not on the interface of that
/// name is bound to it, as soon as there is one; until then nothing
/// reaches it. The thread keeps its own descriptors of the sockets, so
/// that it never acts on a number that has since been given to another
/// file. `who` begins what it says in the log.
#[cfg(target_os = "linux")]
pub fn follow_interface(sockets: Vec<OwnedFd>, mesh_if: String, who: &'static str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    std::thread::Builder::new().spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let mut moved = false;
            for socket in &sockets {
                let fd = socket.as_raw_fd();
                if !on_device(fd, &mesh_if) && set_device(fd, &mesh_if).is_ok() {
                    moved = true;
                }
            }
            if moved {
                eprintln!("{who}: {mesh_if} was made again; its sockets are bound to the new one");
            }
        }
    })?;
    Ok(())
}

/// Not on this system yet: it comes with the system's phase
/// (`docs/client.md`), with its TUN.
#[cfg(not(target_os = "linux"))]
pub fn bind_to_device(_fd: std::os::fd::RawFd, _mesh_if: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no socket bound to an interface on this system yet (docs/client.md, Phases)",
    ))
}

/// As [`bind_to_device`].
#[cfg(not(target_os = "linux"))]
pub fn follow_interface(_sockets: Vec<OwnedFd>, _mesh_if: String, _who: &'static str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no socket bound to an interface on this system yet (docs/client.md, Phases)",
    ))
}

/// A raw IPv6 socket for one next-header value, bound to this node's fips
/// address and to the mesh interface ([`bind_to_device`]): it receives only
/// what the mesh delivers to that address, each datagram whole (the kernel
/// reassembles), and what it sends is fragmented by the kernel when it
/// exceeds the mesh's MTU.
pub fn raw_socket(proto: i32, local: &[u8; 16], mesh_if: &str) -> io::Result<OwnedFd> {
    use std::os::fd::AsRawFd;
    let socket = socket_cloexec(libc::AF_INET6, libc::SOCK_RAW, proto)
        .map_err(|e| io::Error::new(e.kind(), format!("raw {e}")))?;
    let fd = socket.as_raw_fd();
    let sa = sockaddr(local);
    let len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    if unsafe { libc::bind(fd, (&raw const sa).cast(), len) } < 0 {
        return Err(last_error("bind raw socket to the mesh address"));
    }
    bind_to_device(fd, mesh_if)?;
    // Room for a burst: the default is a few hundred packets.
    let size: libc::c_int = 4 << 20;
    for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&raw const size).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket knows which interface it is on, by name; `lo` is one any
    /// user may bind a socket to that is not bound yet.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_is_on_the_interface_it_was_bound_to() {
        use std::os::fd::AsRawFd;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = socket.as_raw_fd();
        assert!(!on_device(fd, "lo"));
        bind_to_device(fd, "lo").unwrap();
        assert!(on_device(fd, "lo"));
        assert!(!on_device(fd, "l"));
        assert!(!on_device(fd, "lo0"));
        assert!(bind_to_device(fd, "").is_err());
        assert!(bind_to_device(fd, "a-name-too-long-0").is_err());
    }

    /// The contract's vectors, the same the script and fips2go are held to
    /// (`.github/workflows/build.yml`).
    #[test]
    fn inner_ipv4_vectors() {
        let at = |s: &str| s.parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(inner_ipv4(&at("fdab:cdef::")), [100, 107, 205, 239]);
        assert_eq!(inner_ipv4(&at("fdff:ffff::")), [100, 127, 255, 255]);
        assert_eq!(inner_ipv4(&at("fd00::")), [100, 64, 0, 0]);
    }

    /// The quoted prefixes of one list in the `fips-exit` script, in order.
    fn script_list(name: &str) -> Vec<String> {
        let script = include_str!("../../fips-exit");
        let start = script.find(&format!("\n{name} = [")).unwrap_or_else(|| panic!("{name} in the script"));
        let body = &script[start..];
        let body = &body[..body.find("\n]").expect("the list's end")];
        body.lines()
            .skip(1)
            .filter_map(|line| {
                let line = line.trim();
                let rest = line.strip_prefix('"')?;
                Some(rest[..rest.find('"')?].to_string())
            })
            .collect()
    }

    #[test]
    fn the_lists_are_the_scripts() {
        assert_eq!(script_list("BLOCKED_V4"), BLOCKED_V4);
        assert_eq!(script_list("BLOCKED_V6"), BLOCKED_V6);
    }

    #[test]
    fn what_is_blocked() {
        let v4 = |s: &str| s.parse::<Ipv4Addr>().unwrap().octets();
        let v6 = |s: &str| s.parse::<Ipv6Addr>().unwrap().octets();
        for a in [
            "192.168.1.1",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "224.0.0.251",
            "255.255.255.255",
            "198.18.0.1",
            "168.63.129.16",
        ] {
            assert!(blocked_v4(v4(a)), "{a}");
        }
        for a in ["8.8.8.8", "1.1.1.1", "9.9.9.9", "100.128.0.1", "198.20.0.1", "168.63.129.17"] {
            assert!(!blocked_v4(v4(a)), "{a}");
        }
        for a in
            ["fd11:2233::1", "fe80::1", "::1", "::ffff:192.168.1.1", "64:ff9b::c0a8:101", "2002:c0a8:101::1", "ff02::1"]
        {
            assert!(blocked_v6(&v6(a)), "{a}");
        }
        for a in ["2001:4860:4860::8888", "2a00:1450::1", "2606:4700::1111"] {
            assert!(!blocked_v6(&v6(a)), "{a}");
        }
    }
}
