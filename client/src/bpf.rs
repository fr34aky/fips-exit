//! fips's sockets carry a mark from their creation (docs/client.md, *The
//! whole machine*, Linux).
//!
//! A program of the kind `cgroup/sock_create`, four instructions long, sets
//! the mark of every IPv4 and IPv6 socket made in a cgroup and lets it be
//! made. `fips-exit-client mark-fips <unit>` attaches it to its own cgroup,
//! which is fips's: it runs as `ExecStartPre=` of fips's unit, before fips
//! has made a socket (`machine.rs` writes the drop-in). Attached with
//! `BPF_F_ALLOW_MULTI`, beside whatever systemd attaches itself; it goes
//! with the cgroup when fips stops.
//!
//! Everything here is the `bpf(2)` system call itself, with the kernel's own
//! structures: no library, as the rest of this program.

/// The mark fips's sockets carry: one bit, which the rules and the firewall
/// test with itself as the mask. Not the exit's (`MARK` in `fips-exit`).
pub const MARK: u32 = 0x1000_0000;
/// The program's name, by which it is found on a cgroup again.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const NAME: &str = "fips_exit_mark";

/// `struct bpf_insn`: an opcode, the destination register in the low four
/// bits and the source in the high four, an offset and an immediate.
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct Insn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

/// `offsetof(struct bpf_sock, mark)`: after `bound_dev_if`, `family`, `type`
/// and `protocol`, four bytes each.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const SOCK_MARK: i16 = 16;

/// The program: the mark into the socket's, then "let it be made".
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn program(mark: u32) -> [Insn; 4] {
    [
        // r2 = mark                       (BPF_ALU64 | BPF_MOV | BPF_K)
        Insn { code: 0xb7, regs: 2, off: 0, imm: mark as i32 },
        // *(u32 *)(r1 + 16) = r2          (BPF_STX | BPF_MEM | BPF_W)
        Insn { code: 0x63, regs: 1 | 2 << 4, off: SOCK_MARK, imm: 0 },
        // r0 = 1                          (BPF_ALU64 | BPF_MOV | BPF_K)
        Insn { code: 0xb7, regs: 0, off: 0, imm: 1 },
        // exit                            (BPF_JMP | BPF_EXIT)
        Insn { code: 0x95, regs: 0, off: 0, imm: 0 },
    ]
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{Insn, MARK, NAME, program};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    const PROG_LOAD: libc::c_long = 5;
    const PROG_ATTACH: libc::c_long = 8;
    const PROG_GET_FD_BY_ID: libc::c_long = 13;
    const OBJ_GET_INFO_BY_FD: libc::c_long = 15;
    const PROG_QUERY: libc::c_long = 16;
    const PROG_TYPE_CGROUP_SOCK: u32 = 9;
    const CGROUP_INET_SOCK_CREATE: u32 = 2;
    const F_ALLOW_MULTI: u32 = 2;

    #[repr(C)]
    #[derive(Default)]
    struct ProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProgAttach {
        target_fd: u32,
        attach_bpf_fd: u32,
        attach_type: u32,
        attach_flags: u32,
        replace_bpf_fd: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProgQuery {
        target_fd: u32,
        attach_type: u32,
        query_flags: u32,
        attach_flags: u32,
        prog_ids: u64,
        prog_cnt: u32,
        pad: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct GetFdById {
        prog_id: u32,
        next_id: u32,
        open_flags: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct InfoByFd {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }

    fn bpf<T>(cmd: libc::c_long, attr: &mut T) -> io::Result<libc::c_long> {
        let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, std::mem::size_of::<T>() as libc::c_uint) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
    }

    fn name_bytes() -> [u8; 16] {
        let mut name = [0u8; 16];
        name[..NAME.len()].copy_from_slice(NAME.as_bytes());
        name
    }

    /// The program, loaded: its file descriptor.
    fn load() -> Result<OwnedFd, String> {
        let insns: [Insn; 4] = program(MARK);
        let license = c"Dual MIT/GPL";
        let mut log = vec![0u8; 4096];
        let mut attr = ProgLoad {
            prog_type: PROG_TYPE_CGROUP_SOCK,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 1,
            log_size: log.len() as u32,
            log_buf: log.as_mut_ptr() as u64,
            prog_name: name_bytes(),
            expected_attach_type: CGROUP_INET_SOCK_CREATE,
            ..Default::default()
        };
        match bpf(PROG_LOAD, &mut attr) {
            Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }),
            Err(e) => {
                let said = String::from_utf8_lossy(&log[..log.iter().position(|&b| b == 0).unwrap_or(0)]).into_owned();
                Err(format!(
                    "loading the program: {e}{}",
                    if said.is_empty() { String::new() } else { format!(": {said}") }
                ))
            }
        }
    }

    fn open_cgroup(path: &str) -> Result<std::fs::File, String> {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(path)
            .map_err(|e| format!("{path}: {e}"))
    }

    /// The ids of the programs on the cgroup for socket creation.
    fn attached_ids(cgroup: &std::fs::File) -> Result<Vec<u32>, String> {
        let mut ids = vec![0u32; 64];
        let mut attr = ProgQuery {
            target_fd: cgroup.as_raw_fd() as u32,
            attach_type: CGROUP_INET_SOCK_CREATE,
            prog_ids: ids.as_mut_ptr() as u64,
            prog_cnt: ids.len() as u32,
            ..Default::default()
        };
        bpf(PROG_QUERY, &mut attr).map_err(|e| format!("asking the cgroup for its programs: {e}"))?;
        ids.truncate(attr.prog_cnt as usize);
        Ok(ids)
    }

    /// A program's name, by its id.
    fn name_of(id: u32) -> Option<[u8; 16]> {
        let mut attr = GetFdById { prog_id: id, ..Default::default() };
        let fd = unsafe { OwnedFd::from_raw_fd(bpf(PROG_GET_FD_BY_ID, &mut attr).ok()? as RawFd) };
        // `struct bpf_prog_info`, of which this needs the name, at 64; the
        // rest zero, as the kernel wants what it does not know to be.
        let mut info = [0u64; 32];
        let mut attr = InfoByFd {
            bpf_fd: fd.as_raw_fd() as u32,
            info_len: std::mem::size_of_val(&info) as u32,
            info: info.as_mut_ptr() as u64,
        };
        bpf(OBJ_GET_INFO_BY_FD, &mut attr).ok()?;
        let bytes: Vec<u8> = info.iter().flat_map(|w| w.to_ne_bytes()).collect();
        bytes[64..80].try_into().ok()
    }

    /// Is the program on the cgroup at `path`?
    pub fn attached(path: &str) -> Result<bool, String> {
        let cgroup = open_cgroup(path)?;
        let ours = name_bytes();
        Ok(attached_ids(&cgroup)?.into_iter().any(|id| name_of(id) == Some(ours)))
    }

    /// The program onto the cgroup at `path`, unless it is there already.
    pub fn attach(path: &str) -> Result<(), String> {
        if attached(path)? {
            return Ok(());
        }
        let cgroup = open_cgroup(path)?;
        let prog = load()?;
        let mut attr = ProgAttach {
            target_fd: cgroup.as_raw_fd() as u32,
            attach_bpf_fd: prog.as_raw_fd() as u32,
            attach_type: CGROUP_INET_SOCK_CREATE,
            attach_flags: F_ALLOW_MULTI,
            ..Default::default()
        };
        bpf(PROG_ATTACH, &mut attr).map_err(|e| format!("attaching the program to {path}: {e}"))?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use sys::{attach, attached};

#[cfg(not(target_os = "linux"))]
pub fn attach(_path: &str) -> Result<(), String> {
    Err("not on this system (docs/client.md)".into())
}

#[cfg(not(target_os = "linux"))]
pub fn attached(_path: &str) -> Result<bool, String> {
    Err("not on this system (docs/client.md)".into())
}

/// The cgroup this process is in, from `/proc/self/cgroup`'s cgroup v2 line
/// (`0::/system.slice/fips.service`), as a path under `/sys/fs/cgroup`.
pub fn own_cgroup(text: &str) -> Option<String> {
    let path = text.lines().find_map(|line| line.strip_prefix("0::"))?;
    (path.starts_with('/') && !path.split('/').any(|part| part == "..")).then(|| format!("/sys/fs/cgroup{path}"))
}

/// The unit's own cgroup, if `path` is it, or its `.control` below it,
/// where systemd runs `ExecStartPre=` for a unit that delegates its cgroup:
/// a program on the unit's applies to everything below it.
fn unit_cgroup(path: &str, unit: &str) -> Option<String> {
    let own = format!("/{unit}");
    let path = path.strip_suffix("/.control").unwrap_or(path);
    path.ends_with(&own).then(|| path.to_string())
}

/// `fips-exit-client mark-fips <unit>`: the program onto this process's
/// cgroup, which has to be that unit's own. Run by the unit as
/// `ExecStartPre=`; anywhere else it would mark what is not fips, and send
/// it around the exit, so it refuses.
pub fn mark_fips(unit: &str) -> Result<(), String> {
    let text = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("/proc/self/cgroup: {e}"))?;
    let path = own_cgroup(&text).ok_or("no cgroup v2 path in /proc/self/cgroup: the mark needs cgroup v2")?;
    attach(&unit_cgroup(&path, unit).ok_or_else(|| {
        format!(
            "this runs in {path}, not in {unit}'s cgroup: it is {unit}'s ExecStartPre=, which fips-exit-client up writes"
        )
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_is_the_four_instructions() {
        let p = program(MARK);
        // As the kernel's headers spell them: BPF_MOV64_IMM(BPF_REG_2, mark),
        // BPF_STX_MEM(BPF_W, BPF_REG_1, BPF_REG_2, 16), BPF_MOV64_IMM(BPF_REG_0, 1),
        // BPF_EXIT_INSN().
        assert_eq!(p[0], Insn { code: 0xb7, regs: 0x02, off: 0, imm: 0x1000_0000 });
        assert_eq!(p[1], Insn { code: 0x63, regs: 0x21, off: 16, imm: 0 });
        assert_eq!(p[2], Insn { code: 0xb7, regs: 0x00, off: 0, imm: 1 });
        assert_eq!(p[3], Insn { code: 0x95, regs: 0x00, off: 0, imm: 0 });
        assert_eq!(std::mem::size_of::<Insn>(), 8);
        assert_eq!(MARK.count_ones(), 1, "one bit of the mark");
        assert!(NAME.len() < 16 && NAME.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    }

    #[test]
    fn the_cgroup_is_read_from_its_v2_line() {
        assert_eq!(
            own_cgroup("0::/system.slice/fips.service\n").as_deref(),
            Some("/sys/fs/cgroup/system.slice/fips.service")
        );
        assert_eq!(
            own_cgroup("12:pids:/x\n0::/system.slice/fips.service\n").as_deref(),
            Some("/sys/fs/cgroup/system.slice/fips.service")
        );
        assert_eq!(own_cgroup("12:pids:/system.slice/fips.service\n"), None, "cgroup v1 only");
        assert_eq!(own_cgroup("0::/../etc\n"), None);
    }

    #[test]
    fn only_the_units_own_cgroup_is_marked() {
        let unit = "fips.service";
        let own = "/sys/fs/cgroup/system.slice/fips.service";
        assert_eq!(unit_cgroup(own, unit).as_deref(), Some(own));
        assert_eq!(unit_cgroup(&format!("{own}/.control"), unit).as_deref(), Some(own), "a unit that delegates");
        assert_eq!(unit_cgroup("/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope", unit), None);
        assert_eq!(unit_cgroup("/sys/fs/cgroup/system.slice/notfips.service", unit), None);
        assert_eq!(unit_cgroup(&format!("{own}/payload"), unit), None);
    }
}
