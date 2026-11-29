//! `fips-exit-client run -- <program> [args]`: a program in the namespace,
//! through the exit (docs/client.md, *Apps*).
//!
//! Run as the user, it takes what a program on the desktop needs from the
//! caller's environment ([`PASSED`], and nothing else) and runs its own
//! privileged half through sudo, which would drop those. The privileged
//! half, as root:
//!
//! 1. looks up the user it is to run as, and takes on that user's groups,
//!    while it is still in the host's own namespaces: a user from a network
//!    directory may not be found from inside;
//! 2. enters the namespace (`setns`), and a mount namespace of its own;
//! 3. covers the sockets through which a name could still be looked up on
//!    the host's network, each under an empty `tmpfs` of its own: nscd's
//!    always (glibc asks nscd before it reads `nsswitch.conf`, and nscd may
//!    start later), systemd-resolved's and Avahi's where they are;
//! 4. mounts the namespace's `resolv.conf` and `nsswitch.conf` (`up` writes
//!    them) over the host's;
//! 5. becomes that user, unable to gain privileges, and runs the program
//!    with the environment it was handed and the user's `HOME`, `USER`,
//!    `LOGNAME` and `SHELL`.
//!
//! The user is whom sudo (or doas, or pkexec) says called it, and never one
//! named on the command line then; root calling it directly names the user
//! with `--user`. Nor is the config taken from a caller of sudo: the
//! default one is read, which root wrote, so that a user cannot name a
//! namespace or files of their own. And a program run as a user cannot gain
//! privileges (`PR_SET_NO_NEW_PRIVS`): a setuid program started in there
//! would read the namespace's `/etc` files with root's rights otherwise.

#[cfg(target_os = "linux")]
use crate::config::Config;
#[cfg(target_os = "linux")]
use std::ffi::{CStr, CString};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

/// What is handed from the caller's environment to the program, and nothing
/// else: the desktop's sockets and authority, the terminal, the language,
/// the search path.
pub const PASSED: &[&str] = &[
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "TERM",
    "COLORTERM",
    "LANG",
    "LC_ALL",
    "PATH",
];

/// nscd's sockets: covered always, made first if they are not there.
#[cfg(target_os = "linux")]
const NSCD: &str = "/run/nscd";
/// The other resolvers' sockets: covered where they are. They are asked
/// only through `nsswitch.conf`, whose `hosts:` line in the namespace names
/// neither.
#[cfg(target_os = "linux")]
const COVERED: &[&str] = &["/run/systemd/resolve", "/run/avahi-daemon"];

pub const USAGE: &str = "usage: fips-exit-client run -- <program> [args]   (as yourself; it asks sudo)";

/// What the command line holds, past `run`.
#[derive(Debug, PartialEq)]
struct Asked {
    config: Option<String>,
    env: Vec<(String, OsString)>,
    user: Option<String>,
    program: Vec<OsString>,
}

fn parse(args: &[OsString]) -> Result<Asked, String> {
    let mut asked = Asked { config: None, env: Vec::new(), user: None, program: Vec::new() };
    let mut at = 0;
    while at < args.len() {
        let flag = args[at].to_string_lossy().into_owned();
        let value = || args.get(at + 1).cloned().ok_or_else(|| format!("{flag} needs a value"));
        let text = |v: OsString| v.into_string().map_err(|_| format!("{flag}: not text"));
        match flag.as_str() {
            "--" => {
                asked.program = args[at + 1..].to_vec();
                break;
            }
            "--config" => asked.config = Some(text(value()?)?),
            "--user" => asked.user = Some(text(value()?)?),
            "--env" => {
                let pair = value()?;
                let bytes = pair.as_bytes();
                let eq = bytes
                    .iter()
                    .position(|&b| b == b'=')
                    .ok_or_else(|| format!("--env {}: not NAME=value", pair.to_string_lossy()))?;
                let name =
                    std::str::from_utf8(&bytes[..eq]).map_err(|_| "--env: a name that is not text".to_string())?;
                if !PASSED.contains(&name) {
                    return Err(format!("--env {name}: not one that is passed ({})", PASSED.join(", ")));
                }
                if bytes.contains(&0) {
                    return Err(format!("--env {name}: holds a NUL"));
                }
                asked.env.push((name.to_string(), OsStr::from_bytes(&bytes[eq + 1..]).to_os_string()));
            }
            other => return Err(format!("{other}: unknown here\n{USAGE}")),
        }
        at += 2;
    }
    if asked.program.is_empty() {
        return Err(USAGE.into());
    }
    Ok(asked)
}

/// Who called this through a tool that runs it as root for them, as that
/// tool says: sudo's (and run0's) `SUDO_UID`, doas's `DOAS_USER`, pkexec's
/// `PKEXEC_UID`.
#[derive(Debug, PartialEq)]
pub enum Caller {
    Uid(u32),
    Name(String),
}

pub fn caller() -> Result<Option<Caller>, String> {
    for key in ["SUDO_UID", "PKEXEC_UID"] {
        if let Some(value) = std::env::var_os(key) {
            let text = value.to_string_lossy();
            return text.parse().map(|uid| Some(Caller::Uid(uid))).map_err(|_| format!("{key}={text}: not a number"));
        }
    }
    Ok(std::env::var("DOAS_USER").ok().map(Caller::Name))
}

pub fn main(args: &[OsString]) -> Result<(), String> {
    let asked = parse(args)?;
    if unsafe { libc::geteuid() } != 0 {
        return front(&asked);
    }
    privileged(asked)
}

/// As the user: hand the environment's few things to the privileged half,
/// through sudo.
fn front(asked: &Asked) -> Result<(), String> {
    if asked.user.is_some() || !asked.env.is_empty() {
        return Err("--user and --env are the privileged half's, which sudo runs".into());
    }
    if asked.config.is_some() {
        return Err("--config is root's: through sudo, run reads the default config".into());
    }
    let me = std::env::current_exe().map_err(|e| format!("where this program is: {e}"))?;
    let mut sudo = std::process::Command::new("sudo");
    sudo.arg("--").arg(&me).arg("run");
    for name in PASSED {
        if let Some(value) = std::env::var_os(name) {
            let mut pair = OsString::from(format!("{name}="));
            pair.push(value);
            sudo.arg("--env").arg(pair);
        }
    }
    sudo.arg("--").args(&asked.program);
    Err(format!("sudo: {}", sudo.exec()))
}

/// Where a path really is, following symbolic links, even to a file that is
/// not there (yet): `/etc/resolv.conf` is often a link into a directory this
/// command covers. `..` and `.` are folded at each step, and a directory on
/// the way that is a link itself is followed where it is there.
#[cfg(target_os = "linux")]
fn real_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let folded = |path: &Path| {
        let mut out = PathBuf::new();
        for part in path.components() {
            match part {
                Component::ParentDir => {
                    out.pop();
                }
                Component::CurDir => {}
                other => out.push(other),
            }
        }
        out
    };
    let mut path = folded(path);
    for _ in 0..16 {
        match std::fs::read_link(&path) {
            Ok(target) => path = folded(&path.parent().map(|dir| dir.join(&target)).unwrap_or(target)),
            Err(_) => break,
        }
    }
    if let (Some(dir), Some(name)) = (path.parent(), path.file_name())
        && let Ok(dir) = std::fs::canonicalize(dir)
    {
        return dir.join(name);
    }
    path
}

#[cfg(target_os = "linux")]
fn c_path(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| format!("{}: holds a NUL", path.display()))
}

#[cfg(target_os = "linux")]
fn mount(
    source: &Path,
    target: &Path,
    fstype: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> Result<(), String> {
    let (src, dst) = (c_path(source)?, c_path(target)?);
    let fstype = fstype.map_or(std::ptr::null(), |t| t.as_ptr());
    let data = data.map_or(std::ptr::null(), |d| d.as_ptr().cast());
    if unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), fstype, flags, data) } != 0 {
        return Err(format!("mount {}: {}", target.display(), std::io::Error::last_os_error()));
    }
    Ok(())
}

/// An empty directory of root's, mode 0755, under all of a resolver's
/// sockets.
#[cfg(target_os = "linux")]
fn cover(dir: &Path) -> Result<(), String> {
    mount(
        Path::new("tmpfs"),
        dir,
        Some(c"tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        Some(c"mode=0755"),
    )
}

/// The user a program runs as, looked up once, in the host's namespaces.
#[cfg(target_os = "linux")]
struct Target {
    uid: libc::uid_t,
    gid: libc::gid_t,
    name: CString,
    home: OsString,
    shell: OsString,
}

#[cfg(target_os = "linux")]
fn target_user(asked: &Asked) -> Result<Target, String> {
    use std::os::unix::ffi::OsStringExt;
    let caller = caller()?;
    let pw = match (&caller, asked.user.as_ref()) {
        (Some(_), Some(_)) => {
            return Err("--user is for root itself; through sudo, the program runs as whoever called it".into());
        }
        (None, None) => {
            return Err("name the user to run the program as: --user <name> (--user root for root)".into());
        }
        (Some(Caller::Uid(uid)), None) => unsafe { libc::getpwuid(*uid) },
        (Some(Caller::Name(name)), None) | (None, Some(name)) => {
            let c = CString::new(name.as_str()).map_err(|_| "a user name with a NUL".to_string())?;
            unsafe { libc::getpwnam(c.as_ptr()) }
        }
    };
    if pw.is_null() {
        return Err("the user to run as is not known here".into());
    }
    let bytes = |p: *const libc::c_char| unsafe { CStr::from_ptr(p) }.to_bytes().to_vec();
    let pw = unsafe { &*pw };
    Ok(Target {
        uid: pw.pw_uid,
        gid: pw.pw_gid,
        name: CString::new(bytes(pw.pw_name)).map_err(|_| "a user name with a NUL".to_string())?,
        home: OsString::from_vec(bytes(pw.pw_dir)),
        shell: OsString::from_vec(bytes(pw.pw_shell)),
    })
}

#[cfg(target_os = "linux")]
fn privileged(asked: Asked) -> Result<(), String> {
    if caller()?.is_some() && asked.config.is_some() {
        return Err("--config is root's: through sudo, run reads the default config".into());
    }
    let config: Config = crate::config::read(asked.config.as_deref().unwrap_or(crate::config::DEFAULT_CONFIG))?;
    let netns = crate::up::netns_path(&config);
    let etc = Path::new(&config.netns_etc).join(&config.netns);

    // 1. The user, and its groups, while the host's directory can still be
    // asked. As root this changes nothing else yet.
    let target = target_user(&asked)?;
    if target.uid != 0 && unsafe { libc::initgroups(target.name.as_ptr(), target.gid as _) } != 0 {
        return Err(format!("the groups of {}: {}", target.uid, std::io::Error::last_os_error()));
    }

    // Where the two files go, found before anything is covered. A system
    // with no /etc/nsswitch.conf has its vendor's in /usr/etc, or none.
    let mut files = vec![(etc.join("resolv.conf"), real_path(Path::new("/etc/resolv.conf")))];
    let nsswitch = [real_path(Path::new("/etc/nsswitch.conf")), PathBuf::from("/usr/etc/nsswitch.conf")]
        .into_iter()
        .find(|p| p.is_file());
    if let Some(host) = nsswitch {
        files.push((etc.join("nsswitch.conf"), host));
    }
    for (source, _) in &files {
        if !source.is_file() {
            return Err(format!("{}: missing; run fips-exit-client up first", source.display()));
        }
    }
    // nscd's place, made where it is not, so that it can be covered: an
    // nscd started later would otherwise answer through it.
    let nscd = Path::new(NSCD);
    if !nscd.is_dir() && nscd.parent().is_some_and(Path::is_dir) {
        std::fs::create_dir(nscd).map_err(|e| format!("{NSCD}: {e}"))?;
    }

    // 2. The namespace, and a mount namespace whose mounts stay its own.
    let file = std::fs::File::open(&netns)
        .map_err(|e| format!("{netns}: {e}: is fips-exit-client up? (fips-exit-client up)"))?;
    if unsafe { libc::setns(std::os::fd::AsRawFd::as_raw_fd(&file), libc::CLONE_NEWNET) } != 0 {
        return Err(format!("enter {netns}: {}", std::io::Error::last_os_error()));
    }
    drop(file);
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(format!("a mount namespace: {}", std::io::Error::last_os_error()));
    }
    mount(Path::new("none"), Path::new("/"), None, libc::MS_REC | libc::MS_SLAVE, None)?;

    // 3. The host's resolvers' sockets, covered.
    let mut covered = Vec::new();
    for dir in std::iter::once(nscd).chain(COVERED.iter().map(Path::new)).filter(|d| d.is_dir()) {
        cover(dir)?;
        covered.push(dir);
    }
    if !covered.contains(&nscd) {
        return Err(format!("{NSCD}: could not be covered"));
    }
    // /sys as the namespace's own, as `ip netns exec` does: best effort.
    unsafe { libc::umount2(c"/sys".as_ptr(), libc::MNT_DETACH) };
    let _ = mount(Path::new("sysfs"), Path::new("/sys"), Some(c"sysfs"), 0, None);

    // 4. The namespace's resolv.conf and nsswitch.conf over the host's. A
    // place that is not there is made, but only inside what was covered:
    // nothing is written to the host's own files.
    for (source, target) in &files {
        if !target.exists() {
            if !covered.iter().any(|dir| target.starts_with(dir)) {
                return Err(format!("{}: not there to mount over", target.display()));
            }
            if let Some(dir) = target.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            std::fs::write(target, b"").map_err(|e| format!("{}: {e}", target.display()))?;
        }
        mount(source, target, None, libc::MS_BIND, None)?;
    }

    // 5. The user, with nothing of root's left, and the program.
    let mut command = std::process::Command::new(&asked.program[0]);
    command.args(&asked.program[1..]).env_clear();
    for (name, value) in &asked.env {
        command.env(name, value);
    }
    if !asked.env.iter().any(|(name, _)| name == "PATH") {
        command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    }
    let name = OsStr::from_bytes(target.name.as_bytes());
    command.env("HOME", &target.home).env("USER", name).env("LOGNAME", name).env("SHELL", &target.shell);
    if target.uid != 0 {
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(format!("no new privileges: {}", std::io::Error::last_os_error()));
        }
        if unsafe { libc::setgid(target.gid) } != 0 || unsafe { libc::setuid(target.uid) } != 0 {
            return Err(format!("become {}: {}", target.uid, std::io::Error::last_os_error()));
        }
        if unsafe { libc::setuid(0) } == 0 {
            return Err("root could be taken back: refusing to run the program".into());
        }
    }
    Err(format!("{}: {}", asked.program[0].to_string_lossy(), command.exec()))
}

/// Not on this system yet: its phase brings its own (docs/client.md).
#[cfg(not(target_os = "linux"))]
fn privileged(_asked: Asked) -> Result<(), String> {
    Err("run: not on this system yet (docs/client.md, Phases)".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<OsString> {
        s.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_command_line() {
        let a = parse(&args(&["--env", "DISPLAY=:0", "--", "firefox", "-P", "exit"])).unwrap();
        assert_eq!(a.env, vec![("DISPLAY".into(), OsString::from(":0"))]);
        assert_eq!(a.program, args(&["firefox", "-P", "exit"]));
        assert!(
            parse(&args(&["--env", "LD_PRELOAD=/tmp/x.so", "--", "true"]))
                .unwrap_err()
                .contains("not one that is passed")
        );
        assert!(parse(&args(&["--env", "DISPLAY", "--", "true"])).unwrap_err().contains("not NAME=value"));
        assert!(parse(&args(&["--"])).unwrap_err().contains("usage"));
        assert!(parse(&args(&["true"])).unwrap_err().contains("unknown here"));
        assert_eq!(parse(&args(&["--config", "/x.conf", "--", "id"])).unwrap().config.as_deref(), Some("/x.conf"));
    }

    #[test]
    fn arguments_and_values_need_not_be_text() {
        let latin1 = OsStr::from_bytes(b"caf\xe9.mkv").to_os_string();
        let path = OsStr::from_bytes(b"PATH=/home/u/b\xe9n:/usr/bin").to_os_string();
        let a = parse(&[OsString::from("--env"), path, OsString::from("--"), OsString::from("mpv"), latin1.clone()])
            .unwrap();
        assert_eq!(a.program[1], latin1);
        assert_eq!(a.env[0].1.as_bytes(), b"/home/u/b\xe9n:/usr/bin");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_link_is_followed_to_where_it_points() {
        let dir = std::env::temp_dir().join(format!("fips-exit-client-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("resolv.conf");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("../stub/resolv.conf", &link).unwrap();
        // Folded, though `stub` is not there: as /etc/resolv.conf can lead
        // into a directory that is missing until it is covered.
        assert_eq!(real_path(&link), dir.parent().unwrap().join("stub/resolv.conf"));
        assert_eq!(real_path(&dir.join("./x/../resolv.conf")), dir.parent().unwrap().join("stub/resolv.conf"));
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
