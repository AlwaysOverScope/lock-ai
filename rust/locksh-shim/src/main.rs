//! `locksh-shim` — zero-dependency Rust pre-exec Linux kernel security enforcer.
//!
//! Applies kernel hardening immediately before `execve` into an untrusted agent
//! command, with zero runtime threads, zero GC, and zero wrapper process overhead:
//!   1. `PR_SET_NO_NEW_PRIVS` (always)
//!   2. Capability drop (`--drop-caps`)
//!   3. Landlock LSM filesystem allowlisting (`--landlock` / `--strict-landlock`)
//!   4. Resource limits (`setrlimit`: `--max-fsize-mb`, `--max-data-mb`, `--max-procs`, `--max-cpu-sec`, `--max-nofile`, `--max-as-mb`)
//!   5. Classic BPF seccomp filter (`--seccomp`, `--deny-net`)
//!   6. `execve` directly into the target command

mod caps;
mod landlock;
mod rlimits;
mod seccomp;
mod syscalls;

use std::env;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{self, Command};

use crate::rlimits::ResourceLimits;

const MIB: u64 = 1024 * 1024;

const USAGE: &str = "\
Usage:
  locksh-shim --check
  locksh-shim [--ro <path>]... [--ro-if-exists <path>]... [--rw <path>]... [--deny-net] [--allow-vsock] [--seccomp] [--landlock] [--strict-landlock] [--drop-caps] [--max-fsize-mb <N>] [--max-data-mb <N>] [--max-procs <N>] [--max-cpu-sec <N>] [--max-nofile <N>] [--max-as-mb <N>] -- <command> [args...]

Options:
  --ro <path>            Allow read/execute access under <path> (Landlock, repeatable, strict)
  --ro-if-exists <path>  Allow read/execute access under <path> if it exists (Landlock, skips ENOENT)
  --rw <path>            Allow read/write/execute access under <path> (Landlock, repeatable)
  --deny-net             Allow only AF_UNIX in socket()/socketpair() via seccomp-bpf (plus TCP deny via Landlock v4+)
  --allow-vsock          Also allow AF_VSOCK under --deny-net (used inside MicroVMs for guest->host IPC)
  --seccomp              Install seccomp-bpf filter denying high-risk kernel/escape syscalls
  --landlock             Enforce Landlock LSM filesystem ruleset (warns if kernel lacks Landlock)
  --strict-landlock      Same as --landlock, but fail hard if kernel Landlock ABI is unavailable
  --drop-caps            Drop all Linux ambient, bounding, effective, permitted & inheritable caps
  --max-fsize-mb <N>     Set RLIMIT_FSIZE to <N> MiB (blocks disk-fill bombs)
  --max-data-mb <N>      Set RLIMIT_DATA to <N> MiB (heap/data segment cap)
  --max-procs <N>        Set RLIMIT_NPROC to <N> (blocks fork bombs)
  --max-cpu-sec <N>      Set RLIMIT_CPU to <N> CPU seconds
  --max-nofile <N>       Set RLIMIT_NOFILE to <N> open file descriptors
  --max-as-mb <N>        Set RLIMIT_AS to <N> MiB (virtual address space cap)
  --check                Print JSON kernel security capability report and exit
  -h, --help             Show this help text";

#[derive(Debug, Default, PartialEq, Eq)]
struct Config {
    ro_paths: Vec<PathBuf>,
    ro_optional_paths: Vec<PathBuf>,
    rw_paths: Vec<PathBuf>,
    deny_net: bool,
    allow_vsock: bool,
    seccomp: bool,
    landlock: bool,
    strict_landlock: bool,
    drop_caps: bool,
    rlimits: ResourceLimits,
    check: bool,
    help: bool,
    command: Vec<OsString>,
}

fn parse_positive_u64(flag: &str, raw: &str) -> Result<u64, String> {
    let val: u64 = raw
        .parse()
        .map_err(|_| format!("invalid integer '{}' for {}", raw, flag))?;
    if val == 0 {
        return Err(format!("value for {} must be greater than 0", flag));
    }
    Ok(val)
}

fn parse_positive_mib(flag: &str, raw: &str) -> Result<u64, String> {
    let mb = parse_positive_u64(flag, raw)?;
    mb.checked_mul(MIB)
        .ok_or_else(|| format!("value '{}' for {} overflows bytes", raw, flag))
}

fn next_flag_str<I>(iter: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = OsString>,
{
    let val = iter
        .next()
        .ok_or_else(|| format!("missing value for {}", flag))?;
    val.into_string()
        .map_err(|_| format!("non-UTF-8 value for {}", flag))
}

fn parse_args<I>(args: I) -> Result<Config, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut cfg = Config::default();
    let mut iter = args.into_iter();
    // Skip argv[0]
    let _prog = iter.next();

    let mut seen_dash_dash = false;
    while let Some(arg) = iter.next() {
        if seen_dash_dash {
            cfg.command.push(arg);
            continue;
        }

        let Some(s) = arg.to_str() else {
            return Err(format!(
                "invalid non-UTF-8 flag before '--': {:?}",
                arg
            ));
        };

        match s {
            "--" => {
                seen_dash_dash = true;
            }
            "--ro" => {
                let path = iter
                    .next()
                    .ok_or_else(|| "missing value for --ro".to_string())?;
                cfg.ro_paths.push(PathBuf::from(path));
            }
            "--ro-if-exists" => {
                let path = iter
                    .next()
                    .ok_or_else(|| "missing value for --ro-if-exists".to_string())?;
                cfg.ro_optional_paths.push(PathBuf::from(path));
            }
            "--rw" => {
                let path = iter
                    .next()
                    .ok_or_else(|| "missing value for --rw".to_string())?;
                cfg.rw_paths.push(PathBuf::from(path));
            }
            "--deny-net" => cfg.deny_net = true,
            "--allow-vsock" => cfg.allow_vsock = true,
            "--seccomp" => cfg.seccomp = true,
            "--landlock" => cfg.landlock = true,
            "--strict-landlock" => {
                cfg.landlock = true;
                cfg.strict_landlock = true;
            }
            "--drop-caps" => cfg.drop_caps = true,
            "--max-fsize-mb" => {
                let raw = next_flag_str(&mut iter, "--max-fsize-mb")?;
                cfg.rlimits.max_fsize_bytes = Some(parse_positive_mib("--max-fsize-mb", &raw)?);
            }
            "--max-data-mb" => {
                let raw = next_flag_str(&mut iter, "--max-data-mb")?;
                cfg.rlimits.max_data_bytes = Some(parse_positive_mib("--max-data-mb", &raw)?);
            }
            "--max-procs" => {
                let raw = next_flag_str(&mut iter, "--max-procs")?;
                cfg.rlimits.max_procs = Some(parse_positive_u64("--max-procs", &raw)?);
            }
            "--max-cpu-sec" => {
                let raw = next_flag_str(&mut iter, "--max-cpu-sec")?;
                cfg.rlimits.max_cpu_sec = Some(parse_positive_u64("--max-cpu-sec", &raw)?);
            }
            "--max-nofile" => {
                let raw = next_flag_str(&mut iter, "--max-nofile")?;
                cfg.rlimits.max_nofile = Some(parse_positive_u64("--max-nofile", &raw)?);
            }
            "--max-as-mb" => {
                let raw = next_flag_str(&mut iter, "--max-as-mb")?;
                cfg.rlimits.max_as_bytes = Some(parse_positive_mib("--max-as-mb", &raw)?);
            }
            "--check" => cfg.check = true,
            "-h" | "--help" => cfg.help = true,
            other if other.starts_with("--ro=") => {
                let val = &other["--ro=".len()..];
                if val.is_empty() {
                    return Err("empty value for --ro=".to_string());
                }
                cfg.ro_paths.push(PathBuf::from(val));
            }
            other if other.starts_with("--ro-if-exists=") => {
                let val = &other["--ro-if-exists=".len()..];
                if val.is_empty() {
                    return Err("empty value for --ro-if-exists=".to_string());
                }
                cfg.ro_optional_paths.push(PathBuf::from(val));
            }
            other if other.starts_with("--rw=") => {
                let val = &other["--rw=".len()..];
                if val.is_empty() {
                    return Err("empty value for --rw=".to_string());
                }
                cfg.rw_paths.push(PathBuf::from(val));
            }
            other if other.starts_with("--max-fsize-mb=") => {
                let val = &other["--max-fsize-mb=".len()..];
                cfg.rlimits.max_fsize_bytes = Some(parse_positive_mib("--max-fsize-mb", val)?);
            }
            other if other.starts_with("--max-data-mb=") => {
                let val = &other["--max-data-mb=".len()..];
                cfg.rlimits.max_data_bytes = Some(parse_positive_mib("--max-data-mb", val)?);
            }
            other if other.starts_with("--max-procs=") => {
                let val = &other["--max-procs=".len()..];
                cfg.rlimits.max_procs = Some(parse_positive_u64("--max-procs", val)?);
            }
            other if other.starts_with("--max-cpu-sec=") => {
                let val = &other["--max-cpu-sec=".len()..];
                cfg.rlimits.max_cpu_sec = Some(parse_positive_u64("--max-cpu-sec", val)?);
            }
            other if other.starts_with("--max-nofile=") => {
                let val = &other["--max-nofile=".len()..];
                cfg.rlimits.max_nofile = Some(parse_positive_u64("--max-nofile", val)?);
            }
            other if other.starts_with("--max-as-mb=") => {
                let val = &other["--max-as-mb=".len()..];
                cfg.rlimits.max_as_bytes = Some(parse_positive_mib("--max-as-mb", val)?);
            }
            other => {
                return Err(format!(
                    "unknown argument '{}' (use '-- <command>' to start the target command)",
                    other
                ));
            }
        }
    }

    if !cfg.check && !cfg.help && cfg.command.is_empty() {
        return Err("missing command after '--'".to_string());
    }

    Ok(cfg)
}

fn format_check_json(landlock_abi: i32, seccomp_ok: bool, no_new_privs_ok: bool, arch: &str) -> String {
    format!(
        "{{\"landlock_abi\":{},\"seccomp\":{},\"no_new_privs\":{},\"arch\":\"{}\"}}",
        landlock_abi, seccomp_ok, no_new_privs_ok, arch
    )
}

fn run_check() -> i32 {
    let report = format_check_json(
        landlock::probe_abi(),
        seccomp::probe_seccomp(),
        caps::probe_no_new_privs(),
        env::consts::ARCH,
    );
    println!("{}", report);
    0
}

fn run_exec(cfg: Config) -> i32 {
    // 1. Always lock in PR_SET_NO_NEW_PRIVS, clear PR_SET_DUMPABLE, and zero RLIMIT_CORE before anything else.
    if let Err(e) = caps::set_no_new_privs() {
        eprintln!("locksh-shim: PR_SET_NO_NEW_PRIVS failed: {}", e);
        return 1;
    }
    if let Err(e) = caps::clear_dumpable() {
        eprintln!("locksh-shim: warning: PR_SET_DUMPABLE(0) failed: {}", e);
    }
    if let Err(e) = rlimits::disable_core_dumps() {
        eprintln!("locksh-shim: failed to set RLIMIT_CORE=0: {}", e);
        return 1;
    }

    // 2. Drop all capabilities if requested.
    if cfg.drop_caps {
        if let Err(e) = caps::drop_all_caps() {
            eprintln!("locksh-shim: failed to drop capabilities: {}", e);
            return 1;
        }
    }

    // 3. Apply Landlock LSM filesystem/network/scope restrictions if requested.
    if cfg.landlock {
        if let Err(e) = landlock::apply(
            &cfg.ro_paths,
            &cfg.ro_optional_paths,
            &cfg.rw_paths,
            cfg.strict_landlock,
            cfg.deny_net,
        ) {
            eprintln!("locksh-shim: {}", e);
            return 1;
        }
    }

    // 4. Apply resource limits (setrlimit) BEFORE seccomp::install and execve.
    if !cfg.rlimits.is_empty() {
        if let Err(e) = cfg.rlimits.apply() {
            eprintln!("locksh-shim: {}", e);
            return 1;
        }
    }

    // 5. Install seccomp-bpf filter as the final step before execve.
    if cfg.seccomp || cfg.deny_net {
        if let Err(e) = seccomp::install(cfg.seccomp, cfg.deny_net, cfg.allow_vsock) {
            eprintln!("locksh-shim: failed to install seccomp filter: {}", e);
            return 1;
        }
    }

    // 6. Replace this process image via execve (no wrapper process remains).
    let program = &cfg.command[0];
    let args = &cfg.command[1..];
    let err = Command::new(program).args(args).exec();

    eprintln!(
        "locksh-shim: exec '{}' failed: {}",
        program.to_string_lossy(),
        err
    );
    if err.kind() == ErrorKind::NotFound {
        127
    } else {
        126
    }
}

fn main() {
    let cfg = match parse_args(env::args_os()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("locksh-shim: error: {}\n\n{}", msg, USAGE);
            process::exit(2);
        }
    };

    if cfg.help {
        println!("{}", USAGE);
        process::exit(0);
    }

    if cfg.check {
        process::exit(run_check());
    }

    process::exit(run_exec(cfg));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(slice: &[&str]) -> Vec<OsString> {
        slice.iter().map(OsString::from).collect()
    }

    #[test]
    fn test_parse_check() {
        let cfg = parse_args(os_args(&["locksh-shim", "--check"])).unwrap();
        assert!(cfg.check);
        assert!(cfg.command.is_empty());
    }

    #[test]
    fn test_parse_full_flags() {
        let cfg = parse_args(os_args(&[
            "locksh-shim",
            "--ro",
            "/usr",
            "--ro=/bin",
            "--ro-if-exists",
            "/lib64",
            "--ro-if-exists=/sbin",
            "--rw",
            "/workspace",
            "--rw=/tmp",
            "--deny-net",
            "--seccomp",
            "--landlock",
            "--drop-caps",
            "--",
            "/bin/sh",
            "-c",
            "echo hi --seccomp",
        ]))
        .unwrap();

        assert_eq!(
            cfg.ro_paths,
            vec![PathBuf::from("/usr"), PathBuf::from("/bin")]
        );
        assert_eq!(
            cfg.ro_optional_paths,
            vec![PathBuf::from("/lib64"), PathBuf::from("/sbin")]
        );
        assert_eq!(
            cfg.rw_paths,
            vec![PathBuf::from("/workspace"), PathBuf::from("/tmp")]
        );
        assert!(cfg.deny_net);
        assert!(!cfg.allow_vsock);
        assert!(cfg.seccomp);
        assert!(cfg.landlock);
        assert!(!cfg.strict_landlock);
        assert!(cfg.drop_caps);
        assert_eq!(
            cfg.command,
            os_args(&["/bin/sh", "-c", "echo hi --seccomp"])
        );
    }

    #[test]
    fn test_parse_allow_vsock_flag() {
        let cfg = parse_args(os_args(&[
            "locksh-shim",
            "--deny-net",
            "--allow-vsock",
            "--",
            "/bin/true",
        ]))
        .unwrap();
        assert!(cfg.deny_net);
        assert!(cfg.allow_vsock);
    }

    #[test]
    fn test_parse_strict_landlock_implies_landlock() {
        let cfg = parse_args(os_args(&[
            "locksh-shim",
            "--strict-landlock",
            "--",
            "/bin/true",
        ]))
        .unwrap();
        assert!(cfg.landlock);
        assert!(cfg.strict_landlock);
    }

    #[test]
    fn test_parse_rlimit_flags() {
        let cfg = parse_args(os_args(&[
            "locksh-shim",
            "--max-fsize-mb",
            "16",
            "--max-data-mb=256",
            "--max-procs",
            "64",
            "--max-cpu-sec=30",
            "--max-nofile",
            "128",
            "--max-as-mb=512",
            "--",
            "/bin/true",
        ]))
        .unwrap();

        assert_eq!(cfg.rlimits.max_fsize_bytes, Some(16 * MIB));
        assert_eq!(cfg.rlimits.max_data_bytes, Some(256 * MIB));
        assert_eq!(cfg.rlimits.max_procs, Some(64));
        assert_eq!(cfg.rlimits.max_cpu_sec, Some(30));
        assert_eq!(cfg.rlimits.max_nofile, Some(128));
        assert_eq!(cfg.rlimits.max_as_bytes, Some(512 * MIB));
    }

    #[test]
    fn test_parse_errors() {
        assert!(parse_args(os_args(&["locksh-shim"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--seccomp"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--seccomp", "--"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--ro"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--bogus", "--", "/bin/true"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--max-fsize-mb", "0", "--", "/bin/true"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--max-nofile", "abc", "--", "/bin/true"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--max-procs", "--", "/bin/true"])).is_err());
        assert!(parse_args(os_args(&["locksh-shim", "--max-as-mb=99999999999999999999", "--", "/bin/true"])).is_err());
    }

    #[test]
    fn test_format_check_json() {
        let json = format_check_json(3, true, true, "x86_64");
        assert_eq!(
            json,
            r#"{"landlock_abi":3,"seccomp":true,"no_new_privs":true,"arch":"x86_64"}"#
        );
    }
}
