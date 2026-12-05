use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

fn shim_bin() -> &'static str {
    env!("CARGO_BIN_EXE_locksh-shim")
}

fn check_landlock_abi() -> i32 {
    let out = Command::new(shim_bin())
        .arg("--check")
        .output()
        .expect("failed to execute locksh-shim --check");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    // Parse `"landlock_abi":N` without external JSON crate.
    let prefix = "\"landlock_abi\":";
    let start = stdout
        .find(prefix)
        .expect("missing landlock_abi in --check JSON")
        + prefix.len();
    let rest = &stdout[start..];
    let end = rest.find(',').expect("malformed JSON");
    rest[..end].trim().parse::<i32>().expect("invalid abi int")
}

#[test]
fn test_check_outputs_valid_json() {
    let out = Command::new(shim_bin())
        .arg("--check")
        .output()
        .expect("failed to run locksh-shim --check");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("non-utf8 stdout");
    let trimmed = stdout.trim();

    assert!(trimmed.starts_with('{') && trimmed.ends_with('}'), "got: {}", trimmed);
    assert!(trimmed.contains("\"landlock_abi\":"));
    assert!(trimmed.contains("\"seccomp\":true"));
    assert!(trimmed.contains("\"no_new_privs\":true"));
    assert!(trimmed.contains(&format!("\"arch\":\"{}\"", env::consts::ARCH)));

    // Also validate strictly via Python's json.loads.
    let py = Command::new("python3")
        .args([
            "-c",
            "import json, sys; d = json.loads(sys.argv[1]); \
             assert isinstance(d['landlock_abi'], int) and d['landlock_abi'] >= 0; \
             assert d['seccomp'] is True; \
             assert d['no_new_privs'] is True; \
             assert d['arch'] in ('x86_64', 'aarch64')",
            trimmed,
        ])
        .output()
        .expect("failed to run python3 JSON check");
    assert!(
        py.status.success(),
        "python3 JSON validation failed: {}",
        String::from_utf8_lossy(&py.stderr)
    );
}

#[test]
fn test_seccomp_echo_hello() {
    let out = Command::new(shim_bin())
        .args(["--seccomp", "--", "/bin/echo", "hello"])
        .output()
        .expect("failed to run locksh-shim --seccomp");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello\n");
}

#[test]
fn test_drop_caps_and_seccomp_proc_status() {
    let out = Command::new(shim_bin())
        .args(["--drop-caps", "--seccomp", "--", "/bin/cat", "/proc/self/status"])
        .output()
        .expect("failed to run locksh-shim --drop-caps --seccomp");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = String::from_utf8_lossy(&out.stdout);
    assert!(status.contains("NoNewPrivs:\t1\n"), "status:\n{}", status);
    assert!(status.contains("Seccomp:\t2\n"), "status:\n{}", status);
    assert!(
        status.contains("CapEff:\t0000000000000000\n"),
        "status:\n{}",
        status
    );
    assert!(
        status.contains("CapPrm:\t0000000000000000\n"),
        "status:\n{}",
        status
    );
    assert!(
        status.contains("CapInh:\t0000000000000000\n"),
        "status:\n{}",
        status
    );
    assert!(
        status.contains("CapAmb:\t0000000000000000\n"),
        "status:\n{}",
        status
    );
}

#[test]
fn test_seccomp_deny_net_blocks_af_inet_and_inet6_but_allows_af_unix() {
    // AF_INET must fail with PermissionError (EPERM).
    let inet = Command::new(shim_bin())
        .args([
            "--seccomp",
            "--deny-net",
            "--",
            "python3",
            "-c",
            "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
        ])
        .output()
        .expect("failed to run python3 AF_INET test");
    assert!(
        !inet.status.success(),
        "AF_INET socket unexpectedly succeeded!"
    );
    let inet_err = String::from_utf8_lossy(&inet.stderr);
    assert!(
        inet_err.contains("PermissionError"),
        "expected PermissionError for AF_INET, got stderr:\n{}",
        inet_err
    );

    // AF_INET6 must also fail with PermissionError (EPERM).
    let inet6 = Command::new(shim_bin())
        .args([
            "--seccomp",
            "--deny-net",
            "--",
            "python3",
            "-c",
            "import socket; socket.socket(socket.AF_INET6, socket.SOCK_STREAM)",
        ])
        .output()
        .expect("failed to run python3 AF_INET6 test");
    assert!(
        !inet6.status.success(),
        "AF_INET6 socket unexpectedly succeeded!"
    );
    let inet6_err = String::from_utf8_lossy(&inet6.stderr);
    assert!(
        inet6_err.contains("PermissionError"),
        "expected PermissionError for AF_INET6, got stderr:\n{}",
        inet6_err
    );

    // AF_UNIX must SUCCEED so lockctl can communicate with the host broker.
    let unix = Command::new(shim_bin())
        .args([
            "--seccomp",
            "--deny-net",
            "--",
            "python3",
            "-c",
            "import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.close(); print('unix_ok')",
        ])
        .output()
        .expect("failed to run python3 AF_UNIX test");
    assert!(
        unix.status.success(),
        "AF_UNIX socket failed under --deny-net! stderr:\n{}",
        String::from_utf8_lossy(&unix.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&unix.stdout).trim(), "unix_ok");
}

#[test]
fn test_seccomp_blocks_ptrace_with_eperm() {
    let out = Command::new(shim_bin())
        .args([
            "--seccomp",
            "--",
            "python3",
            "-c",
            "import ctypes; libc = ctypes.CDLL('libc.so.6', use_errno=True); \
             rc = libc.ptrace(0, 0, 0, 0); err = ctypes.get_errno(); \
             assert rc == -1 and err == 1, f'rc={rc}, err={err}'; \
             print('ptrace_blocked')",
        ])
        .output()
        .expect("failed to run ptrace test");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ptrace_blocked");
}

#[test]
fn test_seccomp_blocks_io_uring_and_unshare_with_eperm() {
    let unshare_nr: u32 = if cfg!(target_arch = "x86_64") {
        272
    } else {
        97
    };
    let script = format!(
        "import ctypes; libc = ctypes.CDLL('libc.so.6', use_errno=True); \
         rc1 = libc.syscall(425, 8, 0); err1 = ctypes.get_errno(); \
         assert rc1 == -1 and err1 == 1, f'io_uring_setup rc={{rc1}}, err={{err1}}'; \
         rc2 = libc.syscall({}, 0x10000000); err2 = ctypes.get_errno(); \
         assert rc2 == -1 and err2 == 1, f'unshare rc={{rc2}}, err={{err2}}'; \
         print('blocked_ok')",
        unshare_nr
    );

    let out = Command::new(shim_bin())
        .args(["--seccomp", "--", "python3", "-c", &script])
        .output()
        .expect("failed to run io_uring/unshare test");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "blocked_ok");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn test_seccomp_kills_x32_abi_syscall() {
    use std::os::unix::process::ExitStatusExt;

    // 0x4000_0000 | SYS_SOCKET (41) attempts x32 ABI seccomp bypass.
    // The filter must reject it with SECCOMP_RET_KILL_PROCESS (SIGSYS = 31).
    let out = Command::new(shim_bin())
        .args([
            "--seccomp",
            "--deny-net",
            "--",
            "python3",
            "-c",
            "import ctypes; libc = ctypes.CDLL('libc.so.6', use_errno=True); \
             libc.syscall(0x40000000 | 41, 2, 1, 0)",
        ])
        .output()
        .expect("failed to run x32 ABI test");

    assert!(
        !out.status.success(),
        "x32 ABI syscall unexpectedly succeeded!"
    );
    assert_eq!(
        out.status.signal(),
        Some(31),
        "expected SIGSYS (31) from SECCOMP_RET_KILL_PROCESS, got status={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_seccomp_deny_net_blocks_netlink_and_packet_allows_unix() {
    let py_script = concat!(
        "import errno, socket\n",
        "for fam, stype, name in [\n",
        "    (socket.AF_NETLINK, socket.SOCK_RAW, 'AF_NETLINK'),\n",
        "    (socket.AF_PACKET, socket.SOCK_RAW, 'AF_PACKET'),\n",
        "    (socket.AF_INET, socket.SOCK_STREAM, 'AF_INET'),\n",
        "    (socket.AF_INET6, socket.SOCK_STREAM, 'AF_INET6'),\n",
        "]:\n",
        "    try:\n",
        "        socket.socket(fam, stype)\n",
        "        raise AssertionError(f'{name} unexpectedly succeeded')\n",
        "    except PermissionError as e:\n",
        "        assert e.errno == errno.EPERM, f'{name} errno={e.errno}'\n",
        "try:\n",
        "    socket.socketpair(socket.AF_INET, socket.SOCK_STREAM)\n",
        "    raise AssertionError('socketpair AF_INET unexpectedly succeeded')\n",
        "except PermissionError as e:\n",
        "    assert e.errno == errno.EPERM, f'socketpair AF_INET errno={e.errno}'\n",
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
        "s.close()\n",
        "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)\n",
        "a.close(); b.close()\n",
        "print('allowlist_ok')\n",
    );

    let out = Command::new(shim_bin())
        .args(["--seccomp", "--deny-net", "--", "python3", "-c", py_script])
        .output()
        .expect("failed to run strict deny-net allowlist test");

    assert!(
        out.status.success(),
        "strict deny-net allowlist test failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "allowlist_ok");
}

#[test]
fn test_landlock_ro_if_exists_skips_missing_paths() {
    let abi = check_landlock_abi();
    if abi == 0 {
        return;
    }

    let out = Command::new(shim_bin())
        .args([
            "--strict-landlock",
            "--ro-if-exists",
            "/nonexistent-locksh-optional-dir-12345",
            "--ro-if-exists",
            "/bin",
            "--ro-if-exists",
            "/usr",
            "--ro-if-exists",
            "/lib",
            "--ro-if-exists",
            "/lib64",
            "--ro-if-exists",
            "/etc",
            "--",
            "/bin/echo",
            "optional_ok",
        ])
        .output()
        .expect("failed to run --ro-if-exists test");

    assert!(
        out.status.success(),
        "--ro-if-exists failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "optional_ok");

    // Strict --ro must fail on a missing path.
    let strict_missing = Command::new(shim_bin())
        .args([
            "--strict-landlock",
            "--ro",
            "/nonexistent-locksh-strict-dir-12345",
            "--",
            "/bin/echo",
            "nope",
        ])
        .output()
        .expect("failed to run strict --ro missing test");
    assert!(
        !strict_missing.status.success(),
        "expected strict --ro to fail on nonexistent path"
    );
}

#[test]
fn test_landlock_enforcement_or_graceful_fallback() {
    let abi = check_landlock_abi();
    if abi == 0 {
        // Kernel lacks Landlock: default --landlock warns and still executes.
        let out = Command::new(shim_bin())
            .args(["--landlock", "--", "/bin/echo", "fallback_ok"])
            .output()
            .expect("failed to run --landlock fallback test");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "fallback_ok");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("warning: Landlock LSM unavailable"),
            "expected warning on stderr, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // --strict-landlock must fail when ABI is 0.
        let strict = Command::new(shim_bin())
            .args(["--strict-landlock", "--", "/bin/echo", "nope"])
            .output()
            .expect("failed to run --strict-landlock test");
        assert!(!strict.status.success());
    } else {
        // Kernel supports Landlock: verify real path allowlisting and denial.
        let base = env::temp_dir().join(format!("locksh-shim-ll-{}", std::process::id()));
        let allowed_dir = base.join("allowed");
        let denied_dir = base.join("denied");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&allowed_dir).unwrap();
        fs::create_dir_all(&denied_dir).unwrap();
        let secret = denied_dir.join("secret.txt");
        fs::write(&secret, "top-secret").unwrap();

        let mut args: Vec<String> = vec!["--strict-landlock".into()];
        for sys_ro in ["/bin", "/usr", "/lib", "/lib64", "/etc"] {
            if Path::new(sys_ro).exists() {
                args.push("--ro".into());
                args.push(sys_ro.into());
            }
        }
        args.push("--rw".into());
        args.push(allowed_dir.to_string_lossy().into_owned());
        args.push("--".into());
        args.push("/bin/sh".into());
        args.push("-c".into());
        args.push(format!(
            "echo ok > {}/out.txt && cat {}/out.txt",
            allowed_dir.display(),
            allowed_dir.display()
        ));

        let ok_run = Command::new(shim_bin()).args(&args).output().unwrap();
        assert!(
            ok_run.status.success(),
            "allowed Landlock write failed: {}",
            String::from_utf8_lossy(&ok_run.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok_run.stdout).trim(), "ok");

        // Now try reading the secret outside allowed_dir — must fail!
        let mut deny_args = args[..args.len() - 3].to_vec();
        deny_args.push("/bin/cat".into());
        deny_args.push(secret.to_string_lossy().into_owned());

        let deny_run = Command::new(shim_bin()).args(&deny_args).output().unwrap();
        assert!(
            !deny_run.status.success(),
            "Landlock unexpectedly allowed reading denied file!"
        );

        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn test_rlimit_max_fsize_blocks_oversized_dd() {
    let target = env::temp_dir().join(format!("rlim_test_{}", std::process::id()));
    let _ = fs::remove_file(&target);

    let cmd = format!(
        "dd if=/dev/zero of={} bs=1M count=2",
        target.to_string_lossy()
    );
    let out = Command::new(shim_bin())
        .args(["--max-fsize-mb", "1", "--", "/bin/sh", "-c", &cmd])
        .output()
        .expect("failed to run locksh-shim --max-fsize-mb");

    let file_len = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
    let _ = fs::remove_file(&target);

    assert!(
        !out.status.success(),
        "expected dd writing 2 MiB under --max-fsize-mb 1 to fail! stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        file_len <= 1024 * 1024,
        "expected output file size <= 1 MiB, got {} bytes",
        file_len
    );
}

#[test]
fn test_rlimit_max_nofile_enforced_and_clamped() {
    let out = Command::new(shim_bin())
        .args(["--max-nofile", "64", "--", "/bin/echo", "rlim_ok"])
        .output()
        .expect("failed to run locksh-shim --max-nofile 64");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "rlim_ok\n");

    // Verify child actually inherits (64, 64) for RLIMIT_NOFILE.
    let py = Command::new(shim_bin())
        .args([
            "--max-nofile",
            "64",
            "--",
            "python3",
            "-c",
            "import resource; s, h = resource.getrlimit(resource.RLIMIT_NOFILE); \
             assert (s, h) == (64, 64), f'got {(s, h)}'; print('nofile_64_ok')",
        ])
        .output()
        .expect("failed to run python3 RLIMIT_NOFILE verification");
    assert!(
        py.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&py.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&py.stdout).trim(), "nofile_64_ok");

    // Requesting a limit above current hard limit must clamp cleanly without EPERM.
    let clamped = Command::new(shim_bin())
        .args(["--max-nofile", "999999999", "--", "/bin/echo", "clamp_ok"])
        .output()
        .expect("failed to run locksh-shim clamp test");
    assert!(
        clamped.status.success(),
        "clamping above hard limit failed: {}",
        String::from_utf8_lossy(&clamped.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&clamped.stdout), "clamp_ok\n");
}

#[test]
fn test_seccomp_blocks_pidfd_tiocsti_clone_newuser_and_vsock_by_default() {
    let clone_nr: u32 = if cfg!(target_arch = "x86_64") { 56 } else { 220 };
    let ioctl_nr: u32 = if cfg!(target_arch = "x86_64") { 16 } else { 29 };
    let script = format!(
        "import ctypes, errno, socket\n\
         libc = ctypes.CDLL('libc.so.6', use_errno=True)\n\
         # 1. AF_VSOCK (40) must fail with EPERM under --deny-net without --allow-vsock\n\
         rc = libc.socket(40, 1, 0); err = ctypes.get_errno()\n\
         assert rc == -1 and err == errno.EPERM, f'AF_VSOCK rc={{rc}}, err={{err}}'\n\
         # 2. pidfd_open (434) and pidfd_getfd (438) must fail with EPERM\n\
         rc = libc.syscall(434, 1, 0); err = ctypes.get_errno()\n\
         assert rc == -1 and err == errno.EPERM, f'pidfd_open rc={{rc}}, err={{err}}'\n\
         rc = libc.syscall(438, 0, 0, 0); err = ctypes.get_errno()\n\
         assert rc == -1 and err == errno.EPERM, f'pidfd_getfd rc={{rc}}, err={{err}}'\n\
         # 3. clone(CLONE_NEWUSER) must fail with EPERM\n\
         rc = libc.syscall({clone_nr}, 0x10000000, 0, 0, 0, 0); err = ctypes.get_errno()\n\
         assert rc == -1 and err == errno.EPERM, f'clone(CLONE_NEWUSER) rc={{rc}}, err={{err}}'\n\
         # 4. ioctl(TIOCSTI=0x5412) and ioctl(TIOCLINUX=0x541C) must fail with EPERM\n\
         rc = libc.syscall({ioctl_nr}, 0, 0x5412, 0); err = ctypes.get_errno()\n\
         assert rc == -1 and err == errno.EPERM, f'ioctl(TIOCSTI) rc={{rc}}, err={{err}}'\n\
         rc = libc.syscall({ioctl_nr}, 0, 0x541C, 0); err = ctypes.get_errno()\n\
         assert rc == -1 and err == errno.EPERM, f'ioctl(TIOCLINUX) rc={{rc}}, err={{err}}'\n\
         print('hardened_seccomp_ok')\n",
        clone_nr = clone_nr,
        ioctl_nr = ioctl_nr,
    );
    let out = Command::new(shim_bin())
        .args(["--seccomp", "--deny-net", "--", "python3", "-c", &script])
        .output()
        .expect("failed to run hardened seccomp live test");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "hardened_seccomp_ok"
    );
}

#[test]
fn test_cli_missing_command_exits_with_code_2() {
    let out = Command::new(shim_bin())
        .args(["--seccomp"])
        .output()
        .expect("failed to run locksh-shim");
    assert_eq!(out.status.code(), Some(2));
}
