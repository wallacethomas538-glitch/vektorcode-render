"""Supervisor launcher for sandboxed shell commands (F5, Hypit
auth follow-ups 4-6).

The server runs in a multithreaded process (ThreadingHTTPServer), and
``preexec_fn`` is not safe there: it runs arbitrary Python in the
forked child while the parent's other threads may hold locks, and
CPython documents it as unsafe in the presence of threads. Instead,
the parent forks and execs this launcher immediately — the only work
between fork and exec is CPython's own async-signal-safe
``_execute_child`` path — and the launcher, a fresh single-threaded
process, sets the rlimits and then supervises the real command.
Limits are inherited across exec, so the command and every process
it spawns carry the same per-process caps as before.

Containment (follow-up 6): the launcher makes itself a child
subreaper (``prctl(PR_SET_CHILD_SUBREAPER)``) BEFORE forking the
command, so any descendant that orphans itself (double-fork
daemonization, setsid escape) is re-parented to the launcher instead
of init. When the command exits — or is killed — the launcher reaps
every adopted orphan it can find (bounded teardown loop) and only
then exits itself. A process can therefore no longer outlive
``Sandbox.run()`` by daemonizing: ``run()`` waits for the launcher,
and the launcher does not exit until its adopted children are dead
(or the teardown bound is hit, which it reports). This is a
supervisor boundary, not a cgroup: cgroup v2 is writable in this dev
VM (root), but the deployment (Render free tier) runs unprivileged
without cgroup write access, so a cgroup boundary would work here
and fail there. The subreaper needs no privilege and works in both
places.

Containment (Phase 4 F2, Step 6 F-1/F-2): when the parent passes a
jail directory (``VEKTORCODE_SANDBOX_JAIL``), the launcher also
enters private mount, network, PID, IPC, and UTS namespaces, builds
a tmpfs root, bind-mounts the system binary/library directories
read-only, bind-mounts the workspace at ``/work``, and chroots into
it before forking the command. In the command child it then closes
every inherited descriptor above stderr (complete closure — see
``_close_inherited_fds``; the supervisor report pipe and the
pre-chroot ``/proc`` descriptor never reach the command), drops all
capabilities, sets ``NO_NEW_PRIVS``, and installs a seccomp
denylist before exec. Network egress is gone (no interface in the
new netns), the host filesystem is unreachable (chroot + private
namespace), and ``/proc`` is not mounted (it would expose other
processes' roots). Any failure in that sequence exits
``JAIL_FAILED_EXIT`` (or 126 in the command child) and the command
does not run. It needs CAP_SYS_ADMIN; on an unprivileged host the
parent sees the failure and refuses the run (fail closed, verified
by the runtime probe in sandbox.py — never assumed).

UID drop is OPTIONAL, not guaranteed isolation: only when the host
provisions ``VEKTORCODE_SANDBOX_UID`` (and optionally
``VEKTORCODE_SANDBOX_GID``) naming a dedicated nobody-like user
does the command child setgid/setuid to it. Unset, the command
keeps the server UID and the guaranteed boundary is the namespaces
+ chroot + capability drop + ``NO_NEW_PRIVS`` + seccomp denylist
above — never claim a UID separation that was not provisioned.

Fail-closed inspection (follow-up 7): the teardown's child
enumeration distinguishes ordinary exit races from incomplete
inspection. A process whose ``/proc`` entry cannot be read for a
reason other than its exit is never treated as absent, and an
unlistable ``/proc`` is never treated as an empty tree: both
report ``teardown_complete: false``. Only an empty,
fully-inspected enumeration ever reports complete.

Usage:
  python3 _sandbox_launcher.py <cpu_seconds> <mem_bytes> <report_fd> <cmd...>
report_fd is a file descriptor to write one JSON status line to at
exit ({"child_returncode", "teardown_complete", "orphans_killed",
"teardown_rounds"}), or -1 for no report. The parent passes the
write end of a pipe it reads after the launcher exits.

On a non-Unix platform (no ``resource`` module) the launcher simply
execs the command without limits — the same fallback the old
preexec_fn path had. On Unix, a failure to set the rlimits or the
subreaper is fatal (exit 2, command not run) — fail closed, never
run uncontained.
"""
import ctypes
import errno
import json
import os
import signal
import sys
import time

try:
    import resource
except ImportError:  # pragma: no cover - non-Unix platforms
    resource = None

_PR_SET_CHILD_SUBREAPER = 36
_PR_CAPBSET_DROP = 24
_PR_SET_NO_NEW_PRIVS = 38
_PR_CAP_AMBIENT = 47
_PR_CAP_AMBIENT_CLEAR_ALL = 4
_SYS_CAPSET = 126  # x86_64; aarch64 = 91, resolved in _drop_capabilities
# Linux generic syscall numbers (x86_64 and aarch64 agree on these).
_SYS_PIDFD_OPEN = 434
_SYS_PIDFD_SEND_SIGNAL = 424
_SYS_CLOSE_RANGE = 436
_UINT_MAX = 0xFFFFFFFF

# --- Filesystem + network jail (Phase 4 remediation, F2) ------------
# The shell child previously ran with the server's whole filesystem and
# network reachable; cwd was only a starting point. The jail below is
# an actual boundary: a private mount + network namespace, a tmpfs
# root, system directories bind-mounted read-only, the workspace
# bind-mounted at /work, and chroot into it. /proc is NOT mounted (it
# would expose other processes' roots and /proc/1/root …); the
# command therefore sees no host processes and no host paths.
#
# Honest scope: it needs CAP_SYS_ADMIN (root, or a privileged
# container). On an unprivileged host (Render's default) unshare()
# fails and the launcher exits with JAIL_FAILED_EXIT — the parent then
# refuses to run the command at all (fail closed). Guaranteed in the
# command child: mount/net/PID/IPC/UTS namespaces, chroot, complete
# inherited-fd closure, all capabilities dropped, NO_NEW_PRIVS, and
# a seccomp denylist. UID drop is NOT guaranteed: it happens only
# when the host provisions VEKTORCODE_SANDBOX_UID/_GID (a dedicated
# nobody-like user); unset, the command runs as the server's UID
# (the workspace files are owned by that UID), so "cannot read host
# files / signal host processes" comes from the namespaces + chroot
# + seccomp, not from privilege separation.
_CLONE_NEWNS = 0x00020000
_CLONE_NEWUTS = 0x04000000
_CLONE_NEWIPC = 0x08000000
_CLONE_NEWPID = 0x20000000
_CLONE_NEWNET = 0x40000000
_MS_RDONLY = 1
_MS_BIND = 4096
_MS_REC = 16384
_MS_PRIVATE = 1 << 18
_MS_REMOUNT = 32

JAIL_ENV = "VEKTORCODE_SANDBOX_JAIL"
JAIL_FAILED_EXIT = 4
_JAIL_MARKER = "sandbox jail unavailable: "

# Directories from the host image that are made visible read-only
# inside the jail (binaries + shared libraries only).
_JAIL_SYSTEM_DIRS = ("/bin", "/sbin", "/usr", "/lib", "/lib64")
_JAIL_DEVICES = ("null", "zero", "random", "urandom")


def _mount(source, target, fstype, flags, data):
    libc = _libc()
    libc.mount.restype = ctypes.c_int
    libc.mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p,
                           ctypes.c_char_p, ctypes.c_ulong,
                           ctypes.c_void_p)
    ret = libc.mount(
        source.encode() if source is not None else None,
        target.encode() if target is not None else None,
        fstype.encode() if fstype is not None else None,
        ctypes.c_ulong(flags),
        data.encode() if data is not None else None)
    return ret, ctypes.get_errno()


def _mountinfo_entries():
    """(mount_id, mountpoint, options-set) from mountinfo, or None.

    Mountpoints are as the kernel reports them: inside a chroot they
    carry the host prefix and will NOT match local paths, so callers
    must track mounts by ID, not by path string."""
    try:
        with open("/proc/self/mountinfo") as fh:
            lines = fh.readlines()
    except OSError:
        return None
    entries = []
    for line in lines:
        fields = line.split()
        # Fail closed (Step 6 F-6): a real mountinfo line always has
        # >=10 fields and a " - " separator before the fstype. Any
        # malformed line means the mount table cannot be trusted --
        # a skipped nested submount would never be remounted RO or
        # verified. Return None so every caller refuses.
        if len(fields) < 10 or "-" not in fields[6:]:
            return None
        if not fields[0].isdigit():
            return None
        mountpoint = (fields[4].replace("\\040", " ")
                      .replace("\\011", "\t")
                      .replace("\\012", "\n")
                      .replace("\\134", "\\"))
        entries.append((fields[0], mountpoint,
                        set(fields[5].split(","))))
    return entries


def _verify_readonly(target):
    """True only if mount at target and every submount under it is ro."""
    entries = _mountinfo_entries()
    if entries is None:
        return False
    prefix = target.rstrip("/") + "/"
    relevant = [(mp, opts) for _id, mp, opts in entries
                if mp == target or mp.startswith(prefix)]
    if not any(mp == target for mp, _ in relevant):
        return False
    return all("ro" in opts and "rw" not in opts
               for _mp, opts in relevant)


def _verify_readonly_ids(mount_ids):
    """True only if every mount ID exists in mountinfo and is ro."""
    entries = _mountinfo_entries()
    if entries is None or not mount_ids:
        return False
    by_id = {mid: opts for mid, _mp, opts in entries}
    return all(mid in by_id and "ro" in by_id[mid]
               and "rw" not in by_id[mid] for mid in mount_ids)


def _bind_readonly(source, target):
    """Bind-mount source at target and make it genuinely read-only.

    Linux ignores MS_RDONLY on the initial bind mount; a second
    MS_BIND|MS_REC|MS_REMOUNT|MS_RDONLY is required. Verified against
    mountinfo (recursive submounts included). Returns None on success
    or a failure string; caller fails closed."""
    before = _mountinfo_entries()
    if before is None:
        return "mountinfo unavailable for %s" % source
    before_ids = {mid for mid, _mp, _opts in before}
    ret, err = _mount(source, target, None, _MS_BIND | _MS_REC, None)
    if ret != 0:
        return "bind %s failed: errno %d" % (source, err)
    # MS_REC on a remount does NOT recursively remount submounts
    # (mount(2): MS_REC applies to recursive bind creation). The new
    # mounts created by the recursive bind (target + every nested
    # submount) are identified by mount ID diff — mountinfo paths
    # carry a host prefix inside a chroot and cannot be matched
    # against local paths. Remount EACH new mount read-only via its
    # local path (target + relative suffix), then verify by ID.
    # Any failure (or unreadable mount table) fails closed.
    after = _mountinfo_entries()
    if after is None:
        return "mountinfo unavailable for %s" % source
    added = [(mid, mp) for mid, mp, _opts in after
             if mid not in before_ids]
    if not added:
        return "bind target missing from mountinfo for %s" % source
    added.sort(key=lambda item: len(item[1]))
    root_mp = added[0][1]
    for mid, mp in added:
        rel = mp[len(root_mp):] if mp.startswith(root_mp) else ""
        local = target.rstrip("/") + rel
        ret, err = _mount(None, local, None,
                          _MS_BIND | _MS_REMOUNT | _MS_RDONLY, None)
        if ret != 0:
            return "remount ro %s (%s) failed: errno %d" % (
                source, local, err)
    if not _verify_readonly_ids([mid for mid, _mp in added]):
        return "read-only verify failed for %s" % source
    return None


def _jail(root):
    """Enter the filesystem/network jail rooted at `root`.

    Returns None on success (the process is chrooted at /work with a
    private network namespace and no route out), or a human-readable
    failure string. The caller treats any failure as fatal: the
    command is NOT run without the boundary.
    """
    if not root or not os.path.isdir(root):
        return "jail directory is missing: %r" % (root,)
    libc = _libc()
    if libc.unshare(_CLONE_NEWNS | _CLONE_NEWNET | _CLONE_NEWIPC
                    | _CLONE_NEWUTS | _CLONE_NEWPID) != 0:
        return "unshare(mount+net+ipc+uts+pid) failed: errno %d" % ctypes.get_errno()
    # Keep a handle on the host /proc for the supervisor (teardown
    # needs it) before the chroot hides /proc from everything else.
    global _PROC_DIR_FD
    try:
        _PROC_DIR_FD = os.open("/proc",
                               os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        return "cannot open /proc for the supervisor: %s" % exc
    ret, err = _mount(None, "/", None, _MS_REC | _MS_PRIVATE, None)
    if ret != 0:
        return "making mounts private failed: errno %d" % err
    ret, err = _mount("tmpfs", root, "tmpfs", 0, "size=64m,mode=0755")
    if ret != 0:
        return "tmpfs jail root failed: errno %d" % err
    for name in ("bin", "sbin", "usr", "lib", "lib64", "work",
                 "tmp", "dev"):
        try:
            os.mkdir(os.path.join(root, name))
        except FileExistsError:
            pass
    for name in _JAIL_SYSTEM_DIRS:
        if not os.path.isdir(name):
            continue
        target = os.path.join(root, name.lstrip("/"))
        os.makedirs(target, exist_ok=True)
        failure = _bind_readonly(name, target)
        if failure is not None:
            return failure
    ret, err = _mount("tmpfs", os.path.join(root, "tmp"), "tmpfs", 0,
                      "size=64m,mode=1777")
    if ret != 0:
        return "tmpfs /tmp failed: errno %d" % err
    ret, err = _mount("tmpfs", os.path.join(root, "dev"), "tmpfs", 0,
                      "size=1m,mode=0755")
    if ret != 0:
        return "tmpfs /dev failed: errno %d" % err
    for dev in _JAIL_DEVICES:
        source = "/dev/" + dev
        if not os.path.exists(source):
            continue
        target = os.path.join(root, "dev", dev)
        try:
            open(target, "a").close()
        except OSError as exc:
            return "creating %s failed: %s" % (target, exc)
        ret, err = _mount(source, target, None, _MS_BIND, None)
        if ret != 0:
            return "bind %s failed: errno %d" % (source, err)
    workspace = os.getcwd()
    ret, err = _mount(workspace, os.path.join(root, "work"), None,
                      _MS_BIND | _MS_REC, None)
    if ret != 0:
        return "bind workspace failed: errno %d" % err
    try:
        os.chroot(root)
    except OSError as exc:
        return "chroot failed: %s" % exc
    try:
        os.chdir("/work")
    except OSError as exc:
        return "chdir /work failed: %s" % exc
    return None


# Teardown bound: 30 rounds x 0.1s = 3s max. The parent's reap wait
# is 5s, so a launcher that hits this bound still exits in time for
# the parent to observe it.
_TEARDOWN_ROUNDS = 30
_TEARDOWN_DELAY_S = 0.1

# Per-file write cap applied as RLIMIT_FSIZE inside the launcher.
SANDBOX_MAX_FILE_BYTES = 64 * 1024 * 1024


class _IncompleteChildScan(Exception):
    """A _children_of scan could not inspect every process.

    Carries .found (the partial {pid: starttime} snapshot) and
    .pids (the pids whose /proc entries could not be inspected).
    Raised for inspection errors that do NOT establish that the
    process exited — e.g. PermissionError, or a malformed /
    unparseable stat (ValueError / IndexError). Only a missing
    entry (FileNotFoundError / ProcessLookupError) is skipped
    silently by _children_of: that is the ordinary case of a
    process dying between the directory listing and the stat
    read. A stat that exists but cannot be parsed is NOT proof
    the process exited — it may be alive with an unreadable
    entry. (Follow-up 8: ValueError / IndexError were previously
    treated as torn reads and skipped; a live child with a
    malformed stat was silently treated as absent.)
    """

    def __init__(self, found, pids):
        super().__init__(
            f"incomplete child scan: {len(pids)} process(es) "
            "could not be inspected")
        self.found = found
        self.pids = pids


def _libc():
    return ctypes.CDLL("libc.so.6", use_errno=True)


# Directory descriptor for /proc, opened BEFORE chroot (Phase 4 F2).
# The supervisor needs /proc to reap adopted orphans; the jailed
# command must NOT see /proc (it would expose other processes' roots).
# None until the jail is entered.
_PROC_DIR_FD = None


def _read_starttime(pid):
    """Start time (clock ticks since boot) of pid, or None when the
    process is gone or unreadable. Read from /proc/<pid>/stat: the
    fields after the comm are state, ppid, pgrp, ..., starttime is
    the 22nd field overall (index 19 after the ')')."""
    try:
        if _PROC_DIR_FD is not None:
            raw = _read_stat_at(str(pid))
        else:
            with open(f"/proc/{pid}/stat", "rb") as f:
                raw = f.read()
        rest = raw[raw.rfind(b")") + 2:].split()
        return int(rest[19])
    except (OSError, ValueError, IndexError):
        return None


def _pidfd_kill(pid, starttime, sig):
    """Signal one process by identity, not by number alone.

    Returns True when the signal was delivered, False when the
    process is already gone (or is not the process that was
    enumerated). The pidfd is opened FIRST, then the /proc
    starttime is read and compared: the fd pins the process that
    owned the pid at open time, so if the pid was reused between
    the open and the read the starttimes differ and the signal is
    refused, and if it is reused after the read the fd still refers
    to the verified process — the signal cannot land on the wrong
    one either way. Falls back to verifying the /proc starttime
    immediately before os.kill when pidfd is unavailable — that
    still leaves a microsecond check-then-kill window, documented
    at the caller. Twin of vektor_cloud/sandbox.py::_signal_pid —
    keep in sync (this launcher is standalone and cannot import it).
    """
    fd = None
    try:
        if hasattr(os, "pidfd_open"):
            fd = os.pidfd_open(pid, 0)
        elif os.uname().machine in ("x86_64", "aarch64"):
            libc = _libc()
            fd = libc.syscall(_SYS_PIDFD_OPEN, pid, 0)
            if fd is not None and fd < 0:
                err = ctypes.get_errno()
                if err == errno.ESRCH:
                    return False
                fd = None
    except (ProcessLookupError, OSError):
        return False
    if fd is not None:
        try:
            now = _read_starttime(pid)
            if now is None or now != starttime:
                return False
            ret = _libc().syscall(_SYS_PIDFD_SEND_SIGNAL, fd, sig,
                                  None, 0)
            if ret == 0:
                return True
            return ctypes.get_errno() != errno.ESRCH
        except OSError:
            return False
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
    # No pidfd: verify identity, then kill.
    now = _read_starttime(pid)
    if now is None or now != starttime:
        return False
    try:
        os.kill(pid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def _children_of(pid, proc_dir=None):
    """{pid: starttime} for processes whose parent is pid.

    Returns None when /proc cannot be listed at all — the caller
    must treat that as "unknown", never as "no children".
    Raises _IncompleteChildScan when individual entries cannot be
    inspected for a reason other than the process having exited:
    a process whose /proc entry is unreadable must never be
    treated as absent — it may still be alive. Only a missing
    entry (FileNotFoundError, ProcessLookupError) is skipped
    silently: that is the ordinary case of a process dying
    between the directory listing and the stat read. A stat that
    exists but cannot be parsed (ValueError, IndexError) is
    incomplete inspection, not an exit race. (Follow-up 7: the
    previous version caught every OSError here, so a PermissionError
    on a live daemon's /proc entry was silently skipped and the
    teardown could report complete with the daemon still alive.
    Follow-up 8: ValueError / IndexError were still skipped as
    "torn reads"; they are now incomplete inspection too.)

    Phase 4 F2: after chroot there is no /proc in the filesystem, so
    the launcher uses a directory descriptor opened before the
    chroot (``_PROC_DIR_FD``). The command never inherits it
    (O_CLOEXEC), so the jail still has no /proc.
    """
    found = {}
    dfd = _PROC_DIR_FD
    if proc_dir is None and dfd is not None:
        try:
            names = os.listdir(dfd)
        except OSError:
            return None
        read_stat = _read_stat_at
    else:
        base = proc_dir or "/proc"
        try:
            names = os.listdir(base)
        except OSError:
            return None
        def read_stat(name):
            return _read_stat_path(os.path.join(base, name, "stat"))
    inaccessible = []
    for name in names:
        if not name.isdigit():
            continue
        child = int(name)
        try:
            raw = read_stat(name)
            rest = raw[raw.rfind(b")") + 2:].split()
            if int(rest[1]) == pid:
                found[child] = int(rest[19])
        except (FileNotFoundError, ProcessLookupError):
            # Exit race: the process died between the directory
            # listing and the stat read. Only a missing entry
            # proves the process is gone.
            continue
        except (OSError, ValueError, IndexError):
            # Incomplete inspection: the entry exists but cannot
            # be read (e.g. PermissionError) or parsed (a
            # malformed / truncated stat). A live process with an
            # unreadable entry is never treated as absent.
            inaccessible.append(child)
    if inaccessible:
        raise _IncompleteChildScan(found, inaccessible)
    return found


def _read_stat_at(name):
    """Read <name>/stat through the pre-chroot /proc descriptor."""
    fd = os.open(name + "/stat", os.O_RDONLY, dir_fd=_PROC_DIR_FD)
    try:
        return os.read(fd, 4096)
    finally:
        os.close(fd)


def _read_stat_path(path):
    with open(path, "rb") as fh:
        return fh.read()


def _reap_any():
    """Reap any zombie children (adopted orphans that already died)."""
    while True:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        except OSError:
            return
        if pid == 0:
            return


def _teardown(child_pid=None):
    """Kill every adopted orphan, then wait for them to die.

    Loops because killing one orphan re-parents ITS children to us:
    each round re-enumerates. Bounded: after _TEARDOWN_ROUNDS the
    launcher gives up and reports teardown_complete False — it must
    still exit (the parent cannot wait forever), and the parent
    treats an incomplete teardown as a failed containment.
    When /proc cannot be inspected at all (children is None), the
    known command child is still killed by pid and the teardown is
    reported incomplete — "unknown" is never reported as clean.
    When a scan is incomplete (_IncompleteChildScan), the visible
    children are still killed (best effort) and the teardown is
    reported incomplete — an unreadable process is never treated
    as absent. Only an empty, fully-inspected enumeration ever
    reports complete. (Follow-up 7: the previous final check was
    `if not _children_of(...)`, which treated None — /proc
    unlistable — as success. That is fixed here: None and
    incomplete scans both return False.)
    Returns (complete, orphans_killed, rounds).
    """
    killed = 0
    for round_no in range(1, _TEARDOWN_ROUNDS + 1):
        try:
            children = _children_of(os.getpid())
        except _IncompleteChildScan as exc:
            for pid, starttime in sorted(exc.found.items()):
                if _pidfd_kill(pid, starttime, signal.SIGKILL):
                    killed += 1
            _reap_any()
            return False, killed, round_no
        if children is None:
            if child_pid is not None:
                starttime = _read_starttime(child_pid)
                if starttime is not None:
                    _pidfd_kill(child_pid, starttime, signal.SIGKILL)
            _reap_any()
            return False, killed, round_no
        if not children:
            _reap_any()
            return True, killed, round_no
        for pid, starttime in sorted(children.items()):
            if _pidfd_kill(pid, starttime, signal.SIGKILL):
                killed += 1
        _reap_any()
        time.sleep(_TEARDOWN_DELAY_S)
    # One last look: anything still here survived the bound.
    # None (unlistable /proc) or an incomplete scan is NOT success:
    # only an empty, fully-inspected enumeration completes.
    try:
        children = _children_of(os.getpid())
    except _IncompleteChildScan:
        _reap_any()
        return False, killed, _TEARDOWN_ROUNDS
    if children is None:
        _reap_any()
        return False, killed, _TEARDOWN_ROUNDS
    if not children:
        _reap_any()
        return True, killed, _TEARDOWN_ROUNDS
    _reap_any()
    return False, killed, _TEARDOWN_ROUNDS


# Set by the SIGTERM/SIGINT handler: the parent (run()) asks the
# supervisor to terminate the command from inside, which is the
# kill channel that does not depend on /proc — the supervisor knows
# the command child's pid exactly.
_terminate_requested = False


def _request_terminate(signum, frame):
    global _terminate_requested
    _terminate_requested = True


def _read_cap_last_cap():
    """Read+validate cap_last_cap BEFORE chroot (/proc absent in jail)."""
    try:
        with open("/proc/sys/kernel/cap_last_cap") as fh:
            last_cap = int(fh.read().strip())
    except (OSError, ValueError):
        return None
    return last_cap if 0 <= last_cap <= 255 else None


def _drop_capabilities(last_cap):
    """Clear all capability sets in command child (Big Chat P1 F2).

    last_cap obtained pre-chroot and passed in; post-chroot /proc is
    not mounted. Every defined cap range(last_cap+1) must drop;
    any failure returns False, caller fails closed, never exec.
    """
    if not isinstance(last_cap, int) or not 0 <= last_cap <= 255:
        return False
    libc = _libc()
    if libc.prctl(_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0:
        return False
    for cap in range(last_cap + 1):
        ctypes.set_errno(0)
        if libc.prctl(_PR_CAPBSET_DROP, cap, 0, 0, 0) != 0:
            return False
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return False
    machine = os.uname().machine
    capset = 91 if machine == "aarch64" else 126
    class _Hdr(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
    class _Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32),
                    ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]
    hdr = _Hdr(0x20080522, 0)  # _LINUX_CAPABILITY_VERSION_3
    data = (_Data * 2)()
    return libc.syscall(capset, ctypes.byref(hdr), ctypes.byref(data)) == 0


# --- Seccomp denylist (Step 6 F-1/F-20) ------------------------------
# The PID namespace stops the command signalling host processes;
# seccomp additionally removes the dangerous syscall surface
# (kill/ptrace/keyctl/bpf/io_uring/mount/module/time) inside the
# jail. Denylist, not allowlist: a general shell needs a wide
# syscall set. Applied in the command child after cap drop, before
# exec; any failure is fatal (fail closed). Architecture is
# validated inside the filter; unknown arch = no filter = refuse.
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
_DENIED_SYSCALLS = {
    # kill tkill tgkill ptrace process_vm_{readv,writev} keyctl
    # add_key request_key bpf io_uring_{setup,enter,register} mount
    # umount2 pivot_root chroot unshare setns reboot kexec_load
    # kexec_file_load {f,}init_module delete_module acct swapon
    # swapoff quotactl settimeofday clock_settime adjtimex
    # perf_event_open userfaultfd {open,name}_by_handle_at clone3
    # move_mount open_tree fsopen fsmount fspick
    "x86_64": (62, 200, 234, 101, 310, 311, 250, 248, 249, 321,
               425, 426, 427, 165, 166, 155, 161, 272, 308, 169,
               246, 320, 313, 175, 176, 163, 167, 168, 179, 164,
               227, 159, 298, 323, 304, 303, 435, 429, 428, 430,
               431, 432),
    "aarch64": (129, 130, 131, 117, 270, 271, 219, 217, 218, 280,
                425, 426, 427, 40, 39, 41, 51, 97, 268, 142,
                104, 294, 273, 105, 106, 89, 224, 225, 60, 170,
                112, 171, 241, 282, 265, 264, 435, 429, 428,
                430, 431, 432),
}


def _install_seccomp():
    """Install the denylist filter. True on success, False refuse."""
    machine = os.uname().machine
    arch = _AUDIT_ARCH.get(machine)
    denied = _DENIED_SYSCALLS.get(machine)
    if arch is None or not denied:
        return False
    # BPF: load arch (offset 4), mismatch -> EPERM; load nr (0);
    # each denied nr -> EPERM; else ALLOW. seccomp_data layout:
    # nr@0, arch@4. Opcodes: LD_W_ABS=0x20, JEQ_K=0x15, RET_K=0x06.
    class _Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                    ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]

    class _Prog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort),
                    ("filter", ctypes.POINTER(_Filter))]

    insns = [_Filter(0x20, 0, 0, 4),
             _Filter(0x15, 1, 0, arch),
             _Filter(0x06, 0, 0, _SECCOMP_RET_ERRNO | errno.EPERM),
             _Filter(0x20, 0, 0, 0)]
    for nr in denied:
        insns.append(_Filter(0x15, 0, 1, nr))
        insns.append(_Filter(0x06, 0, 0,
                             _SECCOMP_RET_ERRNO | errno.EPERM))
    insns.append(_Filter(0x06, 0, 0, _SECCOMP_RET_ALLOW))
    arr = (_Filter * len(insns))(*insns)
    prog = _Prog(len(insns), arr)
    libc = _libc()
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return False
    return libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER,
                      ctypes.byref(prog), 0, 0) == 0


# Upper bound for the fallback fd sweep, captured by main() BEFORE
# RLIMIT_NOFILE is lowered and BEFORE the jail hides /proc (inside
# the jail neither the original limit nor /proc/sys/fs/nr_open is
# reachable, and a bound read after lowering NOFILE to 256 would
# miss an inherited descriptor numbered above it). None until
# captured; _fd_close_bound() then computes it on the spot.
_FD_CLOSE_BOUND = None


def _compute_fd_close_bound():
    """A bound B such that every open fd is < B, or None.

    /proc/sys/fs/nr_open is authoritative: the kernel never assigns
    a descriptor >= nr_open, however the rlimits were moved since
    the descriptor was opened. RLIMIT_NOFILE (hard, then soft) and
    SC_OPEN_MAX are weaker candidates — valid only if captured
    before any lowering — so the maximum finite candidate wins.
    None means no finite bound could be established."""
    candidates = []
    try:
        with open("/proc/sys/fs/nr_open") as fh:
            nr_open = int(fh.read().strip())
        if nr_open > 3:
            candidates.append(nr_open)
    except (OSError, ValueError):
        pass
    if resource is not None and hasattr(resource, "RLIMIT_NOFILE"):
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            for value in (hard, soft):
                if value != resource.RLIM_INFINITY and value > 3:
                    candidates.append(int(value))
        except (OSError, ValueError):
            pass
    try:
        open_max = os.sysconf("SC_OPEN_MAX")
        if isinstance(open_max, int) and open_max > 3:
            candidates.append(open_max)
    except (OSError, ValueError, AttributeError):
        pass
    return max(candidates) if candidates else None


def _fd_close_bound():
    if _FD_CLOSE_BOUND is not None:
        return _FD_CLOSE_BOUND
    return _compute_fd_close_bound()


def _try_close_range(first, last):
    """close_range(first, last, 0); True only on kernel success.

    Prefers the glibc wrapper (glibc >= 2.34), falls back to the raw
    syscall (kernel >= 5.9). Any failure returns False so the caller
    tries the next complete mechanism — never a partial claim."""
    if first > last:
        return True
    try:
        libc = _libc()
    except OSError:
        return False
    ctypes.set_errno(0)
    close_range = getattr(libc, "close_range", None)
    if close_range is not None:
        close_range.restype = ctypes.c_int
        close_range.argtypes = (ctypes.c_uint, ctypes.c_uint,
                                ctypes.c_int)
        return close_range(first, last, 0) == 0
    return libc.syscall(_SYS_CLOSE_RANGE, ctypes.c_uint(first),
                        ctypes.c_uint(last), ctypes.c_uint(0)) == 0


def _close_segments(keep):
    """[first, last] ranges covering every fd not in keep.

    The final segment ends at UINT_MAX: close_range caps it at the
    kernel's nr_open, so no descriptor number escapes it."""
    segments = []
    start = 0
    for fd in sorted(set(keep)):
        if fd > start:
            segments.append((start, fd - 1))
        start = max(start, fd + 1)
    segments.append((start, _UINT_MAX))
    return segments


def _close_inherited_fds(keep=(0, 1, 2)):
    """Close EVERY fd not in keep in the command child (F-2).

    The supervisor report pipe and the pre-chroot /proc descriptor
    must never reach the command: a brute-forced report fd lets a
    hostile command forge teardown evidence. Closure must therefore
    be complete for descriptor numbers of any size — the previous
    fallback (range(3, 1024) when /proc/self/fd was unavailable,
    which is exactly the in-jail case) left a descriptor numbered
    above 1023 open.

    Mechanisms, in order, each complete on its own:
    1. close_range(3, UINT_MAX, 0) (segmented around keep) — the
       kernel closes every descriptor in range, any number.
    2. /proc/self/fd enumeration, when /proc is reachable (outside
       the jail) — closes exactly the descriptors that exist.
    3. Bounded sweep os.closerange up to _fd_close_bound() — the
       bound captured before NOFILE was lowered / /proc hidden, so
       it covers descriptors opened under a higher earlier limit.
    Returns True only when one complete mechanism succeeded. False
    means closure cannot be guaranteed and the caller must refuse
    to exec (fail closed)."""
    keep = tuple(keep)
    if all(_try_close_range(first, last)
           for first, last in _close_segments(keep)):
        return True
    # close_range unavailable/failed: any segment it did close is
    # harmless; the fallbacks below re-close from scratch.
    try:
        names = os.listdir("/proc/self/fd")
        fds = [int(n) for n in names if n.isdigit()]
    except OSError:
        fds = None
    if fds is not None:
        for fd in fds:
            if fd in keep:
                continue
            try:
                os.close(fd)
            except OSError:
                pass
        return True
    bound = _fd_close_bound()
    if bound is None or bound <= 3:
        return False
    for first, last in _close_segments(keep):
        if first >= bound:
            continue
        os.closerange(first, min(last + 1, bound))
    return True


def main(argv):
    cpu_seconds = int(argv[1])
    mem_bytes = int(argv[2])
    report_fd = int(argv[3])
    cmd = argv[4:]
    # The jail directory is passed by the parent; pop it so the command
    # itself never inherits the variable.
    jail_root = os.environ.pop(JAIL_ENV, None)
    if resource is None:  # pragma: no cover - non-Unix platforms
        if jail_root:
            sys.stderr.write(_JAIL_MARKER + "resource limits unavailable\n")
            return JAIL_FAILED_EXIT
        os.execvp(cmd[0], cmd)
    # Capture the fallback fd-sweep bound NOW, before RLIMIT_NOFILE
    # is lowered below and before the jail hides /proc (F-2): a
    # bound read later could sit below an inherited descriptor.
    global _FD_CLOSE_BOUND
    _FD_CLOSE_BOUND = _compute_fd_close_bound()
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
    # Bound file writes and disable core dumps: a command cannot fill
    # the disk with a single file (RLIMIT_FSIZE) and cannot dump memory
    # to a core file. Both are per-process and inherited.
    # Fail closed on every limit (F-8/F-19): a limit that cannot be
    # set means the command does not run. NPROC bounds fork bombs
    # per real UID; NOFILE bounds fd exhaustion. The aggregate
    # process-count watchdog in sandbox.py is the second layer.
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE,
                           (SANDBOX_MAX_FILE_BYTES, SANDBOX_MAX_FILE_BYTES))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if hasattr(resource, "RLIMIT_NOFILE"):
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        if hasattr(resource, "RLIMIT_NPROC"):
            _soft, _hard = resource.getrlimit(resource.RLIMIT_NPROC)
            _cap = 512 if _hard == resource.RLIM_INFINITY else min(512, _hard)
            resource.setrlimit(resource.RLIMIT_NPROC, (_cap, _cap))
    except (ValueError, OSError):
        sys.stderr.write(
            "sandbox supervisor unavailable: cannot set resource "
            "limits; command not run\n")
        return 2
    try:
        ret = _libc().prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    except (AttributeError, OSError):
        ret = -1
    if ret != 0:
        sys.stderr.write(
            "sandbox supervisor unavailable: cannot set child "
            "subreaper; command not run\n")
        return 2
    last_cap = _read_cap_last_cap() if jail_root else None
    if jail_root and last_cap is None:
        sys.stderr.write(_JAIL_MARKER + "cap_last_cap unavailable\n")
        return JAIL_FAILED_EXIT
    if jail_root:
        # Fail closed: a jail that cannot be established means the
        # command does not run at all.
        failure = _jail(jail_root)
        if failure is not None:
            sys.stderr.write(_JAIL_MARKER + failure + "\n")
            return JAIL_FAILED_EXIT
    signal.signal(signal.SIGTERM, _request_terminate)
    signal.signal(signal.SIGINT, _request_terminate)
    child = os.fork()
    if child == 0:
        # Command child: own session/group (so the parent can kill
        # its group without touching the supervisor), then exec.
        # The rlimits are inherited across the fork and the exec.
        try:
            os.setsid()
        except OSError:
            pass
        # F-2: the report pipe and the pre-chroot /proc descriptor
        # are closed by number first (known exactly, whatever their
        # numbers), then every other inherited descriptor is swept.
        # If complete closure cannot be guaranteed, refuse to exec:
        # a command holding the report fd could forge teardown
        # evidence, so this fails closed like cap/seccomp below.
        for _known_fd in (report_fd, _PROC_DIR_FD):
            if _known_fd is not None and _known_fd > 2:
                try:
                    os.close(_known_fd)
                except OSError:
                    pass
        if not _close_inherited_fds():
            os._exit(126)  # fail closed: fd closure not guaranteed
        if jail_root:
            # Optional dedicated-UID drop (F-1): VEKTORCODE_SANDBOX_UID
            # / _GID name a nobody-like user on a privileged host.
            # Unset = keep server UID; PID namespace + seccomp are
            # the boundary then (documented, not faked).
            _uid = os.environ.pop("VEKTORCODE_SANDBOX_UID", "")
            _gid = os.environ.pop("VEKTORCODE_SANDBOX_GID", "")
            if _uid:
                try:
                    os.setgroups([])
                    if _gid:
                        os.setgid(int(_gid))
                    os.setuid(int(_uid))
                except (OSError, ValueError):
                    os._exit(126)
            if not _drop_capabilities(last_cap):
                os._exit(126)  # fail closed: never exec with mount caps
            if not _install_seccomp():
                os._exit(126)  # fail closed: no seccomp, no exec
        try:
            os.execvp(cmd[0], cmd)
        except OSError:
            os._exit(127)
    # Supervisor: wait for the command child, reaping adopted
    # orphans' zombies as we go, then tear down the orphans. When
    # the parent asks us to terminate (SIGTERM, the kill channel
    # that needs no /proc), kill the command child and its group
    # from inside — we know the child's pid exactly — and then tear
    # down as usual.
    status = None
    while True:
        if _terminate_requested:
            try:
                os.killpg(child, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                os.kill(child, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            pid, st = os.waitpid(child, os.WNOHANG)
        except ChildProcessError:
            status = 0
            break
        if pid == child:
            status = st
            break
        _reap_any()
        time.sleep(0.02)
    child_exitcode = os.waitstatus_to_exitcode(status)
    complete, killed, rounds = _teardown(child)
    if report_fd >= 0:
        report = {"child_returncode": child_exitcode,
                  "teardown_complete": complete,
                  "orphans_killed": killed,
                  "teardown_rounds": rounds}
        try:
            os.write(report_fd,
                     (json.dumps(report) + "\n").encode("utf-8"))
        except OSError:
            pass
        try:
            os.close(report_fd)
        except OSError:
            pass
    if child_exitcode < 0:
        # Die by the same signal the command died by, so the parent
        # sees the same negative returncode it saw before the
        # supervisor existed.
        sig = -child_exitcode
        try:
            signal.signal(sig, signal.SIG_DFL)
            os.kill(os.getpid(), sig)
        except (OSError, ValueError):
            pass
        os._exit(128 + sig)
    return child_exitcode


if __name__ == "__main__":
    sys.exit(main(sys.argv))
