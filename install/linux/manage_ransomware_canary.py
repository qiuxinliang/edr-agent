#!/usr/bin/env python3
"""Manage one exact-path Linux ransomware canary for an existing auditd Agent."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

UNIT = "edr-agent.service"
DROPIN = Path("/etc/systemd/system") / (UNIT + ".d") / "61-edr-managed-canary.conf"
TMP_RULE = Path("/etc/tmpfiles.d/edr-agent-managed-ransomware-canary.conf")
KEY = "EDR_RANSOM_CANARY_PATH"
KEYS = {KEY, KEY + "_FILE", "EDR_RANSOM_CANARY_TOKENS", "EDR_RANSOM_CANARY_TOKENS_FILE"}
NAME = r"edr-canary-[0-9a-f]{24}\.txt"
HEADER = "# Managed by edr-agent manage_ransomware_canary.py\n"


def safe_scope(value):
    path = Path(value)
    if (not re.fullmatch(r"/[A-Za-z0-9_./-]+", value) or str(path) != value
            or path == Path("/") or path.resolve() != path or not path.is_dir()):
        raise ValueError("choose an existing canonical, non-root directory without symlinks or whitespace")
    return path


def write_watch(rules, scope):
    for line in rules.splitlines():
        parts = line.split()
        if (len(parts) >= 4 and parts[:2] == ["-w", str(scope)]
                and "-p" in parts[:-1] and "w" in parts[parts.index("-p") + 1]):
            return True
    return False


def exec_text(*args):
    return subprocess.check_output(args, timeout=45, universal_newlines=True).strip()


def agent_state():
    if exec_text("systemctl", "is-active", UNIT) != "active":
        raise RuntimeError("edr-agent service is not active")
    pid = int(exec_text("systemctl", "show", "-p", "MainPID", UNIT).split("=", 1)[1])
    proc = Path("/proc") / str(pid)
    if pid < 2 or (proc / "exe").resolve().name != "edr_agent":
        raise RuntimeError("the edr-agent service has no running edr_agent main process")
    bindings = {}
    audit_log = "/var/log/audit/audit.log"
    for field in (proc / "environ").read_bytes().split(b"\0"):
        key, _, val = field.partition(b"=")
        name = os.fsdecode(key)
        if name in KEYS and val:
            bindings[name] = os.fsdecode(val)
        if name == "EDR_LINUX_AUDITD_LOG" and val:
            audit_log = os.fsdecode(val)
    # A live descriptor proves the Agent opened this host's audit source.
    reading = any(os.path.realpath(str(fd)) == audit_log for fd in (proc / "fd").iterdir())
    return bindings, reading


def require_audit(scope):
    if exec_text("systemctl", "is-active", "auditd.service") != "active":
        raise RuntimeError("auditd service is not active")
    if not re.search(r"(?m)^enabled\s+[12]$", exec_text("/sbin/auditctl", "-s")):
        raise RuntimeError("kernel audit is disabled")
    if not write_watch(exec_text("/sbin/auditctl", "-l"), scope):
        raise RuntimeError("no existing audit write watch on the selected directory")
    if not agent_state()[1]:
        raise RuntimeError("running Agent does not have the expected local audit log open")


def restart_expect(expected, require_reading):
    exec_text("systemctl", "daemon-reload")
    exec_text("systemctl", "restart", UNIT)
    for _ in range(40):
        try:
            active, reading = agent_state()
            if active == expected and (not require_reading or reading):
                return
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            pass  # The newly started service may not yet have its main PID or audit FD.
        time.sleep(.25)
    raise RuntimeError("restarted Agent did not acquire the expected canary binding and sensor state")


def dropin_text(bait):
    return HEADER + "[Service]\nEnvironment=" + KEY + "=" + str(bait) + "\n"


def owned_text(dropin):
    if not os.path.lexists(dropin):
        return None
    st = dropin.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
            or st.st_mode & 0o022 or st.st_size > 2048):
        raise RuntimeError("unexpected canary drop-in file; preserving existing configuration")
    return dropin.read_text()


def read_owned(dropin):
    text = owned_text(dropin)
    if text is None:
        return None
    bait = Path(text.split("=")[-1].rstrip("\n"))
    if (not bait.is_absolute() or not re.fullmatch(NAME, bait.name)
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(bait))
            or ".." in bait.parts or dropin_text(bait) != text):
        raise RuntimeError("unrecognized canary drop-in contents; preserving existing configuration")
    return bait


def publish(dropin, text):
    # Publish without replacing a pre-existing file. A partial temp file never becomes active.
    with tempfile.NamedTemporaryFile(dir=str(dropin.parent), prefix=".edr-canary-") as tmp:
        tmp.write(text.encode())
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, str(dropin))


def make_bait(scope):
    # A user-owned watched directory may move. Only write to a freshly-created inode.
    directory = os.open(str(scope), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        owner = os.fstat(directory)
        name = "edr-canary-" + secrets.token_hex(12) + ".txt"
        fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as out:
            out.write(b"Managed EDR canary\n")
            out.flush()
            os.fsync(out.fileno())
            os.fchown(out.fileno(), owner.st_uid, owner.st_gid)
            if not os.path.samestat(os.fstat(out.fileno()), (scope / name).lstat()):
                raise RuntimeError("new canary moved during creation")
        return scope / name
    finally:
        os.close(directory)


def check_bait(bait):
    return not bait.is_symlink() and bait.is_file()


def manage(action, scope=None, dropin=DROPIN, tmp_rule=TMP_RULE):
    retiring = dropin.with_suffix(".retiring")
    prior = read_owned(dropin)
    pending = read_owned(retiring)
    if pending and (prior or action == "bind"):
        raise RuntimeError("an unbind is pending; finish unbind before making a new binding")
    prior = prior or pending
    retention = owned_text(tmp_rule)
    if retention is not None and (not prior or retention != HEADER + "x " + str(prior) + "\n"):
        raise RuntimeError("the tmpfiles exclusion has other contents; preserving it")
    expected = {KEY: str(prior)} if prior else {}
    active, reading = agent_state()
    if action == "status":
        return {"managed_path": str(prior) if prior else None, "managed_file_present": bool(prior and check_bait(prior)),
                "runtime_matches": active == expected, "audit_log_open": reading, "unbind_pending": bool(pending),
                "cleanup_exclusion": bool(retention)}
    if active and active != expected:
        raise RuntimeError("the Agent already has other canary bindings; preserving them")
    if action == "bind":
        scope = safe_scope(scope)
        if prior and prior.parent != scope:
            raise ValueError("a managed canary already exists in another directory")
        require_audit(scope)
        if prior and not check_bait(prior):
            raise RuntimeError("the managed canary is missing or replaced; inspect it before unbinding")
        bait = prior or make_bait(scope)
        if not prior:
            publish(dropin, dropin_text(bait))
        try:
            if retention is None:
                publish(tmp_rule, HEADER + "x " + str(bait) + "\n")
        except OSError:
            if not prior:
                dropin.unlink()
            raise
        if prior and active == expected:
            return {"bound": True, "path": str(prior), "changed": retention is None}
        try:
            restart_expect({KEY: str(bait)}, True)
        except Exception as first:
            if not prior:
                dropin.unlink()
                tmp_rule.unlink()
                try:
                    restart_expect(active, reading)
                except Exception as recovery:
                    raise RuntimeError("bind failed (%s); recovery failed (%s); retained %s" %
                                       (first, recovery, bait)) from first
            raise RuntimeError("bind failed (%s); retained %s" % (first, bait)) from first
        return {"bound": True, "path": str(bait), "changed": True}
    if not prior:
        return {"bound": False, "changed": False}
    # Retain even a modified/replaced name in the client-owned directory as evidence.
    if not pending:
        dropin.rename(retiring)
    try:
        restart_expect({}, reading)
    except Exception as first:
        retiring.rename(dropin)
        try:
            restart_expect(expected, reading)
        except Exception as recovery:
            raise RuntimeError("unbind failed (%s); recovery failed (%s)" % (first, recovery)) from first
        raise RuntimeError("unbind failed; restored previous binding (%s)" % first) from first
    if retention is not None:
        tmp_rule.unlink()
    retiring.unlink()
    return {"bound": False, "retained_path": str(prior), "changed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("bind", "unbind", "status"))
    parser.add_argument("scope", nargs="?")
    args = parser.parse_args()
    if (args.action == "bind") != bool(args.scope):
        parser.error("only bind takes a directory argument")
    if os.geteuid() != 0:
        parser.error("run with root privileges")
    # Lock the administrator-owned directory across configuration and service changes.
    dirpath = DROPIN.parent
    fd = os.open(str(dirpath.parent), os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "bind":
            dirpath.mkdir(mode=0o755, exist_ok=True)
        for directory in (dirpath, TMP_RULE.parent):
            if os.path.lexists(directory) or args.action == "bind":
                st = directory.lstat()
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                    raise RuntimeError("insecure system configuration directory")
        print(json.dumps(manage(args.action, args.scope)))
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as problem:
        sys.exit(str(problem))
