"""Replay firewall snapshots through the installed read-only shell entry point."""

import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/linux_isolate_host.sh"
ADMIN_RULES = "-P INPUT DROP\n-P OUTPUT ACCEPT\n-A INPUT -j ACCEPT\n"
IPTABLES_ISOLATED = (
    "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-N EDR_ISOLATE_IN\n-N EDR_ISOLATE_OUT\n"
    "-A INPUT -j EDR_ISOLATE_IN\n-A OUTPUT -j EDR_ISOLATE_OUT\n"
    "-A EDR_ISOLATE_IN -j DROP\n-A EDR_ISOLATE_OUT -j DROP\n"
)
NFT_ISOLATED = '''table inet edr_isolate {
  comment "fdsecurity:test-owner"
  chain input {
    type filter hook input priority 0; policy drop;
  }
  chain output {
    type filter hook output priority 0; policy drop;
  }
}
'''

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    tools = root / "tools"
    tools.mkdir()
    state = root / "isolation" / "state"
    lock = state.with_suffix(".lock")
    for command in ("awk", "cat", "dirname", "grep", "mktemp", "rm", "sed", "sha256sum", "tr", "uname"):
        (tools / command).symlink_to(shutil.which(command))

    def stub(name, body, interpreter=sys.executable):
        path = tools / name
        path.write_text(f"#!{interpreter}\n" + body)
        path.chmod(0o700)

    stub("id", "echo 0\n", "/bin/sh")
    # Keep the tests independent of who owns the temporary directory. File
    # identity, symlinks, and locks are still checked by the actual script.
    stat = shutil.which("stat")
    stub("stat", f'case "$2" in %u) echo 0;; %a) echo 700;; *) exec "{stat}" "$@";; esac\n', "/bin/sh")
    (tools / "flock").symlink_to(shutil.which("flock"))
    for backend in ("nft", "iptables", "ip6tables", "iptables-save", "ip6tables-save"):
        stub(backend, '''import os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
save = name.endswith("-save")
if save:
    name = name[:-5]
args = sys.argv[1:]
if args == ["--version"] and name != "nft":
    print(name + " v1.4.21")
    raise SystemExit(0)
if (name == "nft" and args not in (["-s", "list", "ruleset"], ["-s", "list", "table", "inet", "edr_isolate"])) or (name != "nft" and args != ([] if save else ["-S"])):
    Path(os.environ["CASE_ROOT"], "unexpected-write").touch()
    raise SystemExit(97)
if name == os.environ.get("FAIL_TOOL"):
    raise SystemExit(1)
root = Path(os.environ["CASE_ROOT"])
file = root / name
if name == "nft" and args == ["-s", "list", "ruleset"] and os.environ.get("SIMULATE_LOCK"):
    (root / "isolation").mkdir()
    (root / "isolation" / "state.lock").touch()
if save:
    print("*filter")
    for row in file.read_text().splitlines():
        if row.startswith("-P "):
            _, chain, policy = row.split()
            print(f":{chain} {policy} [0:0]")
        elif row.startswith("-N "):
            print(f":{row.split()[1]} - [0:0]")
        else:
            print(row)
    print("COMMIT")
else:
    if name != "nft" and "EDR_ISOLATE_" not in file.read_text():
        (root / "unexpected-write").touch()
    print(file.read_text(), end="")
''')
    env = {key: value for key, value in os.environ.items() if not key.startswith("EDR_ISOLATE_")}
    env.update(CASE_ROOT=str(root), PATH=str(tools), EDR_ISOLATE_STATE_PATH=str(state))
    bash = shutil.which("bash")

    def check(expected, restored=False, **overrides):
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (state, lock) if p.is_file()}
        proof = subprocess.run([bash, str(SCRIPT), "observe"], env=dict(env, **overrides),
                               text=True, capture_output=True, check=True, timeout=5)
        actual = json.loads(proof.stdout)
        assert actual["schema"] == "edr.isolation.observation.v2", actual
        assert actual["state"] == expected and actual["restoration_verified"] is restored, actual
        assert not (root / "unexpected-write").exists(), "observer tried to modify the firewall"
        for path, receipt in before.items():
            assert (path.read_bytes(), path.stat().st_mtime_ns) == receipt, path

    (root / "nft").write_text("table inet admin {\n}\n")
    for backend in ("iptables", "ip6tables"):
        (root / backend).write_text(ADMIN_RULES)
    check("normal")
    workbench = {"EDR_RTR_VERIFY_REMOVAL": "1"}
    check("normal", **workbench)
    assert not state.parent.exists(), "audit-only check created isolation state"
    check("unknown", FAIL_TOOL="ip6tables")
    check("unknown", FAIL_TOOL="nft")
    (root / "ip6tables").write_text("")
    check("unknown")
    (root / "ip6tables").write_text(ADMIN_RULES)
    check("unknown", SIMULATE_LOCK="1")

    (root / "nft").write_text(NFT_ISOLATED)
    check("unknown")  # Live table without ownership proof.
    nft_baseline = "version=2\nengine=nftables\ntable=edr_isolate\nowner=test-owner\n"
    state.write_text(nft_baseline)
    check("unknown")  # An interrupted apply must not repair the digest here.
    state.write_text(nft_baseline + f"rules_sha256={hashlib.sha256(NFT_ISOLATED.encode()).hexdigest()}\n")
    check("isolated")
    (root / "nft").write_text(NFT_ISOLATED.replace("priority 0", "priority 10", 1))
    check("unknown")
    (root / "nft").write_text("")
    check("unknown")  # Unfinished state with missing rules.
    state.write_text(nft_baseline + "phase=restored\n")
    check("normal")

    check("normal", **workbench)  # No verified application before removal.
    recovered = nft_baseline + "ports=443\naddresses=192.0.2.1\n" + (
        f"rules_sha256={hashlib.sha256(NFT_ISOLATED.encode()).hexdigest()}\nphase=restored\n")
    state.write_text(recovered)
    check("normal")  # Automatic state probe never confirms historical recovery.
    check("normal", restored=True, **workbench)
    check("unknown", FAIL_TOOL="ip6tables", **workbench)
    (root / "nft").write_text(NFT_ISOLATED)
    check("unknown", **workbench)
    (root / "nft").write_text("")
    state.write_text(recovered + "owner=fake\n")
    check("normal", **workbench)
    state.write_text(recovered.replace("table=edr_isolate", "table=other"))
    check("unknown", **workbench)

    ipt_baseline = "version=3\nengine=iptables_owned\nprefix=EDR_ISOLATE\n"
    for backend in ("iptables", "ip6tables"):
        (root / backend).write_text(IPTABLES_ISOLATED)
        for direction in ("IN", "OUT"):
            chain = f"EDR_ISOLATE_{direction}"
            expected = f"-N {chain}\n-A {chain} -j DROP\n"
            ipt_baseline += f"{backend}_{chain}={hashlib.sha256(expected.encode()).hexdigest()}\n"
    state.write_text(ipt_baseline)
    check("isolated")
    (root / "iptables").write_text(IPTABLES_ISOLATED.replace("-A INPUT -j", "-A INPUT -j ACCEPT\n-A INPUT -j", 1))
    check("unknown")
    (root / "iptables").write_text(IPTABLES_ISOLATED)
    (root / "ip6tables").write_text(ADMIN_RULES)
    check("unknown")
    (root / "ip6tables").write_text(IPTABLES_ISOLATED)
    (root / "nft").write_text(NFT_ISOLATED)
    check("unknown")  # Conflicting EDR artifacts in two firewall engines.
    (root / "nft").write_text("")
    with lock.open("rb") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check("unknown")
    check("isolated")
    for backend in ("iptables", "ip6tables"):
        (root / backend).write_text(ADMIN_RULES)
        for direction in ("IN", "OUT"):
            ipt_baseline += f"restore_pending={backend}_EDR_ISOLATE_{direction}\n"
    state.write_text(ipt_baseline + "phase=restored\n")
    check("normal", restored=True, **workbench)
    check("normal")
    state.write_text(ipt_baseline.replace("restore_pending=iptables_EDR_ISOLATE_OUT\n", "") + "phase=restored\n")
    check("normal", **workbench)

print("PASS: Linux observation detects complete, missing, conflicting and partial firewall evidence without changes")
