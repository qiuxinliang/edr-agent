"""Exercise the native ZIP audit sources against a persistent simulated audit kernel."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

INSTALL = Path(__file__).resolve().parents[1] / "install/linux/install.sh"
EXEC = "-a always,exit -F arch=b64 -S execve -F key=customer"
WATCH = "-w /var/log/customer -p wa -k customer"
BROAD = "-a always,exit -F arch=b64 -S connect -k edr_net"
AUDIT = r'''
import json, os, sys
from pathlib import Path
ledger = Path(os.environ["LEDGER"])
lines = json.loads(ledger.read_text())
args = sys.argv[1:]
if args == ["-s"]:
    print("enabled " + os.getenv("ENABLED", "1") + "\nlost 4\nbacklog 1"); sys.exit(0)
if args == ["-l"]:
    print("\n".join(lines)); sys.exit(0)
if args[0] in ("-w", "-W"):
    assert len(args) == 6 and args[2] == "-p" and args[4:] == ["-k", "edr_file_coverage"]
    if args[0]+args[1] == os.getenv("FAIL_ONCE"):
        flag = ledger.with_suffix(".injected")
        if not flag.exists(): flag.touch(); sys.exit(8)
    line = f"-w {args[1]} -p {args[3]} -k edr_file_coverage"
    if args[0] == "-w" and line not in lines:
        lines.append(line)
    elif args[0] == "-W" and line in lines:
        lines.remove(line)
    else:
        sys.exit(1)
    ledger.write_text(json.dumps(lines))
    sys.exit(0)
assert args[0] in ("-a","-d") and args[1:5] == ["always,exit","-F","arch=b64","-S"]
assert len(args) == 10 and args[6] == "-F" and args[8] == "-k"
assert (args[5],args[7],args[9]) in (
    ("connect","exit=0","edr_net_connect"),("connect","exit=-115","edr_net_connect"),
    ("clone,fork,vfork","success=1","edr_proc_fork"))
if args[0]+args[7] == os.getenv("FAIL_ONCE"):
    flag = ledger.with_suffix(".injected")
    if not flag.exists(): flag.touch(); sys.exit(8)
line = " ".join(["-a",*args[1:]]).replace("-k ", "-F key=")
line = line.replace("clone,fork,vfork", "fork,vfork,clone").replace("exit=-115", "exit=-EINPROGRESS")
if args[0] == "-a":
    if line in lines:sys.exit(1)
    lines.append(line)
else:
    if line not in lines:sys.exit(1)
    lines.remove(line)
ledger.write_text(json.dumps(lines))
'''


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid()==0, "requires an isolated Linux root")
class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name); self.audit=root/"rules.d"; self.audit.mkdir()
        self.state=root/"ledger"; self.state.write_text(json.dumps([EXEC,WATCH]))
        self.other=self.audit/"20-customer.rules"; self.other.write_text(EXEC+"\n"+WATCH+"\n")
        self.frag=self.audit/"50-edr-network-connect.rules"
        self.install=root/"install.sh"
        self.release=root/"centos-release"; self.release.write_text("CentOS Linux release 7.9.2009 (Core)\n")
        self.birth_frag=self.audit/"51-edr-process-fork.rules"
        self.install.write_text(INSTALL.read_text().replace("dir=/etc/audit/rules.d","dir="+str(self.audit))
                                .replace("/etc/centos-release",str(self.release)))
        tools=root/"bin"; tools.mkdir()
        self.env=dict(os.environ,LEDGER=str(self.state),PATH=str(tools)+":"+os.environ["PATH"])
        for name,code in (
                ("auditctl", "#!"+sys.executable+"\n"+AUDIT),
                ("uname", '#!/bin/sh\nprintf "%s\\n" "${TEST_ARCH:-x86_64}"\n'),
                ("systemctl", "#!/bin/sh\ncase \"$1\" in is-active) exit 0;; show) echo \"ExecStartPost={ argv[]=${LOADER:-/sbin/augenrules --load} ; }\";; *) exit 2;; esac\n")):
            script=tools/name;script.write_text(code);script.chmod(0o755)

    def invoke(self,mode,ok=True,source="--network-audit",script=None,**env):
        result=subprocess.run(["bash",str(script or self.install),source,mode],env=dict(self.env,**env),
                              stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=10)
        self.assertEqual(result.returncode==0,ok,result.stdout);return result.stdout

    def rules(self):return json.loads(self.state.read_text())

    def test_file_coverage_plan_lifecycle_and_recovery(self):
        root = self.audit.parent / "fixture"
        for name in ("etc", "var/www", "root/.ssh", "home/testuser/.aws", "data"):
            (root / name).mkdir(parents=True, exist_ok=True)
        script = self.install.read_text()
        start = script.index("web_roots=(")
        end = script.index("# Cover selected file targets", start)
        profile = script[start:end]
        for prefix in ("/etc", "/var", "/usr", "/srv", "/opt", "/root", "/home"):
            profile = profile.replace(prefix, str(root) + prefix)
        self.install.write_text(script[:start] + profile + script[end:])
        source = "--configure-asset-coverage"
        data = str(root / "data")
        frag = self.audit / "52-edr-file-coverage.rules"
        expected = {str(root / name): mask for name, mask in
                    (("etc", "wa"), ("var/www", "wa"), ("root/.ssh", "rwa"),
                     ("home/testuser/.aws", "rwa"), ("data", "wa"))}
        plan = self.invoke("plan", source=source, EDR_AUDIT_DATA_DIRS=data)
        self.assertEqual(dict(line.split() for line in plan.splitlines()), expected)
        self.assertFalse(frag.exists())
        saved = self.other.read_bytes()
        self.invoke("enable", False, source=source, EDR_AUDIT_DATA_DIRS=data, FAIL_ONCE="-w"+data)
        self.assertEqual(self.rules(), [EXEC, WATCH])
        self.assertFalse(frag.exists())
        self.state.with_suffix(".injected").unlink()
        self.invoke("enable", source=source, EDR_AUDIT_DATA_DIRS=data)
        disk = frag.read_bytes()
        before = self.rules()
        self.assertEqual(len(before), 2 + len(expected))
        self.invoke("enable", source=source, EDR_AUDIT_DATA_DIRS=data)
        self.assertEqual(self.rules(), before)
        self.assertIn("active_watches=5", self.invoke("status", source=source))
        # Reload the persistent set as auditd would at boot.
        self.state.write_text(json.dumps([EXEC, WATCH] + disk.decode().splitlines()[1:]))
        self.invoke("disable", False, source=source, FAIL_ONCE="-W"+data)
        self.assertEqual(sorted(self.rules()), sorted(before))
        self.assertEqual(frag.read_bytes(), disk)
        self.invoke("disable", source=source)
        self.assertFalse(frag.exists())
        self.assertEqual(self.rules(), [EXEC, WATCH])
        self.assertEqual(self.other.read_bytes(), saved)

    def test_global_success_and_pending_idempotent_boot_and_disable(self):
        before=self.other.read_bytes();self.invoke("enable")
        disk=self.frag.read_bytes()
        self.assertEqual([r.split("exit=")[-1].split()[0] for r in self.rules()[2:]],["0","-EINPROGRESS"])
        self.assertFalse(any("pid=" in r or "uid=" in r or "exe=" in r for r in self.rules()[2:]))
        self.invoke("enable");self.assertEqual(len(self.rules()),4)
        self.assertIn("active_in_progress=1",self.invoke("status"))
        # Rebuild a fresh kernel list from the retained boot sources.
        boot=[r.replace("-k ","-F key=").replace("exit=-115","exit=-EINPROGRESS") for p in sorted(self.audit.glob("*.rules"))
              for r in p.read_text().splitlines() if r.startswith("-")]
        self.state.write_text(json.dumps(boot))
        self.assertIn("active_success=1",self.invoke("status"))
        self.invoke("disable");self.assertFalse(self.frag.exists());self.assertEqual(self.rules(),boot[:2])
        self.assertEqual(self.other.read_bytes(),before)
        self.invoke("enable");self.assertEqual(self.frag.read_bytes(),disk)
        self.invoke("disable");self.invoke("disable")

    def test_partial_add_and_partial_deletion_restore_prior_state(self):
        self.invoke("enable",False,FAIL_ONCE="-aexit=-115")
        self.assertEqual(self.rules(),[EXEC,WATCH]);self.assertFalse(self.frag.exists())
        self.state.with_suffix(".injected").unlink()
        self.invoke("enable");before=self.rules();disk=self.frag.read_bytes()
        self.invoke("disable",False,FAIL_ONCE="-dexit=-115")
        self.assertEqual(sorted(self.rules()),sorted(before));self.assertEqual(self.frag.read_bytes(),disk)

    def test_existing_strong_or_operator_audit_preserved(self):
        self.other.write_text(BROAD+"\n")
        self.state.write_text(json.dumps([BROAD.replace("-k ","-F key=")]))
        self.invoke("enable",False,ENABLED="0")
        self.assertIn("existing unfiltered",self.invoke("enable",ENABLED="2"));self.invoke("disable")
        self.assertFalse(self.frag.exists());self.assertEqual(len(self.rules()),1)
        self.state.write_text("[]");self.invoke("enable",False)
        self.assertFalse(self.frag.exists())

    def test_reject_unowned_conflict_immutable_and_loader(self):
        self.invoke("enable",False,ENABLED="2");self.invoke("enable",False,LOADER="/sbin/auditctl -R")
        self.assertEqual(self.rules(),[EXEC,WATCH]);self.assertFalse(self.frag.exists())
        self.frag.write_text("# operator data\n");self.invoke("enable",False);self.invoke("disable",False)
        self.assertEqual(self.frag.read_text(),"# operator data\n")
        self.frag.unlink()
        self.other.write_text("-a never,exit -F arch=b64 -S connect\n")
        self.invoke("enable",False);self.assertFalse(self.frag.exists())
        self.other.write_text("-w /root -k edr_net_connect\n")
        self.invoke("enable",False);self.assertFalse(self.frag.exists())

    def birth(self,mode,ok=True,**env):
        return self.invoke(mode,ok,source="--process-birth-audit",**env)

    def test_existing_f170_network_fragment_and_rules_survive_birth_cycle(self):
        old=os.environ.get("EDR_TEST_ORIGINAL_NETWORK_INSTALL")
        if old:
            script=self.audit.parent/"old-install.sh"
            blob=Path(old).read_bytes()
            self.assertEqual(hashlib.sha256(blob).hexdigest(),
                             "f170ee82901ee00946d1f81e6457e02021a3502674b6776d1db6697d25dfe63e")
            script.write_text(blob.decode().replace("dir=/etc/audit/rules.d","dir="+str(self.audit)))
            self.invoke("enable",script=script)
        else:
            self.invoke("enable")
        original=self.rules(); fragment=self.frag.read_bytes(); customer=self.other.read_bytes()
        self.assertEqual(hashlib.sha256(fragment).hexdigest(),
                         "579e83816ad64dc4d6ea5c1a7b2057694708e9131b1d7bfd19e2f5a009d8fe97")
        self.birth("enable");self.birth("enable")
        self.assertIn("managed_fragment=1 active_success=1",self.birth("status"))
        self.assertIn("active_success=1 active_in_progress=1",self.invoke("status"))
        self.assertEqual(self.rules()[:-1],original)
        self.assertEqual(self.rules()[-1],"-a always,exit -F arch=b64 -S fork,vfork,clone -F success=1 -F key=edr_proc_fork")
        self.assertEqual(self.birth_frag.read_text().splitlines()[1],
                         "-a always,exit -F arch=b64 -S clone,fork,vfork -F success=1 -k edr_proc_fork")
        self.birth("disable");self.birth("disable")
        self.assertEqual(self.rules(),original);self.assertEqual(self.frag.read_bytes(),fragment)
        self.birth("enable"); birth_rule=self.rules()[-1]
        self.invoke("disable");self.assertEqual(self.rules(),[EXEC,WATCH,birth_rule])
        self.assertTrue(self.birth_frag.exists());self.assertEqual(self.other.read_bytes(),customer)
        self.birth("disable");self.assertEqual(self.rules(),[EXEC,WATCH])

    def test_birth_boot_replay_platform_and_failure_recovery(self):
        self.birth("enable",False,TEST_ARCH="aarch64")
        self.birth("enable",False,ENABLED="2")
        self.birth("enable",False,LOADER="/sbin/auditctl -R")
        self.birth("enable",False,FAIL_ONCE="-asuccess=1")
        self.assertEqual(self.rules(),[EXEC,WATCH]);self.assertFalse(self.birth_frag.exists())
        self.birth("enable");disk=self.birth_frag.read_bytes()
        self.state.write_text(json.dumps([EXEC,WATCH]))
        self.assertIn("managed_fragment=1 active_success=0",self.birth("status"))
        # Replay the retained boot source, with the order and filter spelling normalized by auditctl.
        rules=[EXEC,WATCH,disk.decode().splitlines()[1].replace("-k ","-F key=").replace("clone,fork,vfork","fork,vfork,clone")]
        self.state.write_text(json.dumps(rules))
        self.assertIn("active_success=1",self.birth("status"))
        self.state.with_suffix(".injected").unlink()
        self.birth("disable",False,FAIL_ONCE="-dsuccess=1")
        self.assertEqual(self.rules(),rules);self.assertEqual(self.birth_frag.read_bytes(),disk)
        self.release.write_text("CentOS Stream release 9\n")
        self.birth("enable",False)
        self.birth("disable");self.assertEqual(self.rules(),[EXEC,WATCH])

    def test_birth_refuses_unowned_or_shadowed_rules(self):
        self.birth_frag.write_text("# operator data\n")
        self.birth("enable",False);self.birth("disable",False)
        self.assertEqual(self.birth_frag.read_text(),"# operator data\n")
        self.birth_frag.unlink()
        for line in ("-w /customer -k edr_proc_fork",
                     "-a always,exit -F arch=b64 -S fork -F uid=994 -k customer",
                     "-a never,exit -F arch=b64 -S clone -F success=1",
                     "-a always,exit -S all -F success=1 -k customer"):
            with self.subTest(line=line):
                self.other.write_text(line+"\n")
                self.birth("enable",False);self.assertFalse(self.birth_frag.exists())
                self.assertEqual(self.rules(),[EXEC,WATCH])
        self.other.write_text("-a always,exit -F arch=b64 -S fork -F success=0 -k operator_failures\n")
        self.birth("enable");self.birth("disable")

    def test_capability_opt_in_birth_audit_and_btf_install(self):
        self.release.write_text("Kylin Linux Advanced Server V11\n")
        self.birth("enable", False)
        self.birth("enable", True, EDR_ALLOW_CAPABILITY_BIRTH_AUDIT="1", TEST_ARCH="aarch64")
        self.birth("disable", True)
        # Valid BTF install succeeds; bad magic or traversal release name fails.
        btf_dir = self.audit.parent / "btf"
        good_btf = self.audit.parent / "good.btf"
        good_btf.write_bytes(b"\x9f\xeb\x01\x00" + b"\x00" * 20)
        env = dict(self.env, EDR_BTF_DIR=str(btf_dir))
        res = subprocess.run(["bash", str(self.install), "--install-btf", str(good_btf),
                              "6.6.0-72.0.0.76.oe2403sp1.x86_64"], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((btf_dir / "6.6.0-72.0.0.76.oe2403sp1.x86_64.btf").is_file())
        bad_rel = subprocess.run(["bash", str(self.install), "--install-btf", str(good_btf), "../evil"],
                                 env=env, capture_output=True, text=True)
        self.assertNotEqual(bad_rel.returncode, 0)
        bad_btf = self.audit.parent / "bad.btf"
        bad_btf.write_bytes(b"not a btf file at all 123456")
        bad_res = subprocess.run(["bash", str(self.install), "--install-btf", str(bad_btf), "6.6.0"],
                                 env=env, capture_output=True, text=True)
        self.assertNotEqual(bad_res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
