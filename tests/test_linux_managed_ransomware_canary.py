import importlib.util
import os
import pwd
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "install/linux/manage_ransomware_canary.py"
SPEC = importlib.util.spec_from_file_location("managed_canary", str(SCRIPT))
canary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(canary)


class ManagedCanary(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.scope = root / "tenant"
        self.scope.mkdir()
        self.dropin = root / "unit" / "canary.conf"
        self.dropin.parent.mkdir()
        self.tmprule = root / "protect.conf"
        self.active = {}
        self.restarts = []
        self.watch = "-w %s -p wa -k tenant" % self.scope

        def restart(expected, reading):
            self.restarts.append(dict(expected))
            if self.failures:
                self.failures -= 1
                raise RuntimeError("restart failed")
            disk = canary.read_owned(self.dropin)
            self.active = {canary.KEY: str(disk)} if disk else {}
            self.assertEqual(self.active, expected)
        self.failures = 0
        for obj in (
                patch.object(canary, "agent_state", side_effect=lambda: (self.active, True)),
                patch.object(canary, "restart_expect", side_effect=restart),
                patch.object(canary, "exec_text", side_effect=lambda *a: {
                    "-s": "enabled 1", "-l": self.watch, "auditd.service": "active"}[a[-1]])):
            obj.start()
            self.addCleanup(obj.stop)

    def run_op(self, cmd):
        return canary.manage(cmd, str(self.scope) if cmd == "bind" else None, self.dropin, self.tmprule)

    def test_bound_exact_path_sibling_and_safe_retirement(self):
        original = self.scope / "customer.txt"
        original.write_text("customer")
        result = self.run_op("bind")
        bait = Path(result["path"])
        self.assertNotEqual(bait, original)
        self.assertEqual(self.active, {canary.KEY: str(bait)})
        self.assertEqual((bait.stat().st_mode & 0o777, bait.stat().st_uid), (0o600, self.scope.stat().st_uid))
        self.assertEqual(self.tmprule.read_text().splitlines()[-1], "x " + str(bait))
        self.assertFalse(self.run_op("bind")["changed"])
        self.assertTrue(self.run_op("status")["runtime_matches"])
        self.assertEqual(len(self.restarts), 1)
        bait.write_text("retained evidence")
        self.assertEqual(self.run_op("unbind")["retained_path"], str(bait))
        self.assertEqual(bait.read_text(), "retained evidence")
        self.assertEqual(original.read_text(), "customer")
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.tmprule.exists())
        self.assertFalse(self.run_op("unbind")["changed"])
        self.assertEqual(self.active, {})

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0, "requires Linux root")
    def test_directory_owner_can_write_bait_and_sibling(self):
        user = pwd.getpwnam("nobody")
        self.scope.parent.chmod(0o711)
        os.chown(str(self.scope), user.pw_uid, user.pw_gid)
        self.scope.chmod(0o700)
        bait = Path(self.run_op("bind")["path"])
        ordinary = self.scope / "normal.txt"
        pid = os.fork()
        if not pid:
            try:
                os.setgroups([])
                os.setgid(user.pw_gid)
                os.setuid(user.pw_uid)
                bait.write_text("normal test")
                ordinary.write_text("normal test")
            except OSError:
                os._exit(1)
            os._exit(0)
        self.assertEqual(os.waitpid(pid, 0)[1], 0)
        self.assertEqual(bait.stat().st_uid, user.pw_uid)
        self.assertEqual(ordinary.stat().st_uid, user.pw_uid)
        self.assertEqual(bait.read_bytes(), ordinary.read_bytes())
        self.assertEqual(self.active, {canary.KEY: str(bait)})

    def test_external_binding_and_unowned_dropin_are_preserved(self):
        for key in canary.KEYS:
            self.active = {key: "/operator/config"}
            for action in ("bind", "unbind"):
                with self.assertRaisesRegex(RuntimeError, "already has other"):
                    self.run_op(action)
        self.active = {}
        self.dropin.write_text("[Service]\nEnvironment=EXTERNAL=1\n")
        for action in ("bind", "unbind"):
            with self.assertRaisesRegex(RuntimeError, "unrecognized"):
                self.run_op(action)
        self.assertIn("EXTERNAL", self.dropin.read_text())
        self.assertFalse(list(self.scope.iterdir()))
        self.assertFalse(self.restarts)

    def test_preserve_unrelated_tmpfiles_and_repair_missing_exclusion(self):
        self.tmprule.write_text("x /var/local/other\n")
        with self.assertRaisesRegex(RuntimeError, "exclusion has other contents"):
            self.run_op("bind")
        self.assertFalse(list(self.scope.iterdir()))
        self.tmprule.unlink()
        self.run_op("bind")
        self.tmprule.unlink()
        self.assertTrue(self.run_op("bind")["changed"])
        self.assertTrue(self.run_op("status")["cleanup_exclusion"])
        self.assertEqual(len(self.restarts), 1)

    def test_write_watch_must_already_cover_exact_scope(self):
        for self.watch in ("", "-w / -p wa", "-w %s -p r" % self.scope):
            with self.assertRaisesRegex(RuntimeError, "no existing audit write watch"):
                self.run_op("bind")
        self.assertFalse(list(self.scope.iterdir()))
        self.assertFalse(self.restarts)

    def test_recovery_for_both_failed_service_transitions(self):
        self.failures = 1
        with self.assertRaisesRegex(RuntimeError, "bind failed"):
            self.run_op("bind")
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.tmprule.exists())
        self.assertEqual(self.active, {})
        self.run_op("bind")
        before = self.dropin.read_bytes()
        self.failures = 1
        with self.assertRaisesRegex(RuntimeError, "restored previous binding"):
            self.run_op("unbind")
        self.assertEqual(self.dropin.read_bytes(), before)
        self.assertEqual(self.active, {canary.KEY: str(canary.read_owned(self.dropin))})

    def test_interrupted_unbind_resumes_and_does_not_follow_replacement(self):
        bait = Path(self.run_op("bind")["path"])
        userfile = self.scope / "report"
        userfile.write_text("report")
        bait.unlink()
        bait.symlink_to(userfile)
        with self.assertRaisesRegex(RuntimeError, "missing or replaced"):
            self.run_op("bind")
        self.dropin.rename(self.dropin.with_suffix(".retiring"))
        self.assertTrue(self.run_op("status")["unbind_pending"])
        self.assertFalse(self.run_op("unbind")["bound"])
        self.assertTrue(bait.is_symlink())
        self.assertEqual(userfile.read_text(), "report")
        self.assertFalse(self.dropin.with_suffix(".retiring").exists())

    def test_existing_filename_and_unsafe_scope_do_not_overwrite(self):
        name = self.scope / ("edr-canary-" + "a"*24 + ".txt")
        name.write_text("operator file")
        with patch.object(canary.secrets, "token_hex", return_value="a"*24):
            with self.assertRaises(FileExistsError):
                self.run_op("bind")
        self.assertEqual(name.read_text(), "operator file")
        linked = self.scope.parent / "redirect"
        linked.symlink_to(self.scope, target_is_directory=True)
        with self.assertRaises(ValueError):
            canary.manage("bind", str(linked), self.dropin, self.tmprule)
        self.assertFalse(self.restarts)


if __name__ == "__main__":
    unittest.main()
