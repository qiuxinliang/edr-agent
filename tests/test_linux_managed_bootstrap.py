#!/usr/bin/env python3
"""Managed enrollment contracts, with external I/O isolated."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("managed_installer", SOURCE / "scripts/edr_agent_install.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
REAL_ENROLL = installer.enroll


class ManagedBootstrapTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.output = self.stage / "agent.toml"
        self.validator()
        self.cfg = dict(schema="edr.managed-linux-bootstrap.v1", tenantId="fixture-tenant",
                        apiBase="https://platform.example/api/v1", enrollmentToken="fixture-enroll-secret",
                        agentVersion="3.2.642", arch="arm64", installDir="/usr/local/edr-agent",
                        bootstrapCAPEM="", template=(SOURCE / "agent.toml.example").read_text() +
                        '\n[platform]\nhttp2_enabled = true\ncontrol_stream_enabled = true\n'
                        '[config_signing]\nrequired = true\nkey_id = "fixture-key"\n')
        self.bootstrap = self.root / "bootstrap.json"
        self.response = dict(endpoint_id="ep-fixture", tenant_id="fixture-tenant",
                             server_addr="platform.example:443",
                             rest_base="https://platform.example/api/v1",
                             rest_bearer_token="fixture-agent-secret", ca_cert="fixture-ca",
                             client_cert="fixture-cert", request_signing_enabled=True,
                             request_signing_key_id="fixture-signing-key",
                             request_signing_secret="fixture-request-secret")
        for target, value in ((installer.sys, "linux"),):
            patch = mock.patch.object(target, "platform", value)
            patch.start()
            self.addCleanup(patch.stop)
        for name, replacement in (
            ("_resolve_agent_executable", lambda path: Path("/fixture/edr_agent")),
            ("_validate_config_with_agent", lambda *args: None),
            ("_ensure_csr", self.csr),
            ("_managed_openssl", self.openssl),
        ):
            patch = mock.patch.object(installer, name, side_effect=replacement)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(installer.platform, "machine", return_value="aarch64")
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(installer, "enroll", side_effect=self.enroll)
        self.enroll_call = patch.start()
        self.addCleanup(patch.stop)

    def csr(self, key, csr, provider, **kwargs):
        Path(key).write_text("terminal-private-key-fixture")
        Path(csr).write_text("terminal-csr-fixture")
        return "terminal-csr-fixture"

    def validator(self):
        binary = self.stage / "edr_agent"
        binary.write_text("candidate executable fixture")
        binary.chmod(0o755)

    def openssl(self, *args):
        if args[0] == "verify":
            return b"OK"
        if args[0] == "pkey" or "-pubkey" in args:
            return b"matching-public-key"
        if "-ext" in args:
            return b"URI:spiffe://edr/tenant/fixture-tenant/endpoint/ep-fixture"
        return b"certificate-DER-fixture"

    def enroll(self, api, token, version, csr, **kwargs):
        self.assertEqual("fixture-enroll-secret", token)
        self.assertEqual("3.2.642", version)
        self.assertTrue(any(isinstance(h, installer._ManagedNoRedirect) for h in kwargs["opener"].handlers))
        kwargs["on_response"](201)
        return dict(self.response)

    def run_bootstrap(self):
        self.bootstrap.write_text(json.dumps(self.cfg))
        installer._managed_linux_bootstrap(self.bootstrap, self.output)

    def test_issued_identity_and_posix_paths_preserve_injected_controls(self):
        with mock.patch.dict(os.environ, {"EDR_INSECURE_TLS": "1", "EDR_OVERRIDE_SERVER_ADDR": "wrong.example"}):
            self.run_bootstrap()
        self.assertEqual(1, self.enroll_call.call_count)
        text = self.output.read_text()
        self.assertIn('endpoint_id = "ep-fixture"', text)
        self.assertIn('rest_bearer_token = "fixture-agent-secret"', text)
        self.assertIn('secret = "fixture-request-secret"', text)
        self.assertIn('http2_enabled = true', text)
        self.assertIn('[config_signing]\nrequired = true\nkey_id = "fixture-key"', text)
        self.assertIn('/var/lib/edr/edr_queue.db', text)
        self.assertIn('/var/log/edr-agent', text)
        self.assertNotIn("fixture-enroll-secret", text)
        self.assertNotIn("enrollment_token =", text)
        self.assertEqual(0o600, self.output.stat().st_mode & 0o777)
        receipt = (self.stage / "managed-enrollment-receipt.json").read_text()
        self.assertEqual("config_validated", json.loads(receipt)["phase"])
        for secret in ("fixture-enroll-secret", "fixture-agent-secret", "fixture-request-secret", "terminal-private-key-fixture"):
            self.assertNotIn(secret, receipt)

    def test_bad_returned_tenant_fails_after_issuance_and_blocks_blind_retry(self):
        self.response["tenant_id"] = "wrong-tenant"
        with self.assertRaises(installer.ConfigValidationError):
            self.run_bootstrap()
        self.assertFalse(self.output.exists())
        receipt = json.loads((self.stage / "managed-enrollment-receipt.json").read_text())
        self.assertTrue(receipt["responseReceived"])
        self.assertEqual("validate_issued_identity", receipt["failedAt"])
        with self.assertRaisesRegex(installer.ConfigValidationError, "previous attempt"):
            self.run_bootstrap()
        self.assertEqual(1, self.enroll_call.call_count)

    def test_wrong_key_and_certificate_identity_do_not_install_config(self):
        cases = ("key", "uri")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                self.stage = Path(temp)
                self.output = self.stage / "agent.toml"
                self.validator()
                def wrong(*args):
                    if case == "key" and args[0] == "pkey":
                        return b"other-public-key"
                    if case == "uri" and "-ext" in args:
                        return b"URI:spiffe://edr/tenant/other/endpoint/other"
                    return self.openssl(*args)
                with mock.patch.object(installer, "_managed_openssl", side_effect=wrong):
                    with self.assertRaises(installer.ConfigValidationError):
                        self.run_bootstrap()
                self.assertFalse(self.output.exists())
                receipt = json.loads((self.stage / "managed-enrollment-receipt.json").read_text())
                self.assertEqual("validate_certificate", receipt["failedAt"])

    def test_invalid_inputs_and_existing_config_never_post(self):
        for url in ("http://platform.example/api/v1", "https://user:password@platform.example/api/v1",
                    "https://platform.example/api/v1?token=x"):
            with self.subTest(url=url):
                self.cfg["apiBase"] = url
                with self.assertRaises(installer.ConfigValidationError):
                    self.run_bootstrap()
        self.cfg["apiBase"] = "https://platform.example/api/v1"
        self.output.write_text("existing configuration")
        with self.assertRaises(installer.ConfigValidationError):
            self.run_bootstrap()
        self.assertEqual("existing configuration", self.output.read_text())
        self.assertEqual(0, self.enroll_call.call_count)

    def test_config_validation_failure_before_post_does_not_create_identity(self):
        with mock.patch.object(installer, "_validate_config_with_agent",
                               side_effect=installer.ConfigValidationError("parser rejects config")):
            with self.assertRaises(installer.ConfigValidationError):
                self.run_bootstrap()
        self.assertEqual(0, self.enroll_call.call_count)
        self.assertFalse((self.stage / "certs/client-key.pem").exists())

    def test_scalar_mutation_rejects_duplicates_and_redirects(self):
        for text in ('[agent]\ntenant_id="one"\ntenant_id="two"\n', '[agent]\ntenant_id="""multi\nline"""\n'):
            with self.assertRaises(installer.ConfigValidationError):
                installer._managed_update_toml(text, {"agent": {"tenant_id": "new"}})
        with self.assertRaisesRegex(installer.ConfigValidationError, "redirect"):
            installer._ManagedNoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example")
        with mock.patch.dict(os.environ, {"EDR_OVERRIDE_SERVER_ADDR": "wrong.example"}):
            result = installer._normalize_enroll_result(
                dict(endpoint_id="ep", tenant_id="tenant", server_addr="right.example"),
                "https://right.example/api/v1", allow_server_override=False)
        self.assertEqual("right.example", result["server_addr"])

    def test_client_issuer_does_not_replace_platform_tls_trust(self):
        self.cfg["bootstrapCAPEM"] = "fixture-platform-tls-ca"
        context = installer.ssl.create_default_context()
        with mock.patch.object(installer.ssl, "create_default_context", return_value=context):
            self.run_bootstrap()
        self.assertEqual("fixture-platform-tls-ca", (self.stage / "certs/ca.pem").read_text())
        self.assertEqual("fixture-ca", (self.stage / "certs/client-issuer-ca.pem").read_text())

    def test_environment_validator_cannot_replace_staged_agent(self):
        with mock.patch.object(installer, "_resolve_agent_executable",
                               side_effect=AssertionError("must validate only the staged candidate")):
            self.run_bootstrap()
        (self.stage / "managed-enrollment-receipt.json").unlink()
        self.output.unlink()
        (self.stage / "edr_agent").unlink()
        with self.assertRaises(installer.ConfigValidationError):
            self.run_bootstrap()
        self.assertEqual(1, self.enroll_call.call_count)

    def test_http_failure_records_status_without_reading_or_retrying_body(self):
        body = mock.Mock()
        body.read.side_effect = AssertionError("managed errors must not consume an unbounded body")
        failure = installer.urllib.error.HTTPError(
            "https://platform.example/api/v1/enroll", 503, "unavailable", {}, body)
        opener = mock.Mock()
        opener.open.side_effect = failure
        received = mock.Mock()
        with self.assertRaisesRegex(installer.ConfigValidationError, "HTTP 503"):
            REAL_ENROLL("https://platform.example/api/v1", "fixture-token", "3.2.642",
                        "fixture-CSR", opener=opener, on_response=received)
        body.read.assert_not_called()
        received.assert_called_once_with(503)
        self.assertEqual(1, opener.open.call_count)

    def test_enroll_signing_public_keys_are_persisted_single_line(self):
        self.response.update(
            config_signature_required=True,
            config_signing_key_id="agent-config-ed25519-v1",
            config_signing_public_key_pem=(
                "-----BEGIN PUBLIC KEY-----\n"
                "MCowBQYDK2VwAyEA5PCU+63g1UYx5/xwjj8tO9d3ymmBSpKCDSokFc8Wpyg=\n"
                "-----END PUBLIC KEY-----"
            ),
            command_signing_public_key_pem=(
                "-----BEGIN PUBLIC KEY-----\n"
                "MCowBQYDK2VwAyEATOuFJID6UI6sWLG3BeJ9U7pN9D8uODJzclLA4jPbwv8=\n"
                "-----END PUBLIC KEY-----"
            ),
        )
        self.run_bootstrap()
        text = self.output.read_text()
        self.assertIn("signature_required = true", text)
        self.assertIn('signing_key_id = "agent-config-ed25519-v1"', text)
        self.assertIn(
            'public_key_pem = "-----BEGIN PUBLIC KEY-----\\n'
            'MCowBQYDK2VwAyEA5PCU+63g1UYx5/xwjj8tO9d3ymmBSpKCDSokFc8Wpyg=\\n'
            '-----END PUBLIC KEY-----"',
            text,
        )
        self.assertIn("[command]", text)
        self.assertIn(
            'signing_public_key_pem = "-----BEGIN PUBLIC KEY-----\\n'
            'MCowBQYDK2VwAyEATOuFJID6UI6sWLG3BeJ9U7pN9D8uODJzclLA4jPbwv8=\\n'
            '-----END PUBLIC KEY-----"',
            text,
        )

    def test_installer_source_is_python_36_compatible(self):
        import re

        src = (SOURCE / "scripts/edr_agent_install.py").read_text(encoding="utf-8")
        self.assertNotIn("from __future__ import annotations", src)
        self.assertNotIn("missing_ok=", src)
        self.assertNotIn("capture_output=", src)
        self.assertIsNone(re.search(r"\b(?:list|tuple|dict|set)\[", src))

    def test_standalone_enroll_loads_edr_ca_cert_for_https(self):
        ca_file = self.root / "server-ca.pem"
        ca_file.write_text("dummy-ca", encoding="utf-8")
        fake_ctx = object()

        class _FakeResp:
            status = 201

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, *args):
                return json.dumps({"code": "OK", "data": self.payload}).encode("utf-8")

        _FakeResp.payload = dict(self.response)
        with mock.patch.dict(os.environ, {"EDR_CA_CERT": str(ca_file)}, clear=False), \
                mock.patch.object(installer.ssl, "create_default_context", return_value=fake_ctx) as mk_ctx, \
                mock.patch.object(installer.urllib.request, "urlopen", return_value=_FakeResp()) as urlopen:
            os.environ.pop("EDR_INSECURE_TLS", None)
            REAL_ENROLL("https://platform.example", "tok", "3.2.642", "csr-pem")
        mk_ctx.assert_called_once_with(cafile=str(ca_file))
        self.assertIs(urlopen.call_args[1]["context"], fake_ctx)

    def test_standalone_main_splits_client_issuer_ca_from_server_ca(self):
        ca_file = self.root / "server-ca.pem"
        cert_file = self.root / "client.pem"
        key_file = self.root / "client-key.pem"
        ca_file.write_text("platform-server-ca", encoding="utf-8")
        captured = {}

        def fake_install(path, text, ca_path, ca_text, c_path, c_text, provider, allow_missing_agent=False):
            captured["text"] = text
            captured["ca_path"] = ca_path
            captured["ca_text"] = ca_text
            return Path("/fixture/edr_agent")

        env = {
            "EDR_API_BASE": "https://platform.example",
            "EDR_ENROLL_TOKEN": "fixture-enroll-secret",
            "EDR_CA_CERT": str(ca_file),
            "EDR_CLIENT_CERT": str(cert_file),
            "EDR_CLIENT_KEY": str(key_file),
        }
        argv = ["edr_agent_install.py", "--output", str(self.root / "agent.toml")]
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(installer.sys, "argv", argv), \
                mock.patch.object(installer, "enroll", return_value=dict(self.response)), \
                mock.patch.object(installer, "_install_enrollment_config", side_effect=fake_install):
            installer.main()

        self.assertEqual(str(self.root / "client-issuer-ca.pem"), captured["ca_path"])
        self.assertEqual("fixture-ca", captured["ca_text"])
        self.assertEqual("platform-server-ca", ca_file.read_text(encoding="utf-8"))
        self.assertIn(f'ca_cert              = "{ca_file}"', captured["text"])

    def test_replace_staged_config_strips_world_read_bit(self):
        if os.name == "nt":
            self.skipTest("POSIX mode bits only")
        target = self.root / "world-readable.toml"
        staged = self.root / "staged.toml"
        target.write_text("old", encoding="utf-8")
        target.chmod(0o644)
        staged.write_text("new", encoding="utf-8")
        staged.chmod(0o600)
        installer._replace_staged_config(target, staged)
        self.assertEqual(0o640, target.stat().st_mode & 0o777)

        target.chmod(0o640)
        staged.write_text("new2", encoding="utf-8")
        staged.chmod(0o600)
        installer._replace_staged_config(target, staged)
        self.assertEqual(0o640, target.stat().st_mode & 0o777)

    def test_default_cert_paths_follow_output_dir_on_posix(self):
        if os.name == "nt":
            self.skipTest("POSIX default cert dir contract")
        with mock.patch.dict(os.environ, {}, clear=False):
            for key in ("EDR_CA_CERT", "EDR_CLIENT_CERT", "EDR_CLIENT_KEY"):
                os.environ.pop(key, None)
            ca_path, cert_path, key_path = installer._default_cert_paths("/etc/edr-agent/agent.toml")
        self.assertEqual("/etc/edr-agent/certs/ca.pem", ca_path)
        self.assertEqual("/etc/edr-agent/certs/client.pem", cert_path)
        self.assertEqual("/etc/edr-agent/certs/client-key.pem", key_path)


if __name__ == "__main__":
    unittest.main()
