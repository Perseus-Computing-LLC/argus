"""`require_fips` / `ARGUS_REQUIRE_FIPS`: an opt-in check that the ledger's cryptography runs in an
OpenSSL FIPS provider (see `argus_ledger.fips`).

These tests run on a machine that is not in FIPS mode, so the real state fails the check; what a
FIPS-mode process reports is stood in for with mocks where a test needs the check to pass. The
check against a real provider is a container run recorded with the release, not a unit test.
"""

import os
import tempfile
import unittest
from unittest import mock

from argus_ledger import AppendOnlyLedger, FipsRequiredError
from argus_ledger import _native, fips

ENV = fips.REQUIRE_FIPS_ENV


_NO_SHA256_CNF = """\
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = evp_properties

[provider_sect]
default = default_sect

[default_sect]
activate = 1

[evp_properties]
default_properties = fips=yes
"""

_NO_SHA256_CHILD = """
import json
import sys
import argus_ledger_native as n
report = n.crypto_backend()
lines = [line for line in open(sys.argv[1], encoding="utf-8").read().split("\\n") if line.strip()]
taken = []
def feed():
    for line in lines:
        taken.append(line)
        yield line
try:
    out = ["ok", [], str(n.verify_lines(feed())["valid"])]
except BaseException as e:
    out = [type(e).__name__, [c.__name__ for c in type(e).__mro__], str(e)[:300]]
print(json.dumps([report["backend"], report["sha256_provider"], len(taken), len(lines)] + out))
"""


def _fips_process(hashlib_mode: "int | None" = 1, cryptography_fips: "bool | None" = True):
    """Patch what this process reports about itself."""
    return mock.patch.multiple(
        fips,
        _hashlib_fips_mode=lambda: hashlib_mode,
        _cryptography_fips=lambda: cryptography_fips,
    )


class RequireFipsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="argus_fips_")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(ENV, None)
        os.environ.pop("ARGUS_LEDGER_PURE_PYTHON", None)
        self.path = os.path.join(self.dir, "ledger.jsonl")

    # -- off by default -------------------------------------------------------------------------

    def test_default_runs_no_check_and_changes_nothing(self):
        with mock.patch.object(fips, "check", side_effect=AssertionError("check must not run")):
            ledger = AppendOnlyLedger(self.path)
            ledger.append("tool.exec", "worker", {"n": 1})
            self.assertTrue(ledger.verify_chain().valid)
        self.assertFalse(fips.required())

    def test_env_values_that_turn_the_check_off_and_on(self):
        for value in ("", "0", "false", "False", "no", "off", " 0 "):
            os.environ[ENV] = value
            self.assertFalse(fips.required(), value)
        for value in ("1", "true", "yes", "on", "enabled", "2", "garbage"):
            os.environ[ENV] = value
            self.assertTrue(fips.required(), value)

    def test_explicit_argument_wins_over_the_environment(self):
        os.environ[ENV] = "1"
        self.assertFalse(fips.required(False))
        AppendOnlyLedger(self.path, require_fips=False)  # no error
        os.environ[ENV] = "0"
        self.assertTrue(fips.required(True))

    # -- refusing on a process that is not in FIPS mode -----------------------------------------

    def test_argument_refuses_when_hashlib_is_not_in_fips_mode(self):
        with _fips_process(hashlib_mode=0):
            with self.assertRaises(FipsRequiredError) as ctx:
                AppendOnlyLedger(self.path, require_fips=True)
        self.assertIn("hashlib does not report FIPS mode", str(ctx.exception))
        self.assertFalse(os.path.exists(self.path))

    def test_environment_refuses_the_same_way(self):
        os.environ[ENV] = "1"
        with _fips_process(hashlib_mode=0):
            with self.assertRaises(FipsRequiredError):
                AppendOnlyLedger(self.path)

    def test_unknown_hashlib_state_is_a_refusal(self):
        with _fips_process(hashlib_mode=None):
            with self.assertRaises(FipsRequiredError) as ctx:
                AppendOnlyLedger(self.path, require_fips=True)
        self.assertIn("unavailable", str(ctx.exception))

    def test_cryptography_backend_outside_fips_mode_is_a_refusal(self):
        with _fips_process(cryptography_fips=False):
            with self.assertRaises(FipsRequiredError) as ctx:
                AppendOnlyLedger(self.path, require_fips=True)
        self.assertIn("cryptography", str(ctx.exception))

    def test_missing_cryptography_is_a_refusal_only_for_ed25519(self):
        with _fips_process(cryptography_fips=None):
            AppendOnlyLedger(self.path, require_fips=True)
            AppendOnlyLedger(self.path, signing_key=b"k" * 32, require_fips=True)
            with self.assertRaises(FipsRequiredError):
                AppendOnlyLedger(self.path, verify_key=b"\x42" * 32, require_fips=True)

    def test_this_machine_reports_its_real_state(self):
        report = fips.status()
        self.assertEqual(
            set(report),
            {"required", "hashlib_fips_mode", "sha256_answers", "cryptography_fips", "openssl_version",
             "ed25519_available", "ecdsa_p384_available", "native"},
        )
        if report["hashlib_fips_mode"] != 1:
            with self.assertRaises(FipsRequiredError):
                AppendOnlyLedger(self.path, require_fips=True)

    def test_the_probes_read_the_process_and_not_a_constant(self):
        """Nothing is patched here. The probes are compared with the sources they are meant to
        read, so a probe that always answered "FIPS" fails on a machine that is not in FIPS mode,
        and one that always answered "not FIPS" fails on a machine that is."""
        import _hashlib

        real_mode = int(_hashlib.get_fips_mode())
        self.assertEqual(fips._hashlib_fips_mode(), real_mode)
        from cryptography.hazmat.backends.openssl.backend import backend

        self.assertEqual(fips._cryptography_fips(), bool(backend._fips_enabled))
        reasons = fips.failures()
        if real_mode != 1:
            self.assertTrue(any("hashlib does not report FIPS mode" in reason for reason in reasons), reasons)
            with self.assertRaises(FipsRequiredError):
                fips.check()
            with self.assertRaises(FipsRequiredError):
                AppendOnlyLedger(self.path, require_fips=True)
            self.assertFalse(os.path.exists(self.path))
        else:
            self.assertFalse(any("hashlib" in reason for reason in reasons), reasons)

    def test_fips_flag_without_a_provider_that_computes_sha256_is_a_refusal(self):
        """OpenSSL's default properties can say ``fips=yes`` while no loaded provider satisfies
        them. Both flags then read "FIPS" and every digest fails; the ledger must not open."""

        def refused(*_args, **_kwargs):
            raise ValueError("[digital envelope routines] unsupported")

        import _hashlib

        with _fips_process(), mock.patch("hashlib.sha256", refused), mock.patch.object(
            _hashlib, "openssl_sha256", refused
        ):
            reasons = fips.failures()
            self.assertEqual(len(reasons), 1, reasons)
            self.assertIn("no loaded OpenSSL provider computes SHA-256", reasons[0])
            self.assertFalse(fips.status()["sha256_answers"])
            with self.assertRaises(FipsRequiredError):
                AppendOnlyLedger(self.path, require_fips=True)
        self.assertFalse(os.path.exists(self.path))

    def test_a_sha256_that_is_not_openssls_is_a_refusal(self):
        import hashlib

        with _fips_process(), mock.patch("hashlib.sha256", lambda data=b"": hashlib.new("sha256", data)):
            reasons = fips.failures()
        self.assertEqual(len(reasons), 1, reasons)
        self.assertIn("not OpenSSL's", reasons[0])

    def test_sha256_answers_on_this_machine(self):
        self.assertIsNone(fips._sha256_problem())
        self.assertTrue(fips.status()["sha256_answers"])

    # -- a process that is in FIPS mode ---------------------------------------------------------

    def test_passing_check_appends_and_verifies_in_python_without_a_fips_extension(self):
        with _fips_process(), mock.patch.object(fips, "native_allowed", return_value=False):
            ledger = AppendOnlyLedger(self.path, signing_key=b"k" * 32, require_fips=True)
            ledger.append("tool.exec", "worker", {"n": 1})
            unsigned = AppendOnlyLedger(os.path.join(self.dir, "u.jsonl"), require_fips=True)
            unsigned.append("tool.exec", "worker", {"n": 1})
            report = unsigned.verify_chain()
        self.assertTrue(report.valid)
        self.assertEqual(report.verifier, "python")

    @unittest.skipUnless(_native.available(), "argus_ledger_native extension not built")
    def test_extension_is_used_only_when_it_reports_the_fips_provider(self):
        plain = AppendOnlyLedger(self.path)
        plain.append("tool.exec", "worker", {"n": 1})
        self.assertEqual(plain.verify_chain().verifier, "native")

        active = dict(_native.crypto_backend(), backend="openssl", fips_provider_active=True)
        inactive = dict(_native.crypto_backend(), fips_provider_active=False)
        with _fips_process():
            ledger = AppendOnlyLedger(self.path, require_fips=True)
            with mock.patch.object(_native, "crypto_backend", return_value=inactive):
                self.assertEqual(ledger.verify_chain().verifier, "python")
            with mock.patch.object(_native, "crypto_backend", return_value=active):
                report = ledger.verify_chain()
        self.assertTrue(report.valid)
        self.assertEqual(report.verifier, "native")

    def test_provider_without_ed25519_is_reported_as_such(self):
        """The RHEL 9 FIPS provider refuses Ed25519, and ``cryptography`` reports that as a
        ``ValueError`` about the key. The requirement names the cause and writes nothing."""
        from cryptography.hazmat.primitives.asymmetric import ed25519

        refuse = mock.Mock(side_effect=ValueError("An Ed25519 public key is 32 bytes long"))
        with _fips_process(), mock.patch.object(ed25519.Ed25519PublicKey, "from_public_bytes", refuse):
            self.assertIs(fips.ed25519_available(), False)
            self.assertIs(fips.status()["ed25519_available"], False)
            self.assertEqual(fips.failures(), [])
            self.assertEqual(len(fips.failures(ed25519=True)), 1)
            with self.assertRaises(FipsRequiredError) as ctx:
                AppendOnlyLedger(self.path, signing_key=b"\x07" * 32, use_ed25519=True, require_fips=True)
            self.assertIn("does not offer Ed25519", str(ctx.exception))
            with self.assertRaises(FipsRequiredError):
                AppendOnlyLedger(self.path, verify_key=b"\x42" * 32, require_fips=True)
            self.assertFalse(os.path.exists(self.path))
            # HMAC-signed and unsigned ledgers do not need the algorithm.
            AppendOnlyLedger(self.path, signing_key=b"k" * 32, require_fips=True).append("tool.exec", "worker", {})
        # Without require_fips the provider's own error is raised unchanged.
        refuse_private = mock.Mock(side_effect=ValueError("An Ed25519 private key is 32 bytes long"))
        with mock.patch.object(ed25519.Ed25519PrivateKey, "from_private_bytes", refuse_private):
            with self.assertRaises(ValueError) as ctx:
                AppendOnlyLedger(self.path, signing_key=b"\x07" * 32, use_ed25519=True)
            self.assertNotIsInstance(ctx.exception, FipsRequiredError)

    def test_the_known_answer_agrees_with_making_a_key(self):
        """True where the provider offers Ed25519, False under a FIPS provider that refuses it;
        either way it agrees with what happens when a key is made."""
        from cryptography.hazmat.primitives.asymmetric import ed25519

        try:
            ed25519.Ed25519PrivateKey.from_private_bytes(b"\x07" * 32).sign(b"")
            offered = True
        except Exception:
            offered = False
        self.assertIs(fips.ed25519_available(), offered)

    @unittest.skipUnless(fips.ed25519_available(), "the active OpenSSL provider does not offer Ed25519")
    def test_provider_with_ed25519_signs_and_verifies(self):
        with _fips_process(), mock.patch.object(fips, "native_allowed", return_value=False):
            ledger = AppendOnlyLedger(self.path, signing_key=b"\x07" * 32, use_ed25519=True, require_fips=True)
            ledger.append("tool.exec", "worker", {"n": 1})
            report = ledger.verify_chain()
        self.assertTrue(report.valid)
        self.assertEqual(report.verifier, "python")


class NativeReportTest(unittest.TestCase):
    @unittest.skipUnless(_native.available(), "argus_ledger_native extension not built")
    def test_extension_reports_its_backend(self):
        report = _native.crypto_backend()
        self.assertIn(report["backend"], ("rustcrypto", "openssl"))
        self.assertEqual(
            set(report),
            {"backend", "openssl_version", "fips_enabled", "sha256_provider", "ed25519_available",
             "ecdsa_p384_available", "fips_provider_active"},
        )
        if report["backend"] == "rustcrypto":
            self.assertIsNone(report["openssl_version"])
            self.assertFalse(report["fips_provider_active"])
        else:
            self.assertTrue(report["openssl_version"].startswith("OpenSSL 3"))
            self.assertEqual(report["fips_provider_active"], fips.native_allowed())

    @unittest.skipUnless(_native.available(), "argus_ledger_native extension not built")
    def test_an_extension_that_cannot_hash_raises_and_does_not_panic(self):
        """A real process, nothing patched: OpenSSL is told to require FIPS while only its default
        provider is loaded, so it has no SHA-256 to give. Given a ledger of two records, the
        ``fips`` extension raises RuntimeError before it takes the first one; the default
        extension does not use OpenSSL and verifies both."""
        import json
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "ledger.jsonl")
            ledger = AppendOnlyLedger(path, require_fips=False)
            ledger.append("tool.exec", "worker", {"n": 1})
            ledger.append("tool.exec", "worker", {"n": 2})
            with open(path, encoding="utf-8") as handle:
                lines = [line for line in handle.read().split("\n") if line.strip()]
            config = os.path.join(folder, "no-sha256.cnf")
            with open(config, "w", encoding="utf-8") as handle:
                handle.write(_NO_SHA256_CNF)
            done = subprocess.run(
                [sys.executable, "-c", _NO_SHA256_CHILD, path],
                env=dict(os.environ, OPENSSL_CONF=config),
                capture_output=True,
                text=True,
                timeout=120,
            )
        self.assertEqual(done.returncode, 0, done.stderr[-800:])
        backend, sha256_provider, taken, total, kind, bases, text = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual((total, len(lines)), (2, 2))
        if backend == "openssl" and sha256_provider is None:
            self.assertEqual(kind, "RuntimeError", text)
            self.assertIn("cannot compute SHA-256", text)
            self.assertNotIn("PanicException", bases)
            self.assertEqual(taken, 0)
        else:
            # The default extension, or a host whose OpenSSL loads its FIPS provider whatever the
            # configuration file lists (then SHA-256 is still there and nothing is refused).
            self.assertEqual((kind, text, taken), ("ok", "True", 2))
        if backend == "openssl" and not _native.crypto_backend()["fips_provider_active"]:
            # On a host that is not in FIPS mode the configuration must have taken SHA-256 away,
            # or the branch above that this test is for did not run.
            self.assertIsNone(sha256_provider)
        # Control: in this process, without that configuration, the same lines verify.
        self.assertTrue(_native._ext.verify_lines(lines)["valid"])

    def test_extension_without_the_report_counts_as_not_fips(self):
        class Old:
            pass

        with mock.patch.object(_native, "_ext", Old()):
            report = _native.crypto_backend()
        self.assertEqual(report["backend"], "rustcrypto")
        self.assertFalse(report["fips_provider_active"])


if __name__ == "__main__":
    unittest.main()
