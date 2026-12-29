"""Offline tests for the release signer, using only temporary keys and an inert RPM."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
SIGNER = SOURCE / "scripts" / "sign_rpm.py"


class SigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        home = root / "gnupg"
        home.mkdir(mode=0o700)
        cls.addClassCleanup(subprocess.run, ["gpgconf", "--homedir", str(home), "--kill", "all"])
        gpg = ["gpg", "--homedir", str(home), "--quiet", "--batch",
               "--pinentry-mode", "loopback", "--passphrase", ""]
        cls.certificates = []
        for name in ("Sign", "Other"):
            uid = f"{name} <{name.lower()}@example.invalid>"
            subprocess.run([*gpg, "--quick-generate-key", uid, "rsa2048", "cert", "0"], check=True)
            listing = subprocess.check_output([*gpg, "--with-colons", "--list-keys", uid], text=True)
            primary = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
            subprocess.run([*gpg, "--quick-add-key", primary, "rsa2048", "sign", "1y"], check=True)
            public = subprocess.check_output([*gpg, "--armor", "--export", primary])
            secret = subprocess.check_output([*gpg, "--armor", "--export-secret-subkeys", primary])
            cls.certificates.append((primary, public, secret))
        cls.full = subprocess.check_output([*gpg, "--armor", "--export-secret-keys", cls.certificates[0][0]])
        spec = root / "fixture.spec"
        spec.write_text("""Name: example
Version: 1
Release: 1.fc44
Summary: Test package
License: MIT
BuildArch: noarch
%description
No runtime scripts.
%install
mkdir -p %{buildroot}/usr/share/example
echo test > %{buildroot}/usr/share/example/file
%files
/usr/share/example/file
""")
        subprocess.run(["rpmbuild", "--define", f"_topdir {root}", "-bb", str(spec)],
                       capture_output=True, check=True)
        cls.original = next((root / "RPMS").rglob("*.rpm")).read_bytes()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "keys").mkdir()
        self.key = self.root / "keys/example.asc"
        fingerprint, public, self.subkey = self.certificates[0]
        self.key.write_bytes(public)
        self.config = {"repository": "example/packages", "site_url": "https://example.invalid",
                       "signing": {"key": "keys/example.asc", "fingerprint": fingerprint},
                       "targets": [{"releasever": "44", "arch": "x86_64"}],
                       "packages": {"example": {"epoch": 0}}}
        self.rpm = self.root / "example-1-1.fc44.noarch.rpm"
        self.rpm.write_bytes(self.original)
        self.tag = "example-v1-1.fc44"
        self.digest = hashlib.sha256(self.original).hexdigest()
        self.output = self.root / "result"

    def invoke(self, secret):
        (self.root / "repository.json").write_text(json.dumps(self.config))
        result = subprocess.run(["python3", str(SIGNER), self.rpm.name, "--tag", self.tag,
                                 "--sha256", self.digest, "--output", self.output.name],
                                cwd=self.root, input=secret, capture_output=True, timeout=30,
                                env=dict(os.environ, TMPDIR=str(self.root)))
        self.assertEqual(self.rpm.read_bytes(), self.original)
        self.assertNotIn(b"PRIVATE KEY BLOCK", result.stdout + result.stderr)
        self.assertFalse(any(p.is_dir() and p.name not in ("keys", "result") for p in self.root.iterdir()))
        return result

    def reject(self, secret, error):
        result = self.invoke(secret)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(error, result.stderr.decode())
        self.assertFalse(self.output.exists())

    def test_subkey_signs_and_only_verified_artifacts_are_exported(self):
        result = self.invoke(self.subkey)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual({p.name for p in self.output.iterdir()}, {self.rpm.name, "SHA256SUMS"})
        rpm = self.output / self.rpm.name
        digest = hashlib.sha256(rpm.read_bytes()).hexdigest()
        self.assertNotEqual(self.digest, digest)
        self.assertEqual((self.output / "SHA256SUMS").read_text(), f"{digest}  {rpm.name}\n")
        # Verify independently against the published certificate.
        db = self.root / "rpmdb"
        db.mkdir()
        cmd = ["rpmkeys", "--dbpath", str(db), "--define", "_keyring rpmdb"]
        subprocess.run([*cmd, "--import", str(self.key)], check=True)
        subprocess.run([*cmd, "--define", "_pkgverify_level signature", "--checksig", str(rpm)],
                       stdout=subprocess.DEVNULL, check=True)

    def test_primary_private_key_is_rejected(self):
        self.reject(self.full, "must stay offline")

    def test_unrelated_signing_subkey_is_rejected(self):
        self.reject(self.certificates[1][2], "Expected one signing subkey")

    def test_wrong_digest_rejected_before_key_import(self):
        self.digest = "0" * 64
        self.reject(b"", "SHA256 mismatch")

    def test_wrong_tag_rejected_before_key_import(self):
        self.tag = "example-v2-1.fc44"
        self.reject(b"", "Unexpected or retired")

    def test_retired_tag_cannot_be_reissued(self):
        self.config["retired_releases"] = [self.tag]
        self.reject(b"", "Unexpected or retired")

    def test_unregistered_rpm_rejected_before_key_import(self):
        self.config["packages"] = {"second": {"epoch": 0}}
        self.reject(b"", "Unregistered package")

    def test_existing_output_is_preserved(self):
        self.output.mkdir()
        marker = self.output / "marker"
        marker.write_text("keep")
        self.assertNotEqual(self.invoke(self.subkey).returncode, 0)
        self.assertEqual(marker.read_text(), "keep")


if __name__ == "__main__":
    unittest.main()
