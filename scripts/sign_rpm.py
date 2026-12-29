#!/usr/bin/env python3
"""Sign one reviewed RPM with a signing subkey while the primary key stays offline."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from build_repository import (MAX_RPM, SAFE_PART, load_config, rpm_identity,
                              trusted_keyring, verify_rpm)


def import_subkey(home, fingerprint):
    # stdin is the only secret input. Keep secret-import diagnostics out of CI logs.
    gpg = ("gpg", "--batch", "--no-tty", "--homedir", str(home))
    subprocess.run([*gpg, "--pinentry-mode", "error", "--import"], check=True,
                   stdin=sys.stdin.buffer, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    listing = subprocess.check_output([*gpg, "--with-colons", "--list-secret-keys"],
                                      text=True, stderr=subprocess.DEVNULL)
    primary, signing = [], []
    record = None
    for line in listing.splitlines():
        fields = line.split(":")
        if fields[0] in ("sec", "ssb"):
            record = fields
        elif fields[0] == "fpr" and record is not None:
            # GnuPG field 15 marks missing secret material (#) or a local secret (+).
            if record[0] == "sec":
                if record[14] != "#":
                    raise ValueError("Primary secret key must stay offline")
                primary.append(fields[9])
            elif record[14] == "+":
                if "s" not in record[11] or record[1] in ("e", "r", "d", "i"):
                    raise ValueError("Expected an active signing subkey only")
                signing.append(fields[9])
            record = None
    if primary != [fingerprint] or len(signing) != 1:
        raise ValueError("Expected one signing subkey for the configured certificate")
    return signing[0]


def check_input(package, config, ring_args, tag):
    identity = rpm_identity(package, ring_args)
    name, epoch, version, release, arch = identity.split("|")
    policy = config["packages"].get(name)
    if policy is None or str(policy.get("epoch", 0)) != epoch:
        raise ValueError("Unregistered package or unexpected epoch")
    if (not SAFE_PART.fullmatch(version) or not re.fullmatch(r"[A-Za-z0-9._+]+\.fc[0-9]+", release)
            or not any(release.endswith(".fc" + t["releasever"]) and arch in ("noarch", t["arch"])
                       for t in config["targets"])):
        raise ValueError("Unsupported version, release or architecture")
    if tag != f"{name}-v{version}-{release}" or tag in config.get("retired_releases", []):
        raise ValueError("Unexpected or retired release tag")
    if package.name != f"{name}-{version}-{release}.{arch}.rpm":
        raise ValueError("RPM filename does not match its metadata")
    return identity


def sign(args):
    root, config = load_config(args.config)
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("Output directory must not already exist")
    if (args.rpm.is_symlink() or not args.rpm.is_file()
            or not 0 < args.rpm.stat().st_size <= MAX_RPM):
        raise ValueError("Expected a regular RPM file")
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        work = Path(tmp).resolve()
        result = work / "signed"
        result.mkdir()
        package = result / args.rpm.name
        shutil.copyfile(args.rpm, package)
        if hashlib.sha256(package.read_bytes()).hexdigest() != args.sha256:
            raise ValueError("SHA256 mismatch before signing")
        ring_args = trusted_keyring(root, config, work)
        identity = check_input(package, config, ring_args, args.tag)
        with tempfile.TemporaryDirectory(prefix="rpm-sign-") as home:
            try:
                subkey = import_subkey(home, config["signing"]["fingerprint"])
                subprocess.run(["rpmsign", "--define", "_openpgp_sign gpg", "--define",
                                f"_openpgp_sign_id {subkey}!", "--resign", str(package)],
                               env={"PATH": os.environ["PATH"], "GNUPGHOME": home, "HOME": home},
                               stdin=subprocess.DEVNULL, check=True, timeout=60)
            finally:
                subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        verify_rpm(package, ring_args)
        if rpm_identity(package, ring_args) != identity:
            raise ValueError("RPM identity changed during signing")
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        (result / "SHA256SUMS").write_text(f"{digest}  {package.name}\n")
        result.rename(args.output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rpm", type=Path)
    parser.add_argument("--tag", required=True, help="Destination release tag in packages")
    parser.add_argument("--sha256", required=True, help="Expected SHA256 of the verified input")
    parser.add_argument("--config", type=Path, default=Path("repository.json"))
    parser.add_argument("--output", type=Path, required=True, help="New directory for the RPM and SHA256SUMS")
    options = parser.parse_args()
    if sys.stdin.isatty():
        parser.error("Supply the signing subkey via stdin")
    try:
        sign(options)
    except (OSError, ValueError, subprocess.SubprocessError, RuntimeError) as exc:
        sys.exit(f"Signing failed: {exc}")
