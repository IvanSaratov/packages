#!/usr/bin/env bash
set -euo pipefail
export HOME=/tmp LC_ALL=C
name=packages-signing-test
rpmfile=$name-0.0.1-1.fc44.noarch.rpm
payload=/usr/share/$name/fixture
db=(--dbpath /tmp/verify-db --define '_keyring rpmdb')

inspect_fixture() {
    local package=$1 identity scripts files
    identity=$(rpm "${db[@]}" -qp --qf '%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}' "$package")
    [[ "$identity" == "$name|0|0.0.1|1.fc44|noarch" ]]
    scripts=$(rpm "${db[@]}" -qp --scripts --triggers --filetriggers "$package")
    [[ -z "$scripts" ]]
    files=$(rpm "${db[@]}" -qp --qf '[%{FILENAMES} %{FILEMODES:perms} %{FILEUSERNAME}:%{FILEGROUPNAME}\n]' "$package")
    [[ "$files" == "$payload -rw-r--r-- root:root" ]]
    rpm2archive -n - < "$package" | tar -xOf - ".$payload" | cmp - <(printf 'RPM signing test\n')
}

if [[ "$1" == build ]]; then
    # Both jobs must produce the same bytes regardless of runner hostname and time.
    export SOURCE_DATE_EPOCH=1704067200
    rpmbuild -bb --quiet --define '_topdir /tmp/build' \
        --define '_buildhost signing-test.invalid' \
        --define 'source_date_epoch_from_changelog 0' \
        --define 'use_source_date_epoch_as_buildtime 1' \
        --define 'clamp_mtime_to_source_date_epoch 1' /smoke/test.spec
    unsigned=/tmp/build/RPMS/noarch/$rpmfile
    rpmkeys --define '_pkgverify_level digest' --checksig "$unsigned"
    inspect_fixture "$unsigned"
    cp "$unsigned" /output/
    exit 0
fi

[[ "$1" == sign && "$2" =~ ^[0-9a-f]{64}$ ]]
cd /tmp
# Keep the pinned certificate and targets. Never register the fixture in the live repository.
python3 - <<'PY'
import json
from pathlib import Path
import shutil

source = Path("/source")
config = json.loads((source / "repository.json").read_text())
config["packages"] = {"packages-signing-test": {"epoch": 0}}
key = Path(config["signing"]["key"])
Path("keys").mkdir()
shutil.copyfile(source / key, key)
Path("repository.json").write_text(json.dumps(config))
PY

# The signer checks the first job's digest again before reading the subkey from stdin.
python3 /source/scripts/sign_rpm.py "/input/$rpmfile" --tag "$name-v0.0.1-1.fc44" \
    --sha256 "$2" --output signed

# Independently verify the signed file in an empty RPM database.
cd signed
sha256sum --check SHA256SUMS
cert=/tmp/keys/RPM-GPG-KEY-ivansaratov
rpmkeys "${db[@]}" --import "$cert"
rpmkeys "${db[@]}" --define '_pkgverify_level all' --checksig "$rpmfile"
# rpmkeys reports the primary fingerprint. Also check the exact signing subkey.
subkey=$(gpg --batch --with-colons --show-keys "$cert" |
    awk -F: '$1=="sub" && $12 ~ /s/ {want=1} $1=="fpr" && want {print $10; want=0}')
[[ "$subkey" =~ ^[0-9A-F]{40}$ ]]
packets=$(rpm "${db[@]}" -qp --qf '[%{OPENPGP}]' "$rpmfile" | base64 -d | gpg --batch --list-packets)
[[ "$packets" == *"(issuer fpr v4 $subkey)"* ]]
inspect_fixture "$rpmfile"
echo "Verified the fixture signed by $subkey. No package was installed or published."
