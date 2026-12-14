"""Export the signed NX client packages for one exact OpenWrt release."""

import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ARCH = "aarch64_cortex-a53"
CLIENTS = {"nx-agent", "nx-bpi-connect", "nx-wireguard-openwrt"}
VERSION = r"[0-9][0-9A-Za-z.+~_-]*"


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file: {path.name}")
    return path


def transfer(source, destination):
    shutil.copyfile(regular(source), destination)
    destination.chmod(0o644)


def member_name(name, version, fmt):
    if name not in CLIENTS or not re.fullmatch(VERSION, version):
        raise ValueError("Unexpected client package name or version")
    if fmt == "ipk":
        return f"{name}_{version}_{ARCH}.ipk"
    return f"{name}-{version}.apk"


def parse_ipk(index):
    packages = {}
    for stanza in index.strip().split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            if line.startswith((" ", "\t")):
                continue
            key, separator, value = line.partition(": ")
            if not separator or key in fields:
                raise ValueError("Invalid or duplicate IPK index field")
            fields[key] = value
        name = fields["Package"]
        filename = member_name(name, fields["Version"], "ipk")
        if (fields["Architecture"] != ARCH or fields["Filename"] != filename
                or not re.fullmatch(r"[a-f0-9]{64}", fields["SHA256sum"])
                or name in packages):
            raise ValueError("Unexpected package in signed IPK index")
        packages[name] = (filename, fields["SHA256sum"])
    if set(packages) != CLIENTS:
        raise ValueError("IPK index must contain exactly the three NX client packages")
    return packages


def export_ipk(inputs, signing, host, stage):
    keyname = "nx-packages.pub"
    public = regular(signing / keyname)
    pub = public.read_bytes()
    lines = pub.splitlines()
    if len(lines) != 2 or not lines[0].startswith(b"untrusted comment: "):
        raise ValueError("Expected a single public usign key")
    key = base64.b64decode(lines[1], validate=True)
    if len(key) != 42 or not key.startswith(b"Ed"):
        raise ValueError("Expected a public Ed25519 usign key")
    if pub != regular(inputs / keyname).read_bytes():
        raise ValueError("The IPK public key differs from the builder trust key")
    # opkg-key runs usign against the decompressed Packages.gz stream.
    # Use exactly that stream both to verify the signature and the package digests.
    zipped = regular(inputs / "Packages.gz")
    plain = gzip.decompress(zipped.read_bytes())
    signature = regular(inputs / "Packages.sig")
    subprocess.run([host / "usign", "-V", "-p", public, "-m", "-", "-x", signature],
                   input=plain, check=True)
    packages = parse_ipk(plain.decode("utf-8"))
    if {p.name for p in inputs.glob("*.ipk")} != {n for n, _ in packages.values()}:
        raise ValueError("Local IPKs do not match the signed index")
    for filename, digest in packages.values():
        path = stage / filename
        transfer(inputs / filename, path)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"IPK checksum mismatch: {filename}")
    for path in (public, zipped, signature):
        transfer(path, stage / path.name)


def export_apk(inputs, signing, host, stage):
    apk = host / "apk"
    private = regular(signing / "nx-local-apk.pem")
    if private.stat().st_mode & 0o077:
        raise ValueError("The APK signing key must be owner-only")
    public = regular(inputs / "nx-local-apk.pem")
    expected = subprocess.check_output(["openssl", "pkey", "-in", private, "-pubout"])
    if public.read_bytes() != expected:
        raise ValueError("The APK public key differs from the builder trust key")
    transfer(public, stage / public.name)
    files = sorted(inputs.glob("*.apk"))
    if len(files) != len(CLIENTS):
        raise ValueError("Expected exactly the three NX APKs")
    # Read each package with only this builder's public key in the keyring.
    # mkndx then binds the actual file digests and metadata into the signed index.
    command = [apk, "--no-network", "--keys-dir", stage]
    names = set()
    for source in files:
        package = stage / source.name
        transfer(source, package)
        subprocess.run([*command, "verify", package], check=True)
        info = json.loads(subprocess.check_output([*command, "adbdump", "--format", "json", package]))["info"]
        name = info["name"]
        if (info["arch"] != ARCH or package.name != member_name(name, info["version"], "apk")
                or name in names):
            raise ValueError("Unexpected APK name, architecture or version")
        names.add(name)
    index = stage / "packages.adb"
    subprocess.run([*command, "mkndx", "--sign-key", private, "--output", index,
                    *sorted(stage.glob("*.apk"))], check=True)
    # Some apk versions use verify for package payloads only. Parsing the signed
    # index with adbdump checks the signature and the index's package list.
    entries = json.loads(subprocess.check_output([*command, "adbdump", "--format", "json", index]))["packages"]
    if (len(entries) != len(CLIENTS) or {e["name"] for e in entries} != CLIENTS
            or any(e["arch"] != ARCH or not (stage / member_name(e["name"], e["version"], "apk")).is_file()
                   for e in entries)):
        raise ValueError("Signed APK index differs from the exported client packages")
    index.chmod(0o644)


def build(report, inputs, output, signing):
    info = json.loads(regular(report).read_bytes())
    fmt, release = info["format"], info["version"]
    series = {"ipk": "24.10", "apk": "25.12"}.get(fmt)
    if (not series or not re.fullmatch(re.escape(series) + r"\.[0-9]+", release)
            or info["architecture"] != ARCH or info["target"] != "mediatek/filogic"):
        raise ValueError("Unsupported OpenWrt feed target or release")
    host = Path(info["sdk"]["path"]).resolve(strict=True) / "staging_dir/host/bin"
    inputs = inputs.resolve(strict=True)
    signing = signing.resolve(strict=True)
    output = output.resolve()
    if any(p.is_relative_to(output) or output.is_relative_to(p) for p in (inputs, signing)):
        raise ValueError("Choose a separate output directory for the package repository")
    target = output / "releases" / release / ARCH
    if target.exists() or target.resolve() != target:
        raise ValueError("Release directory already exists or points outside the repository")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".nx-feed-", dir=target.parent) as temp:
        stage = Path(temp) / ARCH
        stage.mkdir()
        if fmt == "ipk":
            export_ipk(inputs, signing, host, stage)
        else:
            export_apk(inputs, signing, host, stage)
        stage.chmod(0o755)
        stage.rename(target)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("report", "inputs", "output", "signing"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    print(build(args.report, args.inputs, args.output, args.signing))
