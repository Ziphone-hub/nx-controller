"""Build a signed, locally installable APK for the LuCI NX Connect installer."""

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


PACKAGE = "luci-app-nx-connect-install"
ARCH = "aarch64_cortex-a53"
DEPENDS = ("busybox", "jshn", "luci-base", "rpcd")


def common_packager():
    path = Path(__file__).with_name("filogic-luci.py")
    spec = importlib.util.spec_from_file_location("filogic_luci", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def package_version(report):
    release = report["version"]
    if not re.fullmatch(r"25\.12\.\d+", release) or report["format"] != "apk":
        raise ValueError("Expected an OpenWrt 25.12 APK bundle")
    if report["architecture"] != ARCH or report["target"] != "mediatek/filogic":
        raise ValueError("Unexpected target or package architecture")
    checked = datetime.fromisoformat(report["checked_at"])
    if checked.tzinfo is None:
        raise ValueError("The package release timestamp requires a timezone")
    checked = checked.astimezone(timezone.utc)
    return f"{release}.{checked:%Y%m%d}.{int(checked.strftime('%H%M%S'))}-r1"


def verify_package(apk, package, keyring, version):
    subprocess.run([apk, "--no-network", "--keys-dir", keyring, "verify", package], check=True)
    data = json.loads(subprocess.check_output([
        apk, "--no-network", "--keys-dir", keyring, "adbdump", "--format", "json", package,
    ]))
    info = data["info"]
    if (info["name"], info["arch"], info["version"]) != (PACKAGE, ARCH, version):
        raise ValueError("Generated package metadata does not match the Filogic release")
    if sorted(info["depends"]) != list(DEPENDS):
        raise ValueError("Generated package dependencies differ from the LuCI installer requirements")
    for directory in data["paths"]:
        for node in [directory, *directory.get("files", [])]:
            acl = node["acl"]
            if (acl["user"], acl["group"]) != ("root", "root"):
                raise ValueError("Generated package contains files owned by a non-root identity")


def build(archive, out, sign_key, apk):
    keypath = sign_key.resolve(strict=True)
    if not keypath.is_file() or keypath.stat().st_mode & 0o077:
        raise ValueError("Use the existing private, owner-only SDK signing key")
    out.mkdir(parents=True, exist_ok=True)
    if keypath.is_relative_to(out.resolve()):
        raise ValueError("Private signing keys must be stored outside the output directory")
    archive = archive.resolve(strict=True)
    common = common_packager()
    with tempfile.TemporaryDirectory(prefix="nx-luci-apk-") as workdir:
        work = Path(workdir)
        payload = work / "root"
        payload.mkdir(mode=0o755)
        payload.chmod(0o755)
        report = common.prepare_payload(archive, payload)
        version = package_version(report)
        public = subprocess.check_output(["openssl", "pkey", "-in", keypath, "-pubout"])
        if public != (payload / common.PAYLOAD / "nx-local-apk.pem").read_bytes():
            raise ValueError("Signing key does not match the public key in the offline package bundle")
        keyring = work / "trusted"
        keyring.mkdir(mode=0o700)
        public_name = "nx-connect-" + hashlib.sha256(public).hexdigest()[:16] + ".pem"
        (keyring / public_name).write_bytes(public)

        (work / "preinst").write_text(common.preinst(report["version"]), encoding="utf-8")
        (work / "postinst").write_text(common.POSTINST, encoding="utf-8")
        (work / "prerm").write_text(common.PRERM, encoding="utf-8")
        name = f"NX-Connect-LuCI-{report['version']}.apk"
        output = work / name
        # A user namespace presents the unprivileged builder as root:root in
        # archive metadata without changing filesystem ownership on the host.
        prefix = ["unshare", "--user", "--map-root-user", "--"] if os.getuid() else []
        subprocess.run([
            *prefix, apk, "mkpkg", "--info", f"name:{PACKAGE}", "--info", f"version:{version}",
            "--info", f"arch:{ARCH}", "--info", "description:Install NX Connect via LuCI on OpenWrt Filogic",
            "--info", "depends:" + " ".join(DEPENDS), "--script", f"pre-install:{work}/preinst",
            "--script", f"pre-upgrade:{work}/preinst", "--script", f"post-install:{work}/postinst",
            "--script", f"post-upgrade:{work}/postinst", "--script", f"pre-deinstall:{work}/prerm",
            "--script", f"post-deinstall:{work}/postinst",
            "--files", payload, "--sign-key", keypath, "--output", output,
        ], check=True)
        verify_package(apk, output, keyring, version)

        with tempfile.TemporaryDirectory(dir=out, prefix=".nx-luci-") as staging:
            stage = Path(staging)
            shutil.copyfile(output, stage / name)
            (stage / name).chmod(0o600)
            (stage / public_name).write_bytes(public)
            (stage / public_name).chmod(0o644)
            with output.open("rb") as stream:
                checksum = hashlib.file_digest(stream, "sha256").hexdigest()
            checksum_name = name + ".sha256"
            (stage / checksum_name).write_text(f"{checksum}  {name}\n", encoding="ascii", newline="\n")
            for entry in (public_name, checksum_name, name):
                (stage / entry).replace(out / entry)
        print(f"LuCI APK for OpenWrt {report['version']}: {name} (trust key {public_name})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sign-key", type=Path, required=True)
    parser.add_argument("--apk", default="apk", help="Path to the host apk from the OpenWrt SDK")
    args = parser.parse_args()
    build(args.archive, args.output, args.sign_key, args.apk)
