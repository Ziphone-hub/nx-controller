#!/usr/bin/env python3
"""Verify that installed BPI APKs match the signed local source-build index."""

import argparse
import csv
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


def verify_packages(source: Path, rootfs: Path, report: Path) -> None:
    host_bin = source / "staging_dir/host/bin"
    index = (source / "staging_dir/packages/mediatek/packages.adb").resolve(strict=True)
    if not index.is_file():
        raise ValueError(f"{index}: missing local APK index")
    repository = f"file://{index}"
    with TemporaryDirectory() as keys:
        shutil.copyfile(source / "public-key.pem", Path(keys) / "public-key.pem")
        installed = json.loads(subprocess.check_output(
            [
                host_bin / "fakeroot", host_bin / "apk", "--root", rootfs,
                "--keys-dir", keys, "--repositories-file", "/dev/null",
                "--repository", repository, "--no-network", "--no-cache",
                "--no-logfile", "query", "--format", "json",
                "--fields", "name,version,repositories", "--installed", "*",
            ],
            text=True,
        ))
    if not installed:
        raise ValueError("the installed APK database is empty")
    rows = []
    for package in installed:
        # APK reports a repository only for the same package identity, not merely
        # another candidate with the same package name or version.
        name, version = package["name"], package["version"]
        repositories = package.get("repositories", [])
        if repository not in repositories:
            raise ValueError(f"{name} {version}: installed APK does not match the local source-build index")
        rows.append((name, version, "local-source-build-index"))
    with report.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, dialect="excel-tab", lineterminator="\n")
        writer.writerow(("package", "version", "origin"))
        writer.writerows(sorted(rows))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("rootfs", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        verify_packages(args.source, args.rootfs, args.report)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ERROR: BPI source package provenance: {error}\n")


if __name__ == "__main__":
    main()
