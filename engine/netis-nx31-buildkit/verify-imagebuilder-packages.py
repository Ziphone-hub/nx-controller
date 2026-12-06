#!/usr/bin/env python3
"""Verify release packages, signed-feed AmneziaWG and ImageBuilder's result."""

import argparse
import json
import re
from pathlib import Path


PACKAGE_LINE = re.compile(r"([A-Za-z0-9][A-Za-z0-9+_.-]*) - (\S+)")
ENGINES = {"podkop-engine", "podkop-engine-full"}


def read_manifest(path: Path) -> dict[str, str]:
    versions = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = PACKAGE_LINE.fullmatch(line.strip())
        if match:
            package, version = match.groups()
            if package in versions and versions[package] != version:
                raise ValueError(f"{path.name}: multiple versions of {package}")
            versions[package] = version
    return versions


def is_amneziawg(package: str) -> bool:
    return "amneziawg" in package


def critical_packages(versions: dict[str, str]) -> dict[str, str]:
    return {package: version for package, version in versions.items()
            if package == "kernel" or "podkop" in package or is_amneziawg(package)}


def verify_amneziawg(
    resolved: dict[str, str], selectors: Path, metadata: Path | None
) -> str:
    selected = (line.partition("#")[0].strip() for line in
                selectors.read_text(encoding="utf-8-sig").splitlines())
    for package in selected:
        if not package.startswith("-") and is_amneziawg(package) and package not in resolved:
            raise ValueError(f"ImageBuilder did not resolve requested {package}")

    installed = {name: version for name, version in resolved.items() if is_amneziawg(name)}
    if not installed:
        return ""
    if metadata is None:
        raise ValueError("AmneziaWG packages resolved without a verified signed feed")
    candidates = json.loads(metadata.read_text(encoding="utf-8"))
    if not isinstance(candidates, list):
        raise ValueError("Invalid AmneziaWG feed package metadata")
    for package, version in installed.items():
        matches = [item for item in candidates if item.get("name") == package
                   and item.get("version") == version]
        if not matches:
            raise ValueError(f"{package} {version} is missing from the verified AmneziaWG feed")
        if package == "kmod-amneziawg":
            dependency = f'kernel={resolved["kernel"]}'
            if not any(dependency in item.get("depends", []) for item in matches):
                raise ValueError(f"{package} {version} does not match {dependency}")
    return f'kernel={resolved["kernel"]}' if "kmod-amneziawg" in installed else ""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preflight", type=Path)
    parser.add_argument("--selectors", required=True, type=Path)
    parser.add_argument("--local-manifest", required=True, type=Path)
    parser.add_argument("--awg-metadata", type=Path)
    parser.add_argument("--final-manifest", type=Path)
    parser.add_argument("--resolved-manifest", type=Path)
    args = parser.parse_args()
    try:
        resolved = read_manifest(args.preflight)
        if "kernel" not in resolved:
            raise ValueError("ImageBuilder manifest is missing the pinned kernel package")
        if ENGINES.issubset(resolved):
            raise ValueError("Both mutually exclusive Podkop engines were resolved")
        for package, version in read_manifest(args.local_manifest).items():
            if resolved.get(package) != version:
                raise ValueError(f"ImageBuilder did not resolve verified release APK {package} {version}")
        dependency = verify_amneziawg(resolved, args.selectors, args.awg_metadata)
        critical = critical_packages(resolved)
        if args.final_manifest:
            actual = read_manifest(args.final_manifest)
            if critical_packages(actual) != critical:
                raise ValueError("Critical package versions differ between preflight and the final firmware")
            if args.resolved_manifest:
                planned = read_manifest(args.resolved_manifest)
                different = [
                    f"{name}: {planned.get(name, 'absent')} -> {actual.get(name, 'absent')}"
                    for name in sorted(planned.keys() | actual.keys())
                    if planned.get(name) != actual.get(name)
                ]
                if different:
                    details = ", ".join(different[:8])
                    raise ValueError(f"{len(different)} package versions differ from preflight: {details}")
                print(f"Final firmware matches all {len(planned)} resolved package versions.")
    except (OSError, ValueError) as error:
        parser.exit(1, f"ERROR: {error}\n")

    print("Verified package versions")
    for package, version in sorted(critical.items()):
        print(f"{package} - {version}")
    if dependency:
        print(f"AmneziaWG kernel dependency: {dependency}")


if __name__ == "__main__":
    main()
