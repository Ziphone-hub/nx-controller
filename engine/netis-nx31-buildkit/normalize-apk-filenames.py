#!/usr/bin/env python3
"""Normalize OpenWrt 25.12 APKv3 filenames using apk adbdump metadata."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


def metadata_from_adb(apk_tool: Path, package_file: Path) -> dict[str, str]:
    result = subprocess.run(
        [str(apk_tool), "adbdump", "--format", "json", str(package_file)],
        check=True, capture_output=True, text=True,
    )
    try:
        data: Any = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{package_file.name}: apk adbdump returned invalid JSON") from exc

    candidates: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            # apk adbdump JSON can wrap package fields in "info"/"pkginfo".
            if (node.get("name") or node.get("pkgname")) and (
                node.get("version") or node.get("pkgver")
            ) and node.get("arch"):
                candidates.append(node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)
    unique = []
    seen = set()
    for item in candidates:
        name = str(item.get("name") or item.get("pkgname") or "")
        version = str(item.get("version") or item.get("pkgver") or "")
        arch = str(item.get("arch") or "")
        key = (name, version, arch)
        if key not in seen:
            seen.add(key)
            unique.append({"name": name, "version": version, "arch": arch})

    if len(unique) != 1:
        raise ValueError(
            f"{package_file.name}: expected one package metadata record from apk adbdump, "
            f"found {len(unique)}"
        )
    meta = unique[0]
    if not meta["name"] or not meta["version"] or not meta["arch"]:
        raise ValueError(f"{package_file.name}: metadata lacks name/version/arch")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk-tool", required=True, type=Path,
                        help="ImageBuilder's staging_dir/host/bin/apk")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--target-arch")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--expect", nargs=2, action="append", metavar=("PACKAGE", "APK"),
                        required=True)
    args = parser.parse_args()

    if not args.apk_tool.is_file() or not args.apk_tool.stat().st_mode & 0o111:
        raise ValueError(f"ImageBuilder apk utility is missing or not executable: {args.apk_tool}")
    args.output_dir.mkdir(parents=True, exist_ok=True)

    seen: set[str] = set()
    versions = []
    for expected_name, source_text in args.expect:
        source = Path(source_text)
        if not source.is_file() or source.stat().st_size == 0:
            raise ValueError(f"downloaded APK is missing or empty: {source}")
        meta = metadata_from_adb(args.apk_tool, source)
        if meta["name"] != expected_name:
            raise ValueError(
                f"{source.name}: expected package '{expected_name}', "
                f"but APK metadata says '{meta['name']}'"
            )
        if args.target_arch and meta["arch"] not in (args.target_arch, "noarch"):
            raise ValueError(f"{source.name}: incompatible package architecture '{meta['arch']}'")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.~-]*", meta["version"]):
            raise ValueError(f"{source.name}: invalid APK version '{meta['version']}'")
        canonical = f'{meta["name"]}-{meta["version"]}.apk'
        if canonical in seen:
            raise ValueError(f"duplicate canonical APK filename: {canonical}")
        seen.add(canonical)
        destination = args.output_dir / canonical
        if destination.exists() and destination.resolve() != source.resolve():
            destination.unlink()
        shutil.copy2(source, destination)
        versions.append(f'{meta["name"]} - {meta["version"]}\n')
        print(
            f'Normalized: {source.name} -> {canonical} '
            f'(package={meta["name"]}, version={meta["version"]}, arch={meta["arch"]})'
        )

    if args.manifest:
        args.manifest.write_text("".join(sorted(versions)), encoding="utf-8")
    print(f"Prepared {len(seen)} local APK packages for ImageBuilder.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", None)
        if detail:
            print(detail, file=sys.stderr)
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
