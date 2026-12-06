#!/usr/bin/env python3
"""Read and validate an editable package selection for either build mode."""
import argparse
from pathlib import Path
import re

SELECTOR = re.compile(r"-?[A-Za-z0-9][A-Za-z0-9+_.-]*")
CORE = {"base-files", "kernel", "libc"}
PODKOP_ENGINES = {"podkop-engine", "podkop-engine-full"}


def read_selectors(path: Path) -> list[str]:
    selectors: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        selector = line.partition("#")[0].strip()
        if not selector:
            continue
        if not SELECTOR.fullmatch(selector):
            raise ValueError(f"line {number}: invalid package selector {selector!r}")
        name = selector.removeprefix("-")
        if selector.startswith("-") and name in CORE:
            raise ValueError(f"line {number}: {name} is required by OpenWrt")
        if name in selectors:
            raise ValueError(
                f"line {number}: {selector} duplicates or conflicts with {selectors[name]}"
            )
        selectors[name] = selector
    if PODKOP_ENGINES.issubset(selectors.values()):
        raise ValueError("choose one Podkop engine: podkop-engine or podkop-engine-full")
    return list(selectors.values())


def check_manifest(selectors: list[str], manifest: Path, *, check_requests: bool) -> None:
    installed = set()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        name, separator, version = line.strip().partition(" - ")
        if separator and version and SELECTOR.fullmatch(name) and not name.startswith("-"):
            installed.add(name)
    if not installed:
        raise ValueError(f"no package records found in {manifest.name}")
    retained = sorted(selector[1:] for selector in selectors
                      if selector.startswith("-") and selector[1:] in installed)
    issues = []
    if retained:
        issues.append("excluded packages are still installed: " + ", ".join(retained))
    if check_requests:
        missing = sorted(selector for selector in selectors
                         if not selector.startswith("-") and selector not in installed)
        if missing:
            issues.append("requested packages are missing: " + ", ".join(missing))
    if issues:
        raise ValueError(". ".join(issues))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", type=Path,
                        default=Path(__file__).with_name("packages.txt"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--selectors", action="store_true",
                      help="emit normalized selectors, one per line")
    mode.add_argument("--exclusions-against", type=Path,
                      help="verify exclusions in an ImageBuilder manifest with STRIP_ABI=1")
    mode.add_argument("--selection-against", type=Path,
                      help="verify all selectors against the source rootfs package manifest")
    args = parser.parse_args()
    try:
        selectors = read_selectors(args.path)
        manifest = args.exclusions_against or args.selection_against
        if manifest:
            check_manifest(selectors, manifest, check_requests=bool(args.selection_against))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"ERROR: package list: {exc}\n")
    if args.exclusions_against:
        print("ImageBuilder manifest confirms the requested exclusions.")
    elif args.selection_against:
        print("Source rootfs manifest confirms the requested packages and exclusions.")
    elif args.selectors:
        for selector in selectors:
            print(selector)
    else:
        excluded = sum(selector.startswith("-") for selector in selectors)
        print(f"Package selection validated: {len(selectors) - excluded} requests, "
              f"{excluded} exclusions.")


if __name__ == "__main__":
    main()
