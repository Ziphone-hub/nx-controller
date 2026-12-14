#!/usr/bin/env python3
"""Prepare an authenticated Filogic SDK and reference rootfs for one package build."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
OPENWRT = "https://downloads.openwrt.org/releases/"
GO_DOWNLOADS = "https://go.dev/dl/"
TARGET = "mediatek/filogic"
ARCH = "aarch64_cortex-a53"
# OpenWrt Build System (Nitrokey3), used for the 24.10 and 25.12 release manifests.
GPG_PRIMARY = "8A8BC12F46B836C0F9CDB36F1D53D1877742E911"
KEY_URL = "https://raw.githubusercontent.com/openwrt/keyring/master/gpg/0x1D53D1877742E911.asc"
REVIEWED = {"ipk": "24.10.8", "apk": "25.12.6"}
COMPONENTS = ("nx-agent", "nx-wireguard-openwrt", "nx-bpi-connect")


class MissingTarget(ValueError):
    """The published patch release does not provide our target or required assets."""


def log(*parts):
    print(*parts, file=sys.stderr, flush=True)


def fetch(url, destination):
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "NX-Connect-Builder"})
            with urllib.request.urlopen(request, timeout=60) as response:
                if not response.geturl().startswith("https://"):
                    raise ValueError(f"Insecure redirect from {url}")
                with destination.open("wb") as stream:
                    shutil.copyfileobj(response, stream)
            return
        except urllib.error.HTTPError as error:
            if error.code not in (408, 429, 500, 502, 503, 504) or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == 2:
                raise
        time.sleep(2**attempt)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified_file(url, name, digest, cache, legacy=()):
    target = cache / name
    for candidate in (target, *legacy):
        if candidate.is_file() and sha256(candidate) == digest:
            return candidate
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as handle:
        temporary = Path(handle.name)
    try:
        log("Download", name)
        fetch(url, temporary)
        if sha256(temporary) != digest:
            raise ValueError(f"SHA-256 mismatch: {name}")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    return target


def versions(index, series):
    found = set(re.findall(r'href=["\'](' + re.escape(series) + r'\.[0-9]+)/?["\']', index))
    if not found:
        raise ValueError(f"No stable OpenWrt releases in {series}")
    return sorted(found, key=lambda version: int(version.rsplit(".", 1)[1]), reverse=True)


def manifest(directory, version):
    base = f"{OPENWRT}{version}/targets/{TARGET}/"
    sums = directory / "sha256sums"
    signature = directory / "sha256sums.asc"
    fetch(base + sums.name, sums)
    fetch(base + signature.name, signature)
    command = ["gpgv", "--homedir", str(directory), "--keyring", str(directory / "release.gpg"),
               "--status-fd", "1", str(signature), str(sums)]
    status = subprocess.check_output(command, text=True)
    if not any(line.startswith("[GNUPG:] VALIDSIG ") and line.split()[-1] == GPG_PRIMARY
               for line in status.splitlines()):
        raise ValueError("Unexpected OpenWrt release signature")
    entries = {}
    for line in sums.read_text().splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})\s+\*?([^\s]+)", line)
        if match:
            digest, name = match.groups()
            if name in entries:
                raise ValueError(f"Ambiguous signed manifest entry: {name}")
            entries[name] = digest
    return base, entries


def release_info(directory, version):
    base, entries = manifest(directory, version)
    names = [name for name in entries if re.fullmatch(
        rf"openwrt-sdk-{re.escape(version)}-mediatek-filogic_gcc-[0-9.]+_musl\.Linux-x86_64\.tar\.(?:xz|zst)",
        name)]
    if len(names) != 1 or not {"profiles.json", "feeds.buildinfo"} <= entries.keys():
        raise MissingTarget(f"OpenWrt {version} lacks a unique x86_64 SDK or target metadata")
    for name in ("profiles.json", "feeds.buildinfo"):
        fetch(base + name, directory / name)
        if sha256(directory / name) != entries[name]:
            raise ValueError(f"Release metadata checksum mismatch: {name}")
    profiles = json.loads((directory / "profiles.json").read_bytes())
    if profiles.get("target") != TARGET or profiles.get("arch_packages") != ARCH or profiles.get("version_number") != version:
        raise ValueError("Target, architecture or version in signed profiles.json does not match the release")
    profile = profiles.get("profiles", {}).get("netis_nx31", {})
    images = [item for item in profile.get("images", []) if item.get("type") == "sysupgrade" and
              item.get("filesystem") == "squashfs" and item.get("name") ==
              f"openwrt-{version}-mediatek-filogic-netis_nx31-squashfs-sysupgrade.itb"]
    if len(images) != 1 or "netis,nx31" not in profile.get("supported_devices", []):
        raise MissingTarget(f"OpenWrt {version} lacks the NX31 reference filesystem")
    image = images[0]
    if image["sha256"] != entries.get(image["name"]):
        raise ValueError("Signed image and profile checksums disagree")
    kernel = profiles["linux_kernel"]
    abi = f"{kernel['version']}-{kernel['release']}-{kernel['vermagic']}"
    if not re.fullmatch(r"[0-9.]+-[0-9]+-[a-f0-9]{32}", abi):
        raise MissingTarget(f"Unsupported kernel ABI format for {version}")
    feeds = (directory / "feeds.buildinfo").read_text()
    ref = re.search(r"^src-git(?:-full)? packages https://(?:git\.openwrt\.org/feed/packages|github\.com/openwrt/packages)(?:\.git)?\^([a-f0-9]{40})$", feeds, re.M)
    if not ref:
        raise MissingTarget(f"No pinned packages feed in {version}")
    return {"version": version, "target_url": base, "target": TARGET, "architecture": ARCH, "kernel_abi": abi,
            "sdk": {"name": names[0], "sha256": entries[names[0]]},
            "rootfs": {"name": image["name"], "sha256": image["sha256"]},
            "packages_feed_commit": ref[1], "signature_fingerprint": GPG_PRIMARY}


def select_release(fmt, available, inspect, *, baseline=False):
    latest, reviewed = available[0], REVIEWED[fmt]
    if baseline:
        if reviewed not in available:
            raise MissingTarget(f"Hardware-tested OpenWrt {reviewed} is absent from the official release index")
        reason = "Requested the last hardware-tested release after dependency incompatibility" if latest != reviewed else None
        return inspect(reviewed), reason
    try:
        return inspect(latest), None
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        reason = f"Target metadata unavailable for OpenWrt {latest} (HTTP 404)"
    except MissingTarget as error:
        reason = str(error)
    if latest == reviewed or reviewed not in available:
        raise MissingTarget(reason)
    log(reason, "Using hardware-tested release", reviewed)
    return inspect(reviewed), reason


def unpack_release(info, stage, cache):
    legacy = Path.home() / "OpenWrt-Builder-work/nx-standalone-sdk"
    sdk, stock = info["sdk"], info["rootfs"]
    archive = verified_file(info["target_url"] + sdk["name"], sdk["name"], sdk["sha256"], cache,
                            [legacy / sdk["name"]])
    subprocess.run(["tar", "-xf", archive, "-C", stage], check=True)
    sdk_dir = stage / sdk["name"].rsplit(".tar.", 1)[0]
    # Keep private link and any subsequent SDK modification inside this build.
    sdk["path"] = str(sdk_dir)
    config_log = stage / "sdk-defconfig.log"
    with config_log.open("w") as log_file:
        result = subprocess.run(["make", "-C", sdk_dir, "defconfig"], stdin=subprocess.DEVNULL,
                                stdout=log_file, stderr=subprocess.STDOUT)
    if result.returncode:
        # The launcher removes its temporary SDK on exit. Keep the actual make
        # diagnostic in the persistent build log, omitting local workspace paths.
        lines = config_log.read_text(errors="replace").replace(str(stage), "<sdk-work>").splitlines()
        details = "\n".join(lines[-20:])[-3000:]
        raise ValueError(f"SDK defconfig failed (exit {result.returncode}):\n{details}")
    image = verified_file(info["target_url"] + stock["name"], stock["name"], stock["sha256"], cache,
                          [legacy / "validation" / ("stock-" + info["version"]) / stock["name"]])
    offset = int(subprocess.check_output(["fdtget", "-t", "u", image, "/images/rootfs-1", "data-position"]))
    with image.open("rb") as stream:
        stream.seek(offset)
        if stream.read(4) != b"hsqs":
            raise ValueError("Reference image FIT does not point to a SquashFS rootfs")
    root = stage / "rootfs"
    subprocess.run(["unsquashfs", "-no-progress", "-processors", "2", "-excludes",
                    "-o", str(offset), "-d", root, image, "dev/console"],
                   check=True, stdout=sys.stderr)
    stock["path"] = str(root)


def go_tooling(info, stage, cache):
    # Both NX executables build with this module's compatible host compiler series.
    minimum = re.search(r"^go (\d+\.\d+)\.(\d+)$", (ROOT / "nx-controller/go.mod").read_text(), re.M)
    if not minimum:
        raise ValueError("Missing supported Go module version")
    index = stage / "go-releases.json"
    fetch(GO_DOWNLOADS + "?mode=json&include=all", index)
    releases = [entry for entry in json.loads(index.read_bytes()) if entry.get("stable") and
                re.fullmatch(r"go\d+\.\d+\.\d+", entry["version"])]
    releases.sort(key=lambda e: tuple(map(int, e["version"][2:].split("."))), reverse=True)
    selected = next((entry for entry in releases if entry["version"].startswith("go" + minimum[1] + ".") and
                     int(entry["version"].rsplit(".", 1)[1]) >= int(minimum[2])), None)
    if not selected:
        raise ValueError(f"Official Go catalog has no compatible go{minimum[1]}.x toolchain")
    version = selected["version"]
    name = f"{version}.linux-amd64.tar.gz"
    asset, = [f for f in selected["files"] if f["filename"] == name and f["kind"] == "archive"]
    if not re.fullmatch(r"[a-f0-9]{64}", asset["sha256"]):
        raise ValueError("Missing Go toolchain checksum")
    archive = verified_file(GO_DOWNLOADS + name, name, asset["sha256"], cache)
    subprocess.run(["tar", "-xf", archive, "-C", stage], check=True)
    binary = stage / "go/bin/go"
    if subprocess.check_output([binary, "env", "GOVERSION"], text=True, cwd=stage,
                               env=dict(os.environ, GOENV="off", GOTOOLCHAIN="local")).strip() != version:
        raise ValueError("Go toolchain reported a different version")
    # The NX package recipes include only golang-values.mk. Fetch the exact upstream
    # recipe referenced by the OpenWrt build's signed feeds.buildinfo.
    recipe = stage / "golang"
    recipe.mkdir()
    url = f"https://raw.githubusercontent.com/openwrt/packages/{info['packages_feed_commit']}/lang/golang/golang-values.mk"
    fetch(url, recipe / "golang-values.mk")
    info["go"] = {"latest": releases[0]["version"], "version": version, "binary": str(binary),
                  "sha256": asset["sha256"], "recipe": str(recipe), "recipe_url": url,
                  "recipe_sha256": sha256(recipe / "golang-values.mk")}
    log("Go latest:", releases[0]["version"], "compatible module series:", minimum[1], "selected:", version)


def run(fmt, work, report, cache, *, baseline=False):
    stage = work.resolve()
    stage.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    meta = stage / "release-metadata"
    meta.mkdir(mode=0o700)
    log("Checking stable OpenWrt releases and signed Filogic metadata for", fmt)
    fetch(OPENWRT, meta / "releases.html")
    series = REVIEWED[fmt].rsplit(".", 1)[0]
    available = versions((meta / "releases.html").read_text(), series)
    fetch(KEY_URL, meta / "openwrt.asc")
    subprocess.run(["gpg", "--homedir", meta, "--batch", "--dearmor", "--output", meta / "release.gpg",
                    meta / "openwrt.asc"], check=True)
    info, fallback = select_release(fmt, available, lambda version: release_info(meta, version), baseline=baseline)
    info.update(format=fmt, latest=available[0], baseline=REVIEWED[fmt], fallback_reason=fallback,
                checked_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    log("OpenWrt latest:", available[0], "selected:", info["version"], "kernel ABI:", info["kernel_abi"])
    info["nx_sources"] = {}
    for name in COMPONENTS:
        data = (ROOT / "engine/netis-nx31-buildkit/package" / name / "Makefile").read_text()
        version = re.search(r"^PKG_VERSION:=([\w.~-]+)$", data, re.M)
        revision = re.search(r"^PKG_RELEASE:=(\d+)$", data, re.M)
        if not version or not revision:
            raise ValueError(f"{name}: missing source package version")
        info["nx_sources"][name] = f"{version[1]}-r{revision[1]}"
    log("NX source recipes:", ", ".join(f"{n} {v}" for n, v in info["nx_sources"].items()))
    unpack_release(info, stage, cache)
    go_tooling(info, stage, cache)
    report.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=report.parent, encoding="utf-8", delete=False) as handle:
        json.dump(info, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    Path(handle.name).replace(report)
    print(info["version"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("format", choices=REVIEWED)
    parser.add_argument("--work", type=Path, required=True, help="private build-specific Linux directory")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--baseline", action="store_true", help="use the last hardware-tested patch release")
    parser.add_argument("--cache", type=Path, default=Path(os.environ.get("XDG_CACHE_HOME", Path.home()/".cache"))/"nx-connect/downloads")
    args = parser.parse_args()
    try:
        run(args.format, args.work, args.report, args.cache, baseline=args.baseline)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"NX Connect release check failed: {error}\n")
