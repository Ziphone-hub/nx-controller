#!/usr/bin/env python3
"""Check the exact 8X boot chain before collecting a BPI source-build result."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import zlib


BOARD = "bananapi,bpi-r4-pro-8x"
PROFILE = "bananapi_bpi-r4-pro-8x"
VERSION = "25.12.6"
BUILT_PREFIX = f"openwrt-mediatek-filogic-{PROFILE}"
RELEASE_PREFIX = f"bpi-r4-pro-8x-openwrt-{VERSION}"
MIB = 1024 * 1024
BOOT_COMPONENTS = {
    "snand-preloader.bin": (12, 13),
    "snand-bl31-uboot.fip": (13, 19),
    "emmc-preloader.bin": (19, 20),
    "emmc-bl31-uboot.fip": (20, 24),
    "emmc-gpt.bin": (24, 25),
}
SD_SUFFIX = "sdcard.img.gz"
FIT_SUFFIX = "squashfs-sysupgrade.itb"
SHA_LINE = re.compile(r"([0-9a-f]{64}) [ *]([A-Za-z0-9_.-]+)")
RESULT_NAME = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
FW_TRAILER = struct.Struct(">4sIB3xI")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_build_checksums(directory):
    hashes = {}
    for line in (directory / "sha256sums").read_text(encoding="utf-8").splitlines():
        match = SHA_LINE.fullmatch(line)
        if not match:
            continue
        checksum, name = match.groups()
        if name in hashes:
            raise ValueError(f"Duplicate build checksum entry for {name}")
        hashes[name] = checksum
    return hashes


def check_build_file(path, hashes):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError(f"Missing, empty or unsafe build file {path.name}")
    if hashes.get(path.name) != digest(path):
        raise ValueError(f"OpenWrt build checksum mismatch for {path.name}")


def check_profile(path, images, hashes):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["target"] != "mediatek/filogic" or data["version_number"] != VERSION:
        raise ValueError(f"Expected mediatek/filogic OpenWrt {VERSION} profiles")
    if set(data["profiles"]) != {PROFILE}:
        raise ValueError(f"Expected just the {PROFILE} build profile")
    profile = data["profiles"][PROFILE]
    if BOARD not in profile["supported_devices"]:
        raise ValueError(f"Expected exact device in the build metadata: {BOARD}")
    for image in images:
        entries = [item for item in profile["images"] if item["name"] == image.name]
        if len(entries) != 1:
            raise ValueError(f"Expected one profile entry for {image.name}")
        info = entries[0]
        if info["size"] != image.stat().st_size or info["sha256"] != hashes[image.name]:
            raise ValueError(f"Profile metadata does not match {image.name}")


def fit_payload_size(path):
    with path.open("rb") as stream:
        if stream.read(4) != bytes.fromhex("d00dfeed"):
            raise ValueError("The sysupgrade image is missing its FIT header")
        # OpenWrt appends fwtool metadata after the FIT used inside the SD image.
        offset = path.stat().st_size
        metadata = None
        while offset >= FW_TRAILER.size:
            stream.seek(offset - FW_TRAILER.size)
            magic, _crc, kind, size = FW_TRAILER.unpack(stream.read(FW_TRAILER.size))
            if magic != b"FWx0":
                break
            if not FW_TRAILER.size < size < offset:
                raise ValueError("Invalid sysupgrade metadata trailer size")
            offset -= size
            if kind == 1 and metadata is None:
                if size > 1024 * 1024 or size <= FW_TRAILER.size + 8:
                    raise ValueError("Invalid sysupgrade upgrade metadata length")
                stream.seek(offset + 8)
                metadata = json.loads(stream.read(size - FW_TRAILER.size - 8))
            elif kind != 0:
                raise ValueError("Unexpected sysupgrade metadata trailer")
        if not isinstance(metadata, dict):
            raise ValueError("Missing or invalid sysupgrade device metadata")
        aliases = metadata.get("new_supported_devices", metadata.get("supported_devices", []))
        if BOARD not in aliases or metadata["version"]["version"] != VERSION:
            raise ValueError(f"Sysupgrade is not for {BOARD} OpenWrt {VERSION}")
        return offset


def check_sd_chain(sd, fit, boot, payload_size):
    with gzip.open(sd, "rb") as installer:
        installer.seek(512)
        if installer.read(8) != b"EFI PART":
            raise ValueError("Missing SD installer GPT")
        installer.seek(17 * 1024)
        if not installer.read(8).startswith(b"SDMMC"):
            raise ValueError("Missing SD installer BL2")
        installer.seek(6656 * 1024)
        if installer.read(4) != bytes.fromhex("010064aa"):
            raise ValueError("Missing SD installer BL31/U-Boot")
        for suffix, (start, end) in BOOT_COMPONENTS.items():
            component = boot[suffix]
            if component.stat().st_size > (end - start) * MIB:
                raise ValueError(f"Boot component too large for its reserved slot: {component.name}")
            installer.seek(start * MIB)
            blob = component.read_bytes()
            if installer.read(len(blob)) != blob:
                raise ValueError(f"SD installer payload does not match {component.name}")
        installer.seek(25 * MIB)
        env = installer.read(0x40000)
        if len(env) != 0x40000 or zlib.crc32(env[5:]) != int.from_bytes(env[:4], "little"):
            raise ValueError("The SD installer has no valid seeded eMMC U-Boot environment")
        installer.seek(32 * MIB)
        with fit.open("rb") as firmware:
            remaining = payload_size
            while remaining:
                amount = min(MIB, remaining)
                if installer.read(amount) != firmware.read(amount):
                    raise ValueError("SD installer payload does not match its sysupgrade FIT")
                remaining -= amount
        if installer.read(1):
            raise ValueError("Unexpected data after the SD installer firmware payload")


def check_emmc_layout(path, slot_mib):
    sector_size = 512
    data = path.read_bytes()
    header = data[sector_size:2 * sector_size]
    if header[:8] != b"EFI PART":
        raise ValueError("Missing embedded eMMC GPT header")
    header_size, header_crc = struct.unpack_from("<II", header, 12)
    if not 92 <= header_size <= sector_size:
        raise ValueError("Invalid eMMC GPT header length")
    if zlib.crc32(header[:16] + bytes(4) + header[20:header_size]) != header_crc:
        raise ValueError("Invalid eMMC GPT header CRC")
    entries_lba, num_entries, entry_size, entries_crc = struct.unpack_from("<QIII", header, 72)
    start = entries_lba * sector_size
    entries = data[start:start + num_entries * entry_size]
    if entry_size != 128 or len(entries) != num_entries * entry_size or zlib.crc32(entries) != entries_crc:
        raise ValueError("Invalid eMMC GPT partition table")

    sectors_per_mib = MIB // sector_size
    bounds = {
        "production": (32, 32 + slot_mib),
        "production_b": (32 + slot_mib, 32 + 2 * slot_mib),
        "cfgstage": (32 + 2 * slot_mib, 64 + 2 * slot_mib),
    }
    observed = {}
    for offset in range(0, len(entries), entry_size):
        entry = entries[offset:offset + entry_size]
        name = entry[56:128].decode("utf-16le").split("\x00", maxsplit=1)[0]
        if name not in bounds:
            continue
        if name in observed:
            raise ValueError(f"Duplicate eMMC partition {name}")
        start_lba, end_lba = struct.unpack_from("<QQ", entry, 32)
        observed[name] = (start_lba, end_lba + 1)
    if observed != {name: tuple(mib * sectors_per_mib for mib in limits) for name, limits in bounds.items()}:
        raise ValueError(f"Expected two {slot_mib} MiB eMMC system slots and a 32 MiB configuration partition")
    print(f"Verified eMMC GPT: {slot_mib} MiB per system slot and 32 MiB for cfgstage.")


def output_files(directory):
    for path in sorted(directory.rglob("*")):
        name = path.relative_to(directory).as_posix()
        if path.is_symlink() or not RESULT_NAME.fullmatch(name):
            raise ValueError(f"Unsafe output path {name}")
        if path.is_file():
            yield path, name
        elif not path.is_dir():
            raise ValueError(f"Unexpected output entry {name}")


def collect(directory, output, emmc_slot_mib=None):
    hashes = read_build_checksums(directory)
    boot = {suffix: directory / f"{BUILT_PREFIX}-{suffix}" for suffix in BOOT_COMPONENTS}
    sd = directory / f"{BUILT_PREFIX}-{SD_SUFFIX}"
    fit = directory / f"{BUILT_PREFIX}-{FIT_SUFFIX}"
    recovery = directory / f"{BUILT_PREFIX}-initramfs-kernel.bin"
    manifest = directory / f"{BUILT_PREFIX}.manifest"
    profiles = directory / "profiles.json"
    for path in [sd, fit, recovery, manifest, profiles, *boot.values()]:
        check_build_file(path, hashes)

    if emmc_slot_mib is not None:
        check_emmc_layout(boot["emmc-gpt.bin"], emmc_slot_mib)
    check_profile(profiles, (sd, fit), hashes)
    check_sd_chain(sd, fit, boot, fit_payload_size(fit))

    files = {
        f"{RELEASE_PREFIX}-{SD_SUFFIX}": sd,
        f"{RELEASE_PREFIX}-{FIT_SUFFIX}": fit,
        "INSTALLATION.md": Path(__file__).with_name("INSTALLATION.md"),
        f"Reports/{manifest.name}": manifest,
        "Reports/profiles.json": profiles,
        f"Recovery/{recovery.name}": recovery,
        **{f"Recovery/{component.name}": component for component in boot.values()},
    }
    if output.is_symlink():
        raise ValueError("Output directory cannot be a symbolic link")
    existing = list(output_files(output))
    installation = output / "INSTALLATION.md"
    if installation.is_file():
        if installation.read_bytes() != files["INSTALLATION.md"].read_bytes():
            raise ValueError("Output contains a different installation guide")
        del files["INSTALLATION.md"]
    for name in [*files, "sha256sums"]:
        path = output / name
        if path.exists() or path.is_symlink():
            raise ValueError(f"Output already contains {name}")
    for name, source in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, path)
        existing.append((path, name))

    with (output / "sha256sums").open("x", encoding="utf-8", newline="\n") as checksums:
        for path, name in sorted(existing, key=lambda entry: entry[1]):
            checksums.write(f"{digest(path)}  {name}\n")
    print("Verified BPI-R4 Pro 8X SD installation payload, NAND and eMMC boot files, and sysupgrade.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_directory", type=Path)
    parser.add_argument("output_directory", type=Path)
    parser.add_argument("--emmc-slot-mib", type=int)
    args = parser.parse_args()
    try:
        collect(args.bin_directory, args.output_directory, args.emmc_slot_mib)
    except (OSError, EOFError, KeyError, TypeError, ValueError, struct.error, zlib.error) as error:
        parser.exit(1, f"ERROR: Cannot collect BPI-R4 Pro 8X build. {error}\n")


if __name__ == "__main__":
    main()
