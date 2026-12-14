"""Wrap a verified NX Connect offline bundle in a locally installable LuCI app."""

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile


PACKAGE_NAME = "luci-app-nx-connect-install"
TEMPLATES = Path(__file__).with_name("luci")
CONTENT = {
    "install-acl.json": ("usr/share/rpcd/acl.d/luci-app-nx-connect-install.json", 0o644),
    "install-menu.json": ("usr/share/luci/menu.d/luci-app-nx-connect-install.json", 0o644),
    "install-view.js": ("www/luci-static/resources/view/nx-connect/install.js", 0o644),
    "install-rpc": ("usr/libexec/rpcd/nx-connect-install", 0o755),
    "install-worker": ("usr/libexec/nx-connect-install", 0o755),
    "install-init": ("etc/init.d/nx-connect-install", 0o755),
}
BASE = "usr/share/nx-connect-install"
PAYLOAD = BASE + "/payload"

# Graceful reload makes the new RPC plugin and ACL visible to the LuCI session.
# Detach its descriptors so LuCI's package installation request can finish.
POSTINST = """#!/bin/sh
[ -z "${IPKG_INSTROOT:-}" ] || exit 0
rm -f /tmp/luci-indexcache*
(sleep 2; /etc/init.d/rpcd reload) </dev/null >/dev/null 2>&1 &
exit 0
"""

PRERM = """#!/bin/sh
[ -z "${IPKG_INSTROOT:-}" ] || exit 0
run=/var/run/nx-connect-install
if [ -d "$run" ] && command -v flock >/dev/null; then
    exec 7>"$run/request.lock"
    exec 9>"$run/worker.lock"
    if ! flock -n 7 || ! flock -n 9; then
        echo 'NX Connect installation is active. Wait for it to finish.' >&2
        exit 1
    fi
fi
/etc/init.d/nx-connect-install stop >/dev/null 2>&1 || :
rm -f "$run/queued" "$run/log"
if [ "${PKG_UPGRADE:-0}" != 1 ]; then
    rm -f /etc/nx-connect-install/state
    rmdir /etc/nx-connect-install 2>/dev/null || :
fi
rm -f /tmp/luci-indexcache*
exit 0
"""

def preinst(release):
    if not re.fullmatch(r"\d+\.\d+\.\d+", release):
        raise ValueError("Invalid OpenWrt release")
    return f"""#!/bin/sh
[ -z "${{IPKG_INSTROOT:-}}" ] || exit 0
. /etc/openwrt_release || exit 1
if [ "$DISTRIB_RELEASE" != "{release}" ] || [ "$DISTRIB_TARGET" != mediatek/filogic ] || [ "$DISTRIB_ARCH" != aarch64_cortex-a53 ]; then
    echo 'This NX Connect installer requires OpenWrt {release} mediatek/filogic (aarch64_cortex-a53).' >&2
    exit 1
fi
"""


def _write(path, content, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        content = content.encode()
    path.write_bytes(content)
    path.chmod(mode)


def prepare_payload(archive: Path, root: Path) -> dict:
    """Create the shared package data tree in an empty staging directory."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise ValueError("Use an empty LuCI package staging directory")
    archive = Path(archive)
    destination = root / PAYLOAD
    owned = set()
    total = 0
    with tarfile.open(archive, "r:gz") as src:
        for item in src:
            path = PurePosixPath(item.name)
            if (not item.isfile() or not path.parts or path.parts[0] != "nx-bpi-connect"
                    or len(path.parts) < 2 or ".." in path.parts or "\\" in item.name
                    or not re.fullmatch(r"[a-zA-Z0-9._+~/:-]+", item.name)):
                raise ValueError("Unexpected offline archive member")
            relative = path.relative_to("nx-bpi-connect")
            if relative in owned or any(":" in part for part in relative.parts):
                raise ValueError("Duplicate or invalid offline archive path")
            owned.add(relative)
            total += item.size
            if total > 256 * 1024 * 1024 or len(owned) > 2048:
                raise ValueError("Offline package archive exceeds the supported size")
            target = destination.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with src.extractfile(item) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output)
            target.chmod(0o600)
    info = json.loads((destination / "versions.json").read_bytes())
    fmt, version = info["format"], info["version"]
    if (fmt not in ("ipk", "apk") or not re.fullmatch(r"\d+\.\d+\.\d+", version)
            or info.get("target") != "mediatek/filogic" or info.get("architecture") != "aarch64_cortex-a53"
            or (destination / f"{fmt}.release").read_text().strip() != version):
        raise ValueError("Unexpected offline release or target")
    for required in ("SHA256SUMS", "install.sh", "packages/kernel.version"):
        if not (destination / required).is_file():
            raise ValueError(f"Missing required input: {required}")
    expected = {}
    for line in (destination / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            raise ValueError("Invalid bundle checksum entry")
        key = PurePosixPath(match[2])
        if key in expected or key not in owned:
            raise ValueError("Unexpected or duplicate entry in bundle checksum list")
        expected[key] = match[1]
    if set(expected) != owned - {PurePosixPath("SHA256SUMS")}:
        raise ValueError("Incomplete bundle checksums")
    for key, digest in expected.items():
        if hashlib.sha256(destination.joinpath(*key.parts).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Offline payload checksum mismatch: {key}")
    for name, (relative, mode) in CONTENT.items():
        _write(root / relative, (TEMPLATES / name).read_text(encoding="utf-8"), mode)
    bundle_id = hashlib.sha256((destination / "SHA256SUMS").read_bytes()).hexdigest()
    _write(root / BASE / "bundle-id", bundle_id + "\n", 0o644)
    # Allow temporary package copies plus manager metadata on the router.
    _write(root / BASE / "tmp-kib", f"{(total + 1023) // 1024 + 4096}\n", 0o644)
    for directory in [root, *(p for p in root.rglob("*") if p.is_dir())]:
        mode = 0o700 if directory == destination or destination in directory.parents else 0o755
        directory.chmod(mode)
    return info


def _tar(entries):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", filename="", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.GNU_FORMAT) as tar:
            for name, data, mode in entries:
                item = tarfile.TarInfo(name)
                item.mode = mode
                if data is None:
                    item.type = tarfile.DIRTYPE
                    tar.addfile(item)
                else:
                    item.size = len(data)
                    tar.addfile(item, io.BytesIO(data))
    return buf.getvalue()


def build_ipk(archive, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        work = Path(temp)
        root = work / "root"
        report = prepare_payload(archive, root)
        if report["format"] != "ipk" or not report["version"].startswith("24.10."):
            raise ValueError("Expected an OpenWrt 24.10 IPK archive")
        release = report["version"]
        build_time = datetime.fromisoformat(report["checked_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
        version = f"{release}.{build_time:%Y%m%d.%H%M%S}-r1"
        entries = [(".", None, 0o755)]
        executables = {name for name, mode in CONTENT.values() if mode == 0o755}
        size = 0
        for path in sorted(root.rglob("*")):
            name = path.relative_to(root).as_posix()
            private = name == PAYLOAD or name.startswith(PAYLOAD + "/")
            if path.is_dir():
                entries.append(("./" + name, None, 0o700 if private else 0o755))
            else:
                content = path.read_bytes()
                size += (len(content) + 4095) // 4096 * 4096
                mode = 0o600 if private else 0o755 if name in executables else 0o644
                entries.append(("./" + name, content, mode))
        control = (
            f"Package: {PACKAGE_NAME}\nVersion: {version}\nArchitecture: aarch64_cortex-a53\n"
            f"Installed-Size: {size}\nDepends: luci-base, rpcd, busybox, jshn\n"
            "Section: luci\nMaintainer: NX Connect maintainers\n"
            "Description: Install the bundled NX Connect client through LuCI.\n"
        )
        metadata = _tar([("./control", control.encode(), 0o644), ("./preinst", preinst(release).encode(), 0o755),
                         ("./postinst", POSTINST.encode(), 0o755), ("./prerm", PRERM.encode(), 0o755),
                         ("./postrm", POSTINST.encode(), 0o755)])
        package = _tar([("./debian-binary", b"2.0\n", 0o644), ("./data.tar.gz", _tar(entries), 0o644),
                        ("./control.tar.gz", metadata, 0o644)])
        staged = work / "package.ipk"
        staged.write_bytes(package)
        target = output / f"NX-Connect-LuCI-{release}.ipk"
        staged.replace(target)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("format", choices=["ipk"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(build_ipk(args.archive, args.output))
