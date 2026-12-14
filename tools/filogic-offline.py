"""Use the release SDK's solver and signed feeds to build an offline repository."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import sys
from urllib.parse import unquote


ARCH = "aarch64_cortex-a53"


def run(*args, **kwargs):
    return subprocess.run([str(x) for x in args], check=True, **kwargs)


def solve(*args, **kwargs):
    """Only unsatisfiable package constraints allow trying an older patch release."""
    p = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, env=dict(os.environ, LC_ALL="C"), **kwargs)
    if p.stderr:
        sys.stderr.write(p.stderr)
    if p.returncode:
        sys.stderr.write(p.stdout)
        err = p.stderr.lower()
        if (any(s in err for s in ("cannot find dependency", "cannot satisfy", "no such package", "breaks:"))
                and not any(s in err for s in ("untrusted", "signature", "checksum", "failed to download",
                                               "bad archive", "fetching", "permission denied", "warning:"))):
            raise SystemExit(65)
        p.check_returncode()
    return p


def records(text):
    for stanza in text.strip().split("\n\n"):
        yield dict(line.split(": ", 1) for line in stanza.splitlines()
                   if line and not line[0].isspace() and ": " in line)


def fetch(url, dest):
    run("curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
        "--proto-redir", "=https", "--retry", "3", "--connect-timeout", "20", "-o", dest, url)


def filenames(index, sums):
    for entry in records(index):
        name = Path(entry["Filename"]).name
        sums.setdefault(name, set()).add(entry["SHA256sum"])


def opkg_config(path, sources):
    path.write_text("dest root /\narch all 1\narch noarch 1\narch " + ARCH + " 10\n" +
                    "\n".join(sources) + "\n")


def ipk(args, sdk, stock, version, temp, packages):
    tools = sdk / "staging_dir/host/bin"
    root = temp / "root"
    db = root / "usr/lib/opkg"
    lists = db / "lists"
    lists.mkdir(parents=True)
    (db / "info").mkdir()
    (root / "tmp").mkdir()
    # libc and kernel are part of the firmware; their IPKs are not published
    # in the 24.10 target feed. Keep their real ABI in the solver database.
    status = (stock / "usr/lib/opkg/status").read_text()
    builtin = [s for s in status.split("\n\n") if s.startswith(("Package: kernel\n", "Package: libc\n"))]
    if len(builtin) != 2:
        raise ValueError("Missing stock kernel/libc records")
    (db / "status").write_text("\n\n".join(builtin) + "\n\n")
    for name in ("kernel", "libc"):
        (db / "info" / (name + ".list")).touch()
    kernel = next(r["Version"] for r in records(status) if r["Package"] == "kernel")
    trusted = stock / "etc/opkg/keys"
    sums = {}
    sources = []
    prefix = f"https://downloads.openwrt.org/releases/{version}/"
    for line in (stock / "etc/opkg/distfeeds.conf").read_text().splitlines():
        if not line.startswith("src/gz "):
            continue
        _, feed, url = line.split()
        if not url.startswith(prefix) or not re.fullmatch(r"[a-zA-Z0-9_]+", feed):
            raise ValueError("Unexpected official IPK feed")
        sources.append(line)
        zipped = lists / feed
        signature = lists / (feed + ".sig")
        plain = temp / "Packages"
        fetch(url + "/Packages.gz", zipped)
        fetch(url + "/Packages.sig", signature)
        plain.write_bytes(gzip.decompress(zipped.read_bytes()))
        run(tools / "usign", "-V", "-P", trusted, "-m", plain, "-x", signature)
        filenames(plain.read_text(), sums)
    local_index = (args.inputs / "Packages").read_text()
    filenames(local_index, sums)
    (lists / "nx").write_text(local_index)
    sources.append(f"src nx {args.inputs.as_uri()}")
    cfg = temp / "opkg.conf"
    opkg_config(cfg, sources)
    solve(tools / "opkg", "-f", cfg, "-o", root, "--cache", packages,
        "--download-only", "install", "nx-bpi-connect")
    # Some opkg builds bypass the cache for a local file:// package.
    for path in args.inputs.glob("*.ipk"):
        shutil.copyfile(path, packages / path.name)
    for path in packages.glob("*.ipk"):
        if hashlib.sha256(path.read_bytes()).hexdigest() not in sums.get(path.name, set()):
            raise ValueError(f"{path.name} differs from the verified package index")
    index = packages / "Packages"
    with index.open("wb") as stream:
        run(sdk / "scripts/ipkg-make-index.sh", ".", cwd=packages, stdout=stream,
            env=dict(os.environ, MKHASH=str(tools / "mkhash")))
    run(tools / "usign", "-S", "-m", index, "-s", args.signing / "nx-local-ipk", "-x", packages / "Packages.sig")
    run(tools / "usign", "-V", "-m", index, "-p", args.inputs / "nx-packages.pub", "-x", packages / "Packages.sig")
    # Verify the finished feed with an empty opkg database apart from the two
    # firmware-provided packages. Only the local repository may satisfy it.
    checkroot = temp / "offline-check"
    checkdb = checkroot / "usr/lib/opkg"
    (checkroot / "tmp").mkdir(parents=True)
    (checkdb / "lists").mkdir(parents=True)
    shutil.copytree(db / "info", checkdb / "info")
    shutil.copyfile(db / "status", checkdb / "status")
    shutil.copyfile(index, checkdb / "lists/nx_offline")
    opkg_config(cfg, [f"src nx_offline {packages.as_uri()}"])
    run(tools / "opkg", "-f", cfg, "-o", checkroot, "--noaction", "install", "nx-bpi-connect")
    return kernel


def apk(args, sdk, stock, version, temp, packages):
    exe = sdk / "staging_dir/host/bin/apk"
    official_keys = stock / "etc/apk/keys"
    keys = temp / "keys"
    shutil.copytree(official_keys, keys)
    shutil.copyfile(args.inputs / "nx-local-apk.pem", keys / "nx-local-apk.pem")
    signing = args.signing / "nx-local-apk.pem"
    src = temp / "nx"
    src.mkdir()
    for path in args.inputs.glob("*.apk"):
        shutil.copyfile(path, src / path.name)
    run(exe, "--keys-dir", keys, "mkndx", "--sign-key", signing, "-o", src / "packages.adb", *sorted(src.glob("*.apk")))
    feeds = []
    prefix = f"https://downloads.openwrt.org/releases/{version}/"
    for url in (stock / "etc/apk/repositories.d/distfeeds.list").read_text().splitlines():
        url = url.strip()
        if not url or url.startswith("#"):
            continue
        if not url.startswith(prefix):
            raise ValueError("Unexpected official APK feed")
        feeds.append(url)
    sources = temp / "repositories"
    sources.write_text("\n".join([*feeds, str(src / "packages.adb")]) + "\n")
    root = temp / "root"
    (root / "etc/apk").mkdir(parents=True)
    (root / "etc/apk/world").touch()
    (root / "lib/apk/db").mkdir(parents=True)
    (root / "lib/apk/db/installed").touch()
    (root / "var/cache/apk").mkdir(parents=True)
    solver = [exe, "--root", root, "--arch", ARCH, "--keys-dir", keys, "--repositories-file", sources]
    run(*solver, "update")
    urls = solve(*solver, "fetch", "--recursive", "--url", "--output", packages, "nx-bpi-connect", cwd=temp)
    # OpenWrt authenticates its packages via signed ADB indexes. Preserve
    # these original signatures, including for upstream APKs without their
    # own standalone signature. Also validate a full offline transaction.
    resolved = [url.rsplit("/", 1) for url in urls.stdout.splitlines() if url.endswith(".apk")]
    used = {prefix for prefix, _ in resolved}
    by_base = {}
    for i, url in enumerate(feeds):
        prefix = url.rsplit("/", 1)[0]
        if prefix not in used:
            continue
        dest = packages / f"feed-{i}"
        dest.mkdir()
        fetch(url, dest / "packages.adb")
        by_base[prefix] = dest
    personal = packages / "nx"
    personal.mkdir()
    shutil.copyfile(src / "packages.adb", personal / "packages.adb")
    by_base[str(src)] = by_base[src.as_uri()] = personal
    for prefix, name in resolved:
        name = unquote(name)
        if prefix not in by_base or "/" in name:
            raise ValueError(f"Unrecognized APK source: {prefix}")
        (packages / name).rename(by_base[prefix] / name)
    unmatched = sorted(p.name for p in packages.glob("*.apk"))
    if unmatched:
        raise ValueError("APKs without a corresponding index URL: " + ", ".join(unmatched))
    sources.write_text("".join(str(p) + "\n" for p in sorted(packages.glob("*/packages.adb"))))
    testroot = temp / "offline-check"
    testroot.mkdir()
    run(exe, "--root", testroot, "--usermode", "--initdb", "--arch", ARCH, "--keys-dir", keys,
        "--no-network", "--repositories-file", sources, "--no-scripts", "add", "nx-bpi-connect")
    info = run(exe, "--root", stock, "--no-network", "--repositories-file", "/dev/null",
               "query", "--from", "installed", "--fields", "name,version", "--format", "json",
               "kernel", capture_output=True, text=True)
    kernel, = [pkg["version"] for pkg in json.loads(info.stdout) if pkg["name"] == "kernel"]
    return kernel


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("format", choices=("ipk", "apk"))
    p.add_argument("report", type=Path)
    p.add_argument("inputs", type=Path, help="directory with the three signed NX packages")
    p.add_argument("signing", type=Path, help="private local package signing directory")
    a = p.parse_args()
    a.inputs = a.inputs.resolve(strict=True)
    a.signing = a.signing.resolve(strict=True)
    info = json.loads(a.report.read_text())
    sdk, stock = Path(info["sdk"]["path"]), Path(info["rootfs"]["path"])
    with tempfile.TemporaryDirectory(dir=a.report.parent) as tmp:
        temp = Path(tmp)
        out = temp / "packages"
        out.mkdir()
        resolver = apk if a.format == "apk" else ipk
        kernel = resolver(a, sdk, stock, info["version"], temp, out)
        archives = sorted(out.rglob("*." + a.format))
        if len(archives) <= 3 or not any(f.name.startswith("kmod-wireguard" + ("-" if a.format == "apk" else "_")) for f in archives):
            raise ValueError("Dependency resolution omitted the WireGuard kernel module")
        if not re.fullmatch(r"[0-9a-zA-Z.+_~-]+", kernel):
            raise ValueError("Unexpected kernel ABI")
        (out / "kernel.version").write_text(kernel + "\n")
        out.rename(a.inputs / "packages")
        print(f"Bundled {len(archives)} packages for {info['version']}, kernel {kernel}", flush=True)


if __name__ == "__main__":
    main()
