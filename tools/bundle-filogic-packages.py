"""Wrap signed SDK output for transfer to an existing OpenWrt router."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("nx-agent", "nx-wireguard-openwrt", "nx-bpi-connect")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bundle(directory, fmt, version, report=None, inputs=None):
    files = {
        "install.sh": (ROOT / "tools/install-bpi-connect.sh").read_bytes(),
        "README-RU.md": (ROOT / "docs/filogic-packages-ru.md").read_bytes(),
        "filogic-luci-ru.md": (ROOT / "docs/filogic-luci-ru.md").read_bytes(),
        "filogic-repository-ru.md": (ROOT / "docs/filogic-repository-ru.md").read_bytes(),
        f"{fmt}.release": f"{version}\n".encode(),
    }
    inputs = inputs or directory / fmt
    if report is not None:
        files["profile.sha256"] = (inputs / "profile.sha256").read_bytes()
    names = ("nx-local-apk.pem",) if fmt == "apk" else ("nx-packages.pub",)
    if report is None and fmt == "ipk":
        names += ("Packages.gz", "Packages.sig")
    for name in names:
        files[name] = (inputs / name).read_bytes()
    if fmt == "apk" and not files["nx-local-apk.pem"].startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise ValueError("Expected the public APK signing key")
    if report is None:
        separator = "-" if fmt == "apk" else "_"
        for package in PACKAGES:
            path, = inputs.glob(f"{package}{separator}[0-9]*.{fmt}")
            files[path.name] = path.read_bytes()
    else:
        packages = inputs / "packages"
        if not (packages / "kernel.version").is_file():
            raise ValueError("An offline repository and kernel.version are required")
        for path in sorted(packages.rglob("*")):
            if path.is_symlink():
                raise ValueError(f"Unexpected symlink in offline repository: {path.name}")
            if path.is_file():
                if path.suffix != "." + fmt and path.name not in ("Packages", "Packages.sig", "packages.adb", "kernel.version"):
                    raise ValueError(f"Unexpected offline repository file: {path.name}")
                files[path.relative_to(inputs).as_posix()] = path.read_bytes()
        # Allowlist release metadata; SDK, Go and profile paths stay on the workstation.
        original = json.loads(report.read_text())
        fields = ("version", "target_url", "target", "architecture", "kernel_abi", "packages_feed_commit",
                  "signature_fingerprint", "format", "latest", "baseline", "fallback_reason", "checked_at", "nx_sources")
        info = {name: original[name] for name in fields if name in original}
        for name, keys in (("sdk", ("name", "sha256")), ("rootfs", ("name", "sha256")),
                           ("go", ("latest", "version", "sha256", "recipe_url", "recipe_sha256"))):
            info[name] = {k: original[name][k] for k in keys if k in original[name]}
        info["packages"] = sorted(Path(name).name for name in files if name.endswith("." + fmt))
        files["versions.json"] = (json.dumps(info, indent=2, ensure_ascii=False) + "\n").encode()
    files["SHA256SUMS"] = "".join(
        f"{digest(files[name])}  {name}\n" for name in sorted(files)
    ).encode()
    output = directory / f"NX-BPI-Connect-{version}-{fmt.upper()}.tar.gz"
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp) / output.name
        with staged.open("wb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                for name, data in sorted(files.items()):
                    entry = tarfile.TarInfo(f"nx-bpi-connect/{name}")
                    entry.size = len(data)
                    entry.mode = 0o755 if name == "install.sh" else 0o644
                    archive.addfile(entry, io.BytesIO(data))
        with tarfile.open(staged) as archive:
            if {m.name for m in archive} != {"nx-bpi-connect/" + name for name in files}:
                raise ValueError("Unexpected archive contents")
            for name, data in files.items():
                if archive.extractfile("nx-bpi-connect/" + name).read() != data:
                    raise ValueError(f"Archive differs from input for {name}")
        staged.replace(output)
    sidecar = output.with_name(output.name + ".sha256")
    sidecar.write_text(f"{digest(output.read_bytes())}  {output.name}\n", encoding="ascii", newline="\n")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="contains apk/ and ipk/ from the SDK builds")
    parser.add_argument("--report", type=Path, help="create an offline bundle for a verified release")
    parser.add_argument("--inputs", type=Path, help="signed NX package and dependency repository directory")
    args = parser.parse_args()
    if args.report:
        if not args.inputs:
            parser.error("--report requires --inputs")
        info = json.loads(args.report.read_text())
        print(bundle(args.directory, info["format"], info["version"], args.report, args.inputs))
        raise SystemExit(0)
    archives = [bundle(args.directory, fmt, version) for fmt, version in (
        ("apk", "25.12.6"), ("ipk", "24.10.8")
    )]
    sums = "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in archives)
    (args.directory / "SHA256SUMS.txt").write_text(sums, encoding="ascii", newline="\n")
    print(sums, end="")
