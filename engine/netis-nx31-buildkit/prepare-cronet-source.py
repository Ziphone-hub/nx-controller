#!/usr/bin/env python3
"""Build the pinned ARM64 musl Cronet module and use it in the strict OpenWrt recipe."""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import urllib.request
import zipfile


MODULE = "github.com/sagernet/cronet-go/lib/linux_arm64_musl"
MODULE_VERSION = "v0.0.0-20261126082848-2767273ce7ab"
CRONET_SOURCE = "e265295f7be0bc2209ec36078028667e6b9c217e"
NAIVE_SOURCE = "467414d80e1158e1a98dbd8b5b315ea860ec30f8"
CRONET_URL = "https://github.com/SagerNet/cronet-go.git"
SING_BOX_SHA256 = "46ba93259c6e3301f85a7b492aa9c061157ed215da52f1b7d73b0f4cdf9c809d"
GO_ARCHIVE = "go1.27.3.linux-amd64.tar.gz"
GO_SHA256 = "65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40"
NINJA_URL = "https://github.com/ninja-build/ninja/releases/download/v1.13.1/ninja-linux.zip"
NINJA_SHA256 = "0830252db77884957a1a4b87b05a1e2d9b5f658b8367f82999a941884cbe0238"
SDK_ARCHIVE = "openwrt-toolchain-23.05.5-armsr-armv8_gcc-12.3.0_musl.Linux-x86_64.tar.xz"
SDK_URL = f"https://archive.openwrt.org/releases/23.05.5/targets/armsr/armv8/{SDK_ARCHIVE}"
SDK_SHA256 = "917bc1d5f86edb58b4044826f5de68983e7f6f7c81dbbe2c73066e4c90db14e9"
MODULE_FILES = ("go.mod", "libcronet_cgo.go", "libcronet.a")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch(url, path, expected_hash):
    request = urllib.request.Request(url, headers={"User-Agent": "NX-Controller-Source-Builder"})
    with urllib.request.urlopen(request, timeout=60) as response, path.open("xb") as stream:
        shutil.copyfileobj(response, stream)
    if digest(path) != expected_hash:
        raise ValueError(f"{path.name}: downloaded source or toolchain SHA-256 mismatch")


def go_tool(cache):
    root = cache / GO_ARCHIVE.removesuffix(".tar.gz")
    go = root / "bin/go"
    if not go.is_file():
        with TemporaryDirectory(dir=cache, prefix="go-bootstrap-") as work:
            work = Path(work)
            archive = work / GO_ARCHIVE
            fetch(f"https://go.dev/dl/{GO_ARCHIVE}", archive, GO_SHA256)
            with tarfile.open(archive, "r:gz") as bundle:
                bundle.extractall(work, filter="data")
            (work / "go").rename(root)
    return go


def ninja_tool(cache):
    root = cache / "ninja-1.13.1"
    executable = root / "ninja"
    if not executable.is_file():
        with TemporaryDirectory(dir=cache, prefix="ninja-bootstrap-") as work:
            work = Path(work)
            archive = work / "ninja.zip"
            fetch(NINJA_URL, archive, NINJA_SHA256)
            extracted = work / "bin"
            extracted.mkdir()
            with zipfile.ZipFile(archive) as bundle:
                bundle.extract("ninja", extracted)
            (extracted / "ninja").chmod(0o755)
            extracted.rename(root)
    return executable


def git(work, *args, capture=False):
    command = ["git", "-C", str(work), *args]
    if capture:
        return subprocess.check_output(command, text=True).strip()
    subprocess.run(command, check=True)


def pin_sysroot_download(cache, script):
    archive = cache / SDK_ARCHIVE
    if not archive.is_file():
        with TemporaryDirectory(dir=cache, prefix="sysroot-bootstrap-") as work:
            candidate = Path(work) / SDK_ARCHIVE
            fetch(SDK_URL, candidate, SDK_SHA256)
            candidate.rename(archive)
    if digest(archive) != SDK_SHA256:
        raise ValueError("Cached OpenWrt build sysroot archive has a different SHA-256")
    upstream = "SDK_URL=https://downloads.openwrt.org/releases/$release/targets/$target/$subtarget/$SDK_PATH.tar.$tarball_suffix"
    text = script.read_text(encoding="utf-8")
    if text.splitlines().count(upstream) != 1:
        raise ValueError("Cronet changed the upstream OpenWrt sysroot download")
    text = text.replace(upstream, f"SDK_URL={shlex.quote(archive.as_uri())}")
    script.write_text(text, encoding="utf-8", newline="\n")


def build_module(cache, module):
    go = go_tool(cache)
    ninja = ninja_tool(cache)
    with TemporaryDirectory(dir=cache, prefix="cronet-build-") as work:
        work = Path(work)
        git(work, "init", "-q")
        git(work, "remote", "add", "origin", CRONET_URL)
        git(work, "sparse-checkout", "set", "--no-cone", "/*", "!/lib/")
        git(work, "fetch", "--quiet", "--filter=blob:none", "--depth=1", "origin", CRONET_SOURCE)
        git(work, "checkout", "--quiet", "--detach", "FETCH_HEAD")
        if git(work, "rev-parse", "HEAD", capture=True) != CRONET_SOURCE:
            raise ValueError("Cronet source checkout does not match the reviewed pin")
        git(work, "submodule", "update", "--init", "--recursive", "--depth=1", "--", "naiveproxy")
        if git(work / "naiveproxy", "rev-parse", "HEAD", capture=True) != NAIVE_SOURCE:
            raise ValueError("NaiveProxy submodule does not match the reviewed pin")
        pin_sysroot_download(cache, work / "naiveproxy/src/get-openwrt.sh")

        env = os.environ.copy()
        for name in ("GOOS", "GOARCH", "GOFLAGS", "GOTOOLDIR", "GOROOT", "CC", "CXX"):
            env.pop(name, None)
        env.update(
            GOTOOLCHAIN="local", GOWORK="off", GOENV="off",
            PATH=f"{ninja.parent}:{os.environ['PATH']}",
        )
        command = [str(go), "run", "./cmd/build-naive", "--target=linux/arm64", "--libc=musl"]
        for step in ("build", "package"):
            subprocess.run([*command, step], cwd=work, env=env, check=True)

        generated = work / "lib/linux_arm64_musl"
        archive = generated / "libcronet.a"
        with archive.open("rb") as stream:
            if stream.read(8) != b"!<arch>\n":
                raise ValueError("Cronet build did not generate a static library")
        if f"module {MODULE}" not in (generated / "go.mod").read_text().splitlines():
            raise ValueError("Cronet build generated an unexpected Go module")
        if "${SRCDIR}/libcronet.a" not in (generated / "libcronet_cgo.go").read_text():
            raise ValueError("Cronet CGO wrapper does not reference the locally built library")
        evidence = {
            "target": "linux/arm64-musl",
            "repository": CRONET_URL,
            "cronet_commit": CRONET_SOURCE,
            "naiveproxy_commit": NAIVE_SOURCE,
            "chromium_version": (work / "naiveproxy/CHROMIUM_VERSION").read_text().strip(),
            "go_toolchain_sha256": GO_SHA256,
            "ninja_tool_sha256": NINJA_SHA256,
            "openwrt_build_sysroot_sha256": SDK_SHA256,
            "replaces_module_version": MODULE_VERSION,
            "sha256": {name: digest(generated / name) for name in MODULE_FILES},
        }
        write_json(generated / "source.json", evidence)
        generated.rename(module)


def write_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")


def patch_module(go_mod, module):
    text = go_mod.read_text(encoding="utf-8")
    requirement = rf"^[ \t]*(?:require[ \t]+)?{re.escape(MODULE)}[ \t]+{re.escape(MODULE_VERSION)}[ \t]*(?://[^\n]*)?$"
    if not re.search(requirement, text, re.MULTILINE):
        raise ValueError("sing-box uses a different Cronet module revision. Review the source pin first.")
    if re.search(rf"\b{re.escape(MODULE)}[^\n]*=>", text):
        raise ValueError("sing-box already overrides the Cronet module")
    with go_mod.open("a", encoding="utf-8") as stream:
        stream.write(f"\nreplace {MODULE} => {json.dumps(str(module), ensure_ascii=False)}\n")


def verify_link(binary, module, source_report, output):
    with source_report.open(encoding="utf-8") as stream:
        source = json.load(stream)
    if digest(module / "libcronet.a") != source["sha256"]["libcronet.a"]:
        raise ValueError("The local Cronet library changed during the build")
    # Go keeps module replacements in its binary build information after strip.
    # Match the dependency and adjacent replacement line together.
    dependency = f"\ndep\t{MODULE}\t{MODULE_VERSION}\n=>\t{module}\t".encode()
    contents = binary.read_bytes()
    if not contents.startswith(b"\x7fELF\x02\x01") or contents[18:20] != b"\xb7\x00":
        raise ValueError("Built sing-box is not an ARM64 ELF executable")
    settings = re.search(rb"\nbuild\t-tags=([^\n]+)", contents)
    tags = set(re.findall(rb"\w+", settings[1])) if settings else set()
    if (dependency not in contents or not {b"with_naive_outbound", b"with_musl"} <= tags
            or b"with_purego" in tags or b"\nbuild\tCGO_ENABLED=1\n" not in contents):
        raise ValueError("Built sing-box does not attest NaiveProxy and the local Cronet Go module")
    evidence = {
        "module": MODULE,
        "module_path": str(module),
        "library_sha256": source["sha256"]["libcronet.a"],
        "sing_box_sha256": hashlib.sha256(contents).hexdigest(),
    }
    if output.is_file():
        if json.loads(output.read_text(encoding="utf-8")) != evidence:
            raise ValueError("Multiple sing-box builds produced conflicting Cronet link evidence")
    else:
        write_json(output, evidence)


def patch_recipe(recipe, module, output):
    helper = Path(__file__).resolve()
    for path in (helper, module, output):
        if not path.is_absolute() or any(char in str(path) for char in '\r\n\t"\\`$#'):
            raise ValueError(f"Unsupported path in the OpenWrt recipe: {path}")
    prepare = "\t$(call Build/Prepare/Default)\n"
    install = "\t$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/sing-box $(1)/usr/bin/sing-box\n"
    text = recipe.read_text(encoding="utf-8")
    if text.count(prepare) != 1 or text.count(install) != 1:
        raise ValueError("Podkop Engine prepare or install recipe changed; cannot verify Cronet integration")
    text = text.replace(prepare, prepare + (
        f'\tpython3 "{helper}" --patch-module "$(PKG_BUILD_DIR)/go.mod" "{module}"\n'
    ))
    text = text.replace(install, (
        f'\tpython3 "{helper}" --verify-link "$(GO_PKG_BUILD_BIN_DIR)/sing-box" "{module}" '
        f'"{output / "cronet-source.json"}" "{output / "cronet-link.json"}"\n'
    ) + install)
    recipe.write_text(text, encoding="utf-8", newline="\n")


def prepare(recipe_dir, version, source_hash, cache, output):
    import fcntl

    if version != "1.14.6" or source_hash != SING_BOX_SHA256:
        raise ValueError("Cronet pin requires the reviewed sing-box 1.14.6 source archive")
    cache = cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    module = cache / f"{CRONET_SOURCE}-linux-arm64-musl"
    with (cache / "build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not module.exists():
            build_module(cache, module)
        with (module / "source.json").open(encoding="utf-8") as stream:
            evidence = json.load(stream)
        if evidence["cronet_commit"] != CRONET_SOURCE or evidence["naiveproxy_commit"] != NAIVE_SOURCE:
            raise ValueError("Cached Cronet was built from different source revisions")
        if any(digest(module / name) != evidence["sha256"][name] for name in MODULE_FILES):
            raise ValueError("Cached Cronet artifacts do not match their source-build record")
    output = output.resolve()
    patch_recipe(recipe_dir / "Makefile", module, output)
    write_json(output / "cronet-source.json", evidence | {"sing_box_source_sha256": source_hash})


def main(args):
    if len(args) == 3 and args[0] == "--patch-module":
        patch_module(*map(Path, args[1:]))
    elif len(args) == 5 and args[0] == "--verify-link":
        verify_link(*map(Path, args[1:]))
    elif len(args) == 5:
        recipe_dir, version, source_hash, cache, output = args
        prepare(Path(recipe_dir), version, source_hash, Path(cache), Path(output))
    else:
        raise ValueError("Expected PACKAGE_DIR SING_BOX_VERSION SING_BOX_SHA256 CACHE OUTPUT")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"ERROR: Cronet source build: {error}")
