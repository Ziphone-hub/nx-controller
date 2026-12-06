#!/usr/bin/env python3
"""Rebuild the browser terminal assets on Linux x86-64 with Python 3.12+."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen
import os
import platform
import shutil
import subprocess
import tarfile


XTERM_COMMIT = "f447274f430fd22513f6adbf9862d19524471c04"  # xterm.js 6.0.0
XTERM_ARCHIVE_SHA256 = "82337f91a9df63998d89ba906389d5152a2e8278b558ea72c5dec25ec93a591e"
XTERM_LOCK_SHA256 = "be3cc17b035f88119b89a71e5c3c656bac0edcd6f9494a1393d8aef3e17b7688"
NODE_VERSION = "v22.23.5"
NODE_ARCHIVE_SHA256 = "cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8"


def sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def unpack_verified(url, archive, expected):
    with urlopen(url, timeout=60) as response, archive.open("wb") as stream:
        shutil.copyfileobj(response, stream)
    if sha256(archive) != expected:
        raise ValueError(f"SHA-256 mismatch for {archive.name}")
    with tarfile.open(archive, "r:*") as stream:
        stream.extractall(archive.parent, filter="data")


def patch_style_nonce(src):
    # Chromium checks the nonce when a new style element is inserted into the DOM.
    selector = 'meta[name="nx-style-nonce"]'
    sites = {
        "src/browser/Viewport.ts": (
            ("    ", "this._styleElement", "coreBrowserService.mainDocument"),
        ),
        "src/browser/renderer/dom/DomRenderer.ts": (
            ("      ", "this._dimensionsStyleElement", "this._document"),
            ("      ", "this._themeStyleElement", "this._document"),
        ),
        "src/vs/base/browser/dom.ts": (
            ("\t", "const style", "document"),
        ),
    }
    for filename, declarations in sites.items():
        path = src / filename
        contents = path.read_text(encoding="utf-8")
        for indent, binding, document in declarations:
            declaration = f"{indent}{binding} = {document}.createElement('style');"
            if contents.count(declaration) != 1:
                raise ValueError(f"Unexpected style declaration in {filename}")
            element = binding.removeprefix("const ")
            assign = f"{element}.nonce = {document}.querySelector<HTMLMetaElement>('{selector}')?.content ?? '';"
            contents = contents.replace(declaration, f"{declaration}\n{indent}{assign}")
        path.write_text(contents, encoding="utf-8")


def build():
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise SystemExit("Run this script on Linux x86-64.")
    project = Path(__file__).resolve().parents[1]
    vendor = project / "internal/adminpanel/ui/vendor/xterm"
    with TemporaryDirectory(prefix="nx-xterm-") as directory:
        temp = Path(directory)
        node_dist = f"node-{NODE_VERSION}-linux-x64"
        with ThreadPoolExecutor(2) as pool:
            node_ready = pool.submit(
                unpack_verified,
                f"https://nodejs.org/dist/{NODE_VERSION}/{node_dist}.tar.xz",
                temp / "node.tar.xz",
                NODE_ARCHIVE_SHA256,
            )
            unpack_verified(
                f"https://codeload.github.com/xtermjs/xterm.js/tar.gz/{XTERM_COMMIT}",
                temp / "xterm.tar.gz",
                XTERM_ARCHIVE_SHA256,
            )
            node_ready.result()
        src = temp / f"xterm.js-{XTERM_COMMIT}"
        if sha256(src / "package-lock.json") != XTERM_LOCK_SHA256:
            raise ValueError("Upstream npm lock file does not match the pinned revision")
        patch_style_nonce(src)
        node_bin = temp / node_dist / "bin"
        env = os.environ | {
            "PATH": os.pathsep.join((str(node_bin), os.defpath)),
            "LC_ALL": "C",
            "TZ": "UTC",
            "CI": "true",
            "npm_config_cache": str(temp / "npm-cache"),
            "npm_config_userconfig": str(temp / "user.npmrc"),
            "npm_config_globalconfig": str(temp / "global.npmrc"),
            "npm_config_update_notifier": "false",
        }
        subprocess.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=src, env=env, check=True)
        subprocess.run(["npm", "run", "build"], cwd=src, env=env, check=True)
        fit = src / "addons" / "addon-fit"
        webpack = src / "node_modules" / "webpack-cli" / "bin" / "cli.js"

        def bundle(directory):
            subprocess.run([node_bin / "node", webpack, "--no-devtool"], cwd=directory, env=env, check=True)

        with ThreadPoolExecutor(2) as pool:
            list(pool.map(bundle, (src, fit)))
        # The checked-in VS Code sources also carry the MIT grant.
        vscode_license = temp / "LICENSE-vscode"
        mit_terms = (src / "LICENSE").read_text(encoding="utf-8").split("\n\n", 1)[1]
        vscode_license.write_text(
            "Copyright (c) Microsoft Corporation. All rights reserved.\n\n" + mit_terms,
            encoding="utf-8",
        )
        artifacts = {
            "LICENSE": src / "LICENSE",
            "LICENSE-fit": fit / "LICENSE",
            "LICENSE-vscode": vscode_license,
            "addon-fit.js": fit / "lib/addon-fit.js",
            "xterm.css": src / "css/xterm.css",
            "xterm.js": src / "lib/xterm.js",
        }

        vendor.mkdir(parents=True, exist_ok=True)
        sums = []
        for name, artifact in artifacts.items():
            target = vendor / name
            checksum = sha256(artifact)
            if not target.is_file() or sha256(target) != checksum:
                shutil.copyfile(artifact, target)
            sums.append(f"{checksum}  {name}\n")
        (vendor / "SHA256SUMS").write_text("".join(sums), encoding="ascii")


if __name__ == "__main__":
    build()
