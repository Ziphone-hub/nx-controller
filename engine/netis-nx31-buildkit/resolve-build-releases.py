#!/usr/bin/env python3
"""Resolve the current authenticated release metadata for a single NX31 build."""

import argparse
from datetime import datetime, timedelta
import gzip
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


API = "https://api.github.com/repos"
PODKOP = "itdoginfo/podkop"
ENGINE = "podkop-net/podkop-engine"
AWG = "2Grey/awg-openwrt"
ARCH = "aarch64_cortex-a53"
PODKOP_PACKAGES = {"podkop", "luci-app-podkop", "luci-i18n-podkop-ru"}
ENGINE_PACKAGES = {"podkop-engine", "podkop-engine-full"}
# Last full release verified with the pinned ARM64 musl Cronet source build.
REVIEWED_FULL_ENGINE = "v1.14.6-r30"
# Last source tested on our 25.12.6 Filogic images. Upstream replaces assets
# in-place, sometimes before its replacement workflow has finished.
REVIEWED_AWG_SOURCE = {"25.12.6": (44544839953, "86f89bce58e01cd0793b944bf8a998124fcc172f")}
AWG_PACKAGES = {
    "amneziawg-tools", "kmod-amneziawg", "luci-proto-amneziawg",
    "luci-app-amneziawg", "luci-i18n-amneziawg-ru",
}


class MissingReleaseAsset(ValueError):
    """A stable release cannot be used with this firmware's package format."""


def request_json(endpoint):
    request = urllib.request.Request(
        f"{API}/{endpoint}",
        headers={
            "User-Agent": "OpenWrt-Builder-Netis-NX31",
            "Accept": "application/vnd.github+json",
            "Accept-Encoding": "gzip",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                data = response.read()
                if response.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                return json.loads(data)
        except urllib.error.HTTPError as error:
            if error.code not in (408, 500, 502, 503, 504) or attempt == 2:
                raise
        except (
            urllib.error.URLError, TimeoutError, ConnectionError,
            http.client.HTTPException, EOFError, gzip.BadGzipFile,
        ):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


def stable_tag(release, pattern):
    tag = release.get("tag_name", "")
    if release.get("draft") or release.get("prerelease") or not re.fullmatch(pattern, tag):
        raise MissingReleaseAsset(f"ineligible release tag {tag!r}")
    return tag


def asset(release, repo, tag, pattern, label):
    matches = [
        item for item in release.get("assets", [])
        if re.fullmatch(pattern, item.get("name", ""))
    ]
    if len(matches) != 1:
        raise MissingReleaseAsset(f"{tag}: expected one {label} APK, found {len(matches)}")
    item = matches[0]
    name = item["name"]
    digest = item.get("digest") or ""
    expected_url = f"https://github.com/{repo}/releases/download/{tag}/{name}"
    if item.get("browser_download_url") != expected_url or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", digest
    ):
        raise MissingReleaseAsset(f"{tag}: GitHub did not publish a trusted URL and SHA-256 for {name}")
    return name, digest[7:]


def newest_release(repo, select):
    latest = request_json(f"{repo}/releases/latest")
    try:
        return select(latest)
    except MissingReleaseAsset as error:
        print(f"Skipping {repo} release {latest.get('tag_name', '?')}: {error}", file=sys.stderr)
    releases = request_json(f"{repo}/releases?per_page=30")
    for release in releases:
        if release.get("tag_name") == latest.get("tag_name"):
            continue
        try:
            return select(release)
        except MissingReleaseAsset:
            continue
    raise ValueError(f"{repo}: no eligible stable release with the required APKs and SHA-256 metadata")


def commit(repo, ref):
    encoded = urllib.parse.quote(ref, safe="")
    value = request_json(f"{repo}/commits/{encoded}").get("sha", "")
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError(f"{repo}: could not recover the source commit for {ref}")
    return value


def published_awg_source(version, published, *, require_workflow=False):
    timestamp = published.get("created_at", "")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp):
        raise ValueError(f"{published['name']}: no valid package publication time")
    day = datetime.fromisoformat(timestamp).date()
    query = urllib.parse.urlencode({
        "created": f"{day - timedelta(days=1)}..{day}",
        "status": "success",
        "per_page": 100,
    })
    runs = request_json(f"{AWG}/actions/runs?{query}")["workflow_runs"]
    title = f"Build packages for OpenWrt {version}"
    matching = [
        run for run in runs
        if title in (run.get("name"), run.get("display_title"))
        and run.get("created_at", "") <= timestamp <= run.get("updated_at", "")
        and run.get("head_branch") == "master"
        and re.fullmatch(r"[0-9a-f]{40}", run.get("head_sha", ""))
    ]
    if require_workflow:
        matching = [
            run for run in matching
            if re.fullmatch(rf"https://github\.com/{AWG}/actions/runs/[0-9]+", run.get("html_url", ""))
        ]
        if len({run["head_sha"] for run in matching}) != 1:
            raise MissingReleaseAsset(
                f"AmneziaWG {version}: the stable release APK publication does not identify "
                "one verified source commit via a successful workflow; a publication-time "
                "guess is disabled for the NX Controller source profile"
            )
    if matching:
        newest = max(matching, key=lambda run: run["created_at"])
        print(f"AmneziaWG package build workflow: {newest['html_url']}", file=sys.stderr)
        return newest["head_sha"], newest["html_url"]

    # Older release assets may no longer have a corresponding workflow run.
    # Use the last upstream revision before publication and cross-check the
    # resulting package against the published APK at the end of the build.
    query = urllib.parse.urlencode({"sha": "master", "until": timestamp, "per_page": 1})
    revisions = request_json(f"{AWG}/commits?{query}")
    sha = revisions[0].get("sha", "") if revisions else ""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"could not recover AmneziaWG source for OpenWrt {version}")
    print(f"AmneziaWG publication-time source candidate: {sha}.", file=sys.stderr)
    return sha, None


def podkop_release(release, requested):
    tag = stable_tag(release, r"[0-9]+\.[0-9]+\.[0-9]+")
    names = {"PODKOP_PKG": "podkop"}
    if requested & {"luci-app-podkop", "luci-i18n-podkop-ru"}:
        names["PODKOP_LUCI"] = "luci-app-podkop"
    if "luci-i18n-podkop-ru" in requested:
        names["PODKOP_RU"] = "luci-i18n-podkop-ru"
    result = {"PODKOP_TAG": tag}
    for key, name in names.items():
        pattern = rf"{re.escape(name)}[-_]v?[0-9][A-Za-z0-9._+~-]*\.apk"
        result[f"{key}_ASSET"], result[f"{key}_SHA256"] = asset(release, PODKOP, tag, pattern, name)
    return result


def engine_release(release, package):
    tag = stable_tag(release, r"v[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+")
    version = tag[1:].split("-", 1)[0].split(".")
    if tuple(map(int, version[:2])) < (1, 14):
        raise MissingReleaseAsset(f"{tag}: requires sing-box 1.14 or newer for this build profile")
    name, digest = asset(
        release, ENGINE, tag,
        re.escape(f"{package}_{tag[1:]}_openwrt_{ARCH}.apk"),
        f"{package} ({ARCH})",
    )
    return {
        "ENGINE_TAG": tag, "ENGINE_PACKAGE_NAME": package,
        "ENGINE_ASSET": name, "ENGINE_SHA256": digest,
    }


def engine_selection(selectors, use_podkop):
    variants = selectors & ENGINE_PACKAGES
    if len(variants) > 1:
        raise ValueError("podkop-engine and podkop-engine-full conflict; select one")
    if variants:
        return next(iter(variants))
    if use_podkop:
        for variant in ("podkop-engine-full", "podkop-engine"):
            if f"-{variant}" not in selectors:
                return variant
        raise ValueError("Podkop requires one Podkop Engine variant, but both are excluded")
    return None


def resolve_engine(package, *, strict_source):
    if not strict_source or package != "podkop-engine-full":
        return newest_release(ENGINE, lambda release: engine_release(release, package))
    latest = request_json(f"{ENGINE}/releases/latest")
    if latest.get("tag_name") == REVIEWED_FULL_ENGINE:
        return engine_release(latest, package)
    print(f"Using reviewed {package} {REVIEWED_FULL_ENGINE} for the current Cronet source pin; "
          f"upstream latest is {latest.get('tag_name', '?')}.", file=sys.stderr)
    reviewed = request_json(f"{ENGINE}/releases/tags/{REVIEWED_FULL_ENGINE}")
    stable_tag(reviewed, re.escape(REVIEWED_FULL_ENGINE))
    return engine_release(reviewed, package)


def awg_release(version, source, *, require_workflow=False):
    tag = f"v{version}"
    try:
        release = request_json(f"{AWG}/releases/tags/{tag}")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise MissingReleaseAsset(f"AmneziaWG does not publish an APK release for OpenWrt {version}") from error
        raise
    stable_tag(release, re.escape(tag))
    result = {"AWG_TAG": tag}
    for name in ("kmod-amneziawg", "amneziawg-tools", "luci-proto-amneziawg"):
        pattern = re.escape(f"{name}_{tag}_{ARCH}_mediatek_filogic.apk")
        filename, digest = asset(release, AWG, tag, pattern, name)
        if source and name == "kmod-amneziawg":
            published = next(item for item in release["assets"] if item.get("name") == filename)
            result["AWG_SOURCE_REF"] = "master"
            try:
                sha, workflow = published_awg_source(version, published, require_workflow=require_workflow)
            except MissingReleaseAsset:
                if not require_workflow or version not in REVIEWED_AWG_SOURCE:
                    raise
                run_id, sha = REVIEWED_AWG_SOURCE[version]
                workflow = f"https://github.com/{AWG}/actions/runs/{run_id}"
                run = request_json(f"{AWG}/actions/runs/{run_id}")
                if (run.get("id") != run_id or run.get("head_sha") != sha
                        or run.get("conclusion") != "success" or run.get("status") != "completed"
                        or run.get("html_url") != workflow or run.get("head_branch") != "master"
                        or run.get("name") != f"Build packages for OpenWrt {version}"):
                    raise MissingReleaseAsset(f"Could not verify the reviewed AmneziaWG source for {version}")
                print(f"Current APK publication has no verified source workflow; using previously tested "
                      f"AmneziaWG source {sha} from {workflow}.", file=sys.stderr)
            else:
                result.update(AWG_KMOD_ASSET=filename, AWG_KMOD_SHA256=digest)
            result["AWG_COMMIT"] = sha
            if require_workflow:
                result["AWG_SOURCE_WORKFLOW"] = workflow
    return result


def read_selectors(path):
    return {line.split("#", 1)[0].strip() for line in path.read_text(encoding="utf-8-sig").splitlines()}


def compatible_openwrt(versions, selectors, log=lambda message: print(message, file=sys.stderr)):
    for version in versions:
        if not selectors & AWG_PACKAGES:
            return version
        try:
            awg_release(version, True, require_workflow=True)
        except MissingReleaseAsset as error:
            log(f"OpenWrt {version}: {error}")
        else:
            return version
    raise ValueError("No stable OpenWrt 25.12.x release compatible with the selected AmneziaWG source packages")


def resolve(mode, version, selectors, *, require_workflow=False):
    source = mode == "source"
    podkop = bool(selectors & PODKOP_PACKAGES)
    engine = engine_selection(selectors, podkop)
    result = {}
    if podkop:
        result.update(newest_release(PODKOP, lambda release: podkop_release(release, selectors)))
        tag = result["PODKOP_TAG"]
        if source:
            result["PODKOP_COMMIT"] = commit(PODKOP, tag)
        print(f"Verified Podkop GitHub release: {tag}.", file=sys.stderr)
    if engine:
        result.update(resolve_engine(engine, strict_source=source and require_workflow))
        tag = result["ENGINE_TAG"]
        if source:
            result["ENGINE_COMMIT"] = commit(ENGINE, tag)
        print(f"Verified {engine} GitHub release: {tag} ({ARCH}).", file=sys.stderr)
    if selectors & AWG_PACKAGES:
        result.update(awg_release(version, source, require_workflow=require_workflow))
        print(f"Verified AmneziaWG release for OpenWrt {version}, mediatek/filogic.", file=sys.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("imagebuilder", "source"), required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--packages", required=True, type=Path)
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"25\.12\.[0-9]+", args.version):
            raise ValueError(f"unsupported OpenWrt release {args.version!r}")
        selectors = read_selectors(args.packages)
        require_workflow = args.mode == "source" and os.environ.get("NX_CONTROLLER_SOURCE") == "1"
        selection = resolve(args.mode, args.version, selectors, require_workflow=require_workflow)
        for key, value in selection.items():
            print(f"{key}={shlex.quote(value)}")
    except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException, EOFError) as error:
        parser.exit(1, f"ERROR: could not resolve current package releases: {error}\n")


if __name__ == "__main__":
    main()
