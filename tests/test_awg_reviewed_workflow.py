import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / "engine/netis-nx31-buildkit/resolve-build-releases.py"
spec = importlib.util.spec_from_file_location("release_resolver", path)
resolver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resolver)


class ReviewedWorkflowTests(unittest.TestCase):
    def test_strict_source_fallback_requires_the_same_successful_build(self):
        version = "25.12.6"
        tag = "v" + version
        run_id, sha = resolver.REVIEWED_AWG_SOURCE[version]
        url = f"https://github.com/{resolver.AWG}/actions/runs/{run_id}"
        run = dict(id=run_id, head_sha=sha, conclusion="success", status="completed",
                   html_url=url, head_branch="master", name="Build packages for OpenWrt " + version)
        assets = []
        for pkg in ("kmod-amneziawg", "amneziawg-tools", "luci-proto-amneziawg"):
            name = f"{pkg}_{tag}_{resolver.ARCH}_mediatek_filogic.apk"
            assets.append(dict(name=name, digest="sha256:" + "1" * 64, created_at="2026-12-13T17:59:07Z",
                               browser_download_url=f"https://github.com/{resolver.AWG}/releases/download/{tag}/{name}"))

        def metadata(endpoint):
            if endpoint.endswith("/releases/tags/" + tag):
                return {"tag_name": tag, "assets": assets}
            if "/actions/runs?" in endpoint:
                return {"workflow_runs": []}
            self.assertEqual(endpoint, f"{resolver.AWG}/actions/runs/{run_id}")
            return run

        with patch.object(resolver, "request_json", side_effect=metadata):
            result = resolver.awg_release(version, True, require_workflow=True)
            self.assertEqual(result["AWG_COMMIT"], sha)
            self.assertEqual(result["AWG_SOURCE_WORKFLOW"], url)
            self.assertNotIn("AWG_KMOD_SHA256", result)
            run["conclusion"] = "failure"
            with self.assertRaises(resolver.MissingReleaseAsset):
                resolver.awg_release(version, True, require_workflow=True)
            run.update(conclusion="success", head_sha="0" * 40)
            with self.assertRaises(resolver.MissingReleaseAsset):
                resolver.awg_release(version, True, require_workflow=True)
