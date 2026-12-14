import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_upstream as check


def release_url(name, tag):
    return check.build.UPSTREAMS[name].removesuffix(".git") + "/releases/tag/" + tag


class UpstreamTests(unittest.TestCase):
    def test_lightweight_and_peeled_tags(self):
        refs = (f"{'a'*40} refs/tags/1.16.2\n"
                f"{check.PINS['zerotier']} refs/tags/1.16.2^{{}}\n"
                f"{'b'*40} refs/tags/1.17.0\n"
                f"{'c'*40} refs/tags/1.18.0-rc.1")
        same = check.resolve_release("zerotier", release_url("zerotier", "1.16.2"), refs)
        self.assertFalse(same["update"])
        updated = check.resolve_release("zerotier", release_url("zerotier", "1.17.0"), refs)
        self.assertEqual(updated["commit"], "b"*40)
        self.assertTrue(updated["update"])
        for bad in ("1.18.0-rc.1", "1.19.0", "latest"):
            with self.assertRaises(check.CheckError):
                check.resolve_release("zerotier", release_url("zerotier", bad), refs)
        with self.assertRaises(check.CheckError):
            check.resolve_release("zerotier", release_url("flclash", "1.17.0"), refs)

    def test_no_silent_downgrade_or_moved_pin(self):
        refs = f"{check.PINS['flclash']} refs/tags/v0.10.0\n{'a'*40} refs/tags/v0.9.9"
        url = release_url("flclash", "v0.9.9")
        with self.assertRaises(check.CheckError):
            check.resolve_release("flclash", url, refs)
        with self.assertRaises(check.CheckError):
            check.resolve_release("flclash", url, refs.replace(check.PINS["flclash"], "b"*40))

    def test_independent_candidates_and_combination(self):
        releases = {"flclash": dict(commit="a"*40, update=True),
                    "zerotier": dict(commit="b"*40, update=True)}
        self.assertEqual(list(check.combinations(releases)), [
            ("baseline", check.PINS["flclash"], check.PINS["zerotier"]),
            ("flclash", "a"*40, check.PINS["zerotier"]),
            ("zerotier", check.PINS["flclash"], "b"*40),
            ("combined", "a"*40, "b"*40),
        ])
        releases["zerotier"]["update"] = False
        self.assertEqual([c[0] for c in check.combinations(releases)], ["baseline", "flclash"])

    def test_normal_and_diagnostics_are_separate(self):
        class Fixture:
            def __init__(self, root):
                self.root = root

            def links(self, fl):
                return {check.MODULES["prism"]: "c"*40, check.LINK: "d"*40, "plugins/extra": "e"*40}

            def export(self, name, revision, dest):
                dest.mkdir(parents=True)
                (dest / "anchor").write_text("old", encoding="utf-8")

        def apply(app, zt, *, networks, lan_diagnostics, application_id):
            check.build.edit(app, "anchor", ("old", "new"))
            if lan_diagnostics:
                check.build.edit(zt, "anchor", ("missing", "new"))

        with tempfile.TemporaryDirectory() as folder, patch.object(check.build, "apply_patches", apply):
            sources = Fixture(Path(folder))
            row = check.check(sources, "flclash", "a"*40, check.PINS["zerotier"])
            self.assertEqual(row["mihomo"], "d"*40)
            self.assertEqual(row["other_gitlinks"], ["plugins/extra"])
            self.assertEqual(row["standard"], "applied")
            self.assertIn("anchor drift", row["diagnostics"])
            self.assertEqual(row["status"], "drift")
            self.assertEqual(list(Path(folder).iterdir()), [])
            self.assertEqual(check.exit_code({"errors": {}, "checks": [row]}), 1)
            baseline = check.check(sources, "baseline", check.PINS["flclash"], check.PINS["zerotier"])
            self.assertIn("gitlink", baseline["reason"])

    def test_compatible_update_and_unmanaged_dependency(self):
        with patch.object(check.Sources, "links", return_value={check.MODULES["prism"]: "c"*40, check.LINK: "d"*40}) as links, \
                patch.object(check, "probe", return_value="applied"):
            sources = check.Sources(None, None)
            for expected, code in (("applied", 0), ("dependency_review", 1)):
                row = check.check(sources, "flclash", "a"*40, check.PINS["zerotier"])
                self.assertEqual(row["status"], expected)
                self.assertEqual(check.exit_code({"errors": {}, "checks": [row]}), code)
                links.return_value["plugins/extra"] = "e"*40

    def test_prism_gitlink_is_required_and_pinned(self):
        for prism in (None, "d"*40):
            links = {check.LINK: check.PINS["mihomo"]}
            if prism:
                links[check.MODULES["prism"]] = prism
            with patch.object(check.Sources, "links", return_value=links):
                row = check.check(check.Sources(None, None), "baseline",
                                  check.PINS["flclash"], check.PINS["zerotier"])
                self.assertEqual(row["status"], "drift")
                self.assertIn("plugins/prism_ui", row["reason"])

    def test_discovery_failure_keeps_other_candidate(self):
        good = dict(update=True, commit="a"*40)
        with patch.object(check, "discover", side_effect=[check.CheckError("offline"), good]), \
                patch.object(check, "check", return_value=dict(status="applied")) as probe, \
                contextlib.redirect_stdout(io.StringIO()):
            report = check.inspect_upstream(None, False)
            self.assertEqual([c.args[1] for c in probe.call_args_list], ["baseline", "zerotier"])
            self.assertEqual(check.exit_code(report), 2)
            self.assertIn("flclash", report["errors"])

    def test_git_snapshot_ignores_local_edits(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            checkout = base / "local" / "flclash"
            checkout.mkdir(parents=True)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=checkout, text=True).strip()

            git("init", "--quiet")
            file = checkout / "sample"
            file.write_text("committed", encoding="utf-8")
            git("add", "sample")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
            revision = git("rev-parse", "HEAD")
            file.write_text("uncommitted", encoding="utf-8")
            with patch.dict(check.PINS, flclash=revision):
                sources = check.Sources(base, base / "local")
                sources.export("flclash", revision, base / "output")
            self.assertEqual((base / "output/sample").read_text(), "committed")
            self.assertEqual(file.read_text(), "uncommitted")


if __name__ == "__main__":
    unittest.main()
