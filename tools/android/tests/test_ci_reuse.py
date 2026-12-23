import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import ci_reuse as ci

SHA = "a" * 40
RUN = dict(id=1, event="push", head_sha=SHA, head_branch="main", run_attempt=2,
           status="completed", conclusion="success", html_url="https://example.org/1")
JOB = dict(name="verify", conclusion="success", head_sha=SHA)


class TagCheck(unittest.TestCase):
    def test_same_commit_and_attempt(self):
        with patch.object(ci, "api", side_effect=[
            {"workflow_runs": [RUN]}, {"jobs": [JOB]},
        ]) as api:
            self.assertEqual(ci.find_verified(SHA, "main", "2"), RUN["html_url"])
            self.assertIn("head_sha=" + SHA, api.call_args_list[0].args[0])
            api.assert_called_with("runs/1/attempts/2/jobs")

    def test_ineligible_runs(self):
        for rows in ([], [dict(RUN, head_sha="b" * 40)], [dict(RUN, head_branch="other")],
                     [dict(RUN, event="pull_request")], [dict(RUN, id=2)],
                     [dict(RUN, conclusion="failure")], [dict(RUN, conclusion="cancelled")],
                     [dict(RUN, status="in_progress", conclusion=None)]):
            with self.subTest(rows=rows), patch.object(ci, "api", return_value={"workflow_runs": rows}):
                self.assertIsNone(ci.find_verified(SHA, "main", "2", budget=0))

    def test_skipped_or_unrelated_build(self):
        for jobs in ([], [dict(JOB, name="tag-check")], [dict(JOB, head_sha="other")],
                     [dict(JOB, conclusion="skipped")]):
            with patch.object(ci, "api", side_effect=[{"workflow_runs": [RUN]}, {"jobs": jobs}]):
                self.assertIsNone(ci.find_verified(SHA, "main", "2"))

    def test_wait_and_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = pathlib.Path(tmp) / "output"
            summary = pathlib.Path(tmp) / "summary"
            env = dict(DEFAULT_BRANCH="main", GITHUB_RUN_ID="2", GITHUB_OUTPUT=str(output),
                       GITHUB_STEP_SUMMARY=str(summary))
            with patch.dict(os.environ, env), patch.object(ci.subprocess, "check_output", return_value=SHA):
                with patch.object(ci, "api", side_effect=OSError):
                    ci.main()
                    self.assertFalse(output.exists())
                with patch.object(ci.time, "sleep") as sleep, patch.object(ci, "api", side_effect=[
                    {"workflow_runs": [dict(RUN, status="in_progress", conclusion=None)]},
                    {"workflow_runs": [RUN]}, {"jobs": [JOB]},
                ]):
                    ci.main()
                    sleep.assert_called_once_with(30)
                    self.assertEqual(output.read_text().strip(), "reused=true")
                    self.assertIn(RUN["html_url"], summary.read_text())
