"""Reuse only real Android verification jobs from a default-branch push."""

import json
import os
import subprocess
import time
from urllib.parse import urlencode


def api(path):
    result = subprocess.run(
        ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/{path}"],
        check=True, capture_output=True, timeout=20,
    )
    return json.loads(result.stdout)


def find_verified(sha, branch, current, budget=1200):
    query = urlencode(dict(event="push", branch=branch, head_sha=sha, per_page=100))
    deadline = time.monotonic() + budget
    while True:
        runs = api(f"workflows/android.yml/runs?{query}")["workflow_runs"]
        pending = False
        for run in runs:
            if (run["event"] != "push" or run["head_sha"] != sha
                    or run["head_branch"] != branch or str(run["id"]) == current):
                continue
            if run["status"] != "completed":
                pending = True
            elif run["conclusion"] == "success":
                jobs = api(f"runs/{run['id']}/attempts/{run['run_attempt']}/jobs")["jobs"]
                if any(j["name"] == "verify" and j["conclusion"] == "success"
                       and j["head_sha"] == sha for j in jobs):
                    return run["html_url"]
        remaining = deadline - time.monotonic()
        if not pending or remaining <= 0:
            return None
        print("Waiting for the source build", flush=True)
        time.sleep(min(30, remaining))


def main():
    try:
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        url = find_verified(sha, os.environ["DEFAULT_BRANCH"], os.environ["GITHUB_RUN_ID"])
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError) as error:
        print(f"::warning::Android verification lookup failed ({type(error).__name__})")
        url = None
    if url:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as summary:
            print(f"Reused [Android verification]({url}) for `{sha}`.", file=summary)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as output:
            print("reused=true", file=output)
    else:
        print("No verified source run available. Building the preview.")


if __name__ == "__main__":
    main()
