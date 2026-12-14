"""Check published releases against FlClashZT's source patches, without building upstream code."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import build_combined as build


PINS = {"flclash": build.FLCLASH, "mihomo": build.MIHOMO, "prism": build.PRISM, "zerotier": build.ZEROTIER}
LINK = "core/Clash.Meta"
MODULES = {"mihomo": LINK, "prism": "plugins/prism_ui"}
TAG = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
SHA = re.compile("[0-9a-f]{40}")


class CheckError(Exception):
    """Infrastructure or discovery failure. Never report this as patch drift."""


def command(*args, cwd=None, timeout=150):
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                                errors="replace", timeout=timeout,
                                env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
    except subprocess.TimeoutExpired:
        raise CheckError(f"{args[0]} timed out after {timeout}s") from None
    if result.returncode:
        # Never include credentials, local paths, arbitrary ref names or remote error text.
        raise CheckError(f"{args[0]} {args[1]} failed (exit {result.returncode})")
    return result.stdout.strip()


def release_refs(output):
    refs = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) != 2 or not SHA.fullmatch(fields[0]):
            continue
        oid, ref = fields
        if ref.startswith("refs/tags/"):
            refs[ref[10:]] = oid
    return {name: refs.get(name + "^{}", oid) for name, oid in refs.items() if TAG.fullmatch(name)}


def version(tag):
    return tuple(map(int, TAG.fullmatch(tag).groups()))


def resolve_release(name, redirect, output):
    prefix = build.UPSTREAMS[name].removesuffix(".git") + "/releases/tag/"
    tag = redirect.removeprefix(prefix)
    refs = release_refs(output)
    if not redirect.startswith(prefix) or tag not in refs:
        raise CheckError("Latest release did not resolve to a numeric release tag in the expected repository")
    current = [label for label, oid in refs.items() if oid == PINS[name]]
    if not current:
        raise CheckError("Pinned commit has no matching version tag. Check for a moved or removed tag")
    pinned = max(current, key=version)
    if refs[tag] != PINS[name] and version(tag) <= version(pinned):
        raise CheckError(f"Latest release {tag} does not advance {pinned}. Review tag history")
    return dict(pinned_tag=pinned, tag=tag, commit=refs[tag], url=redirect,
                update=refs[tag] != PINS[name])


def discover(name, proxy):
    url = build.UPSTREAMS[name]
    # GitHub's release pointer excludes prereleases. Avoid REST rate limits.
    remote = command("curl", "-q", "-fsS", "--max-time", "30", "--retry", "2",
                     "--proxy", proxy, "--output", os.devnull, "--write-out", "%{redirect_url}",
                     url.removesuffix(".git") + "/releases/latest")
    refs = command("git", "ls-remote", "--tags", url)
    return resolve_release(name, remote, refs)


def combinations(releases):
    fl, zt = PINS["flclash"], PINS["zerotier"]
    yield "baseline", fl, zt
    changed = {key: data["commit"] for key, data in releases.items() if data["update"]}
    if "flclash" in changed:
        yield "flclash", changed["flclash"], zt
    if "zerotier" in changed:
        yield "zerotier", fl, changed["zerotier"]
    if len(changed) == 2:
        yield "combined", changed["flclash"], changed["zerotier"]


class Sources:
    """One disposable Git index per revision, reused across patch combinations."""

    def __init__(self, root, local):
        self.root = root
        self.local = local
        self.cache = {}

    def get(self, name, revision):
        key = (name, revision)
        if key in self.cache:
            return self.cache[key]
        if not SHA.fullmatch(revision):
            raise CheckError("Invalid revision")
        repo = self.root / f"{name}-{revision[:12]}"
        url = build.UPSTREAMS[name]
        if self.local and revision == PINS[name]:
            url = str(self.local / ("flclash/" + MODULES[name] if name in MODULES else name))
        try:
            command("git", "init", "--quiet", "--bare", str(repo))
            command("git", "fetch", "--quiet", "--depth=1", "--no-tags", "--", url, revision, cwd=repo)
            if command("git", "rev-parse", "FETCH_HEAD^{commit}", cwd=repo) != revision:
                raise CheckError("Fetched commit mismatch")
            command("git", "read-tree", revision, cwd=repo)
        except CheckError as error:
            raise CheckError(f"{name} {revision[:12]}: {error}") from None
        self.cache[key] = repo
        return repo

    def links(self, fl):
        repo = self.get("flclash", fl)
        tree = command("git", "ls-tree", "-rz", fl, cwd=repo)
        return {line.split("\t", 1)[1]: line.split()[2] for line in tree.split("\0")
                if line.startswith("160000 commit ")}

    def export(self, name, revision, dest):
        repo = self.get(name, revision)
        dest.mkdir(parents=True, exist_ok=True)
        # Do not initialize submodules or create symlinks from candidate sources.
        # Only the integration's own patch functions run against these files.
        command("git", "-c", "core.symlinks=false", "--work-tree=" + str(dest),
                "checkout-index", "--all", cwd=repo)


def probe(sources, revisions, diagnostics):
    with tempfile.TemporaryDirectory(dir=sources.root) as temp:
        app, zt = Path(temp) / "flclash", Path(temp) / "zerotier"
        sources.export("flclash", revisions["flclash"], app)
        for name, path in MODULES.items():
            sources.export(name, revisions[name], app / path)
        sources.export("zerotier", revisions["zerotier"], zt)
        try:
            build.apply_patches(app, zt, networks={}, lan_diagnostics=diagnostics,
                                application_id=build.APP_ID + ".preview" if diagnostics else build.APP_ID)
        except (FileNotFoundError, FileExistsError, NotADirectoryError, IsADirectoryError) as exc:
            path = Path(exc.filename)
            if not path.is_relative_to(temp):
                raise
            return f"{type(exc).__name__}: {path.relative_to(temp).as_posix()}"
        except ValueError as exc:
            return str(exc)[:350]
    return "applied"


def check(sources, label, fl, zt):
    row = dict(case=label, flclash=fl, zerotier=zt)
    try:
        links = sources.links(fl)
        row["other_gitlinks"] = sorted(set(links) - set(MODULES.values()))
        for name, path in MODULES.items():
            row[name] = links.get(path)
            if not row[name] or (fl == PINS["flclash"] and row[name] != PINS[name]):
                row.update(status="drift", reason=f"Missing or unexpected {path} gitlink")
                return row
        revisions = {k: row[k] for k in PINS}
        row["standard"] = probe(sources, revisions, False)
        row["diagnostics"] = probe(sources, revisions, True)
        row["status"] = "applied" if row["standard"] == row["diagnostics"] == "applied" else "drift"
        if row["other_gitlinks"] and row["status"] == "applied":
            row["status"] = "dependency_review"
    except (CheckError, OSError) as exc:
        row.update(status="error", reason=str(exc) if isinstance(exc, CheckError) else type(exc).__name__)
    return row


def inspect_upstream(sources, pinned_only):
    report = dict(checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  pinned=PINS, pinned_only=pinned_only, releases={}, errors={}, checks=[])
    if not pinned_only:
        for name in ("flclash", "zerotier"):
            try:
                url = build.UPSTREAMS[name]
                config = subprocess.run(["git", "config", "--get-urlmatch", "http.proxy", url],
                                        capture_output=True, text=True, check=False)
                report["releases"][name] = discover(name, config.stdout.strip())
            except (CheckError, OSError) as exc:
                report["errors"][name] = str(exc) if isinstance(exc, CheckError) else type(exc).__name__
    for label, fl, zt in combinations(report["releases"]):
        print(f"Checking {label}: FlClash {fl[:12]} / ZeroTier {zt[:12]}", flush=True)
        row = check(sources, label, fl, zt)
        report["checks"].append(row)
    return report


def exit_code(report):
    statuses = {item["status"] for item in report["checks"]}
    if report["errors"] or "error" in statuses:
        return 2
    return int(statuses != {"applied"})


def summary(report):
    lines = ["## Android upstream check", "", report["checked_utc"], ""]
    if report["pinned_only"]:
        lines.append("Pinned baseline only. No release lookup.")
    for name, info in report["releases"].items():
        state = "update available" if info["update"] else "current"
        lines.append(f"- {name}: {info['pinned_tag']} → [{info['tag']}]({info['url']}) ({state})")
    for name, message in report["errors"].items():
        lines.append(f"- {name} discovery failed: {message}")
    lines.extend(["", "Mihomo and Prism UI follow FlClash's gitlinks.",
                  f"Pinned Mihomo: {PINS['mihomo']}", ""])
    for row in report["checks"]:
        lines.append(f"### {row['case']} — {row['status']}")
        for key in ("flclash", "mihomo", "prism", "zerotier", "other_gitlinks", "standard", "diagnostics", "reason"):
            if row.get(key):
                lines.append(f"- {key}: " + json.dumps(row[key], ensure_ascii=False))
        lines.append("")
    lines.append("Source patch application only. Compilation and device behavior are unverified. Pins unchanged.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources-dir", type=Path, help="Reuse pinned clones under flclash and zerotier")
    parser.add_argument("--pinned-only", action="store_true", help="Skip discovery. Offline with --sources-dir")
    parser.add_argument("--json", type=Path, help="Write a machine-readable report")
    args = parser.parse_args(argv)
    local = args.sources_dir.resolve() if args.sources_dir else None
    with tempfile.TemporaryDirectory(prefix="flclashzt-check-") as folder:
        report = inspect_upstream(Sources(Path(folder), local), args.pinned_only)
    message = summary(report)
    print(message)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write(message)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return exit_code(report)


if __name__ == "__main__":
    sys.exit(main())
