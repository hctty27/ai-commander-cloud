"""Conservative CI reuse: only trust successful same-repository PR jobs on
an unchanged, normally merged source tree. Any missing evidence runs tests.
Never reuses signed release handoff checks or package/signature verification.
"""
import json
import os
from pathlib import Path
import subprocess
import urllib.request
from dataclasses import dataclass

WORKFLOWS = (".github/workflows/", ".github/scripts/")
WEB_ASSETS = {
    "web/index.html", "web/theme-init.js", "web/dashboard.css", "web/dashboard.js",
    "web/dashboard.css.br", "web/dashboard.css.gz", "web/dashboard.js.br",
    "web/dashboard.js.gz", "web/dashboard_etags.rs", "release.version",
}
CLOUD_LINUX_SHARDS = ("shared-and-public", "split-plane", "standby", "tls-authority", "migration-browser")
REQUIRED_CLOUD_CI = {"cloud-linux", "cloud-linux-build", "cloud-release-native"} | {
    f"cloud-linux-test ({fixture})" for fixture in CLOUD_LINUX_SHARDS
}
REQUIRED_BROWSER = ("integration-dashboard", "dashboard-browser (chromium)", "dashboard-browser (webkit)")


def frontend_only(paths):
    paths = tuple(paths)
    return bool(paths) and all(
        p in WEB_ASSETS or p.startswith(("frontend/src/", "frontend/tests/", "tests/dashboard_", "docs/releases/"))
        for p in paths
    )


def signed_update_changed(paths):
    return any(p in {"src/web_update.rs", "tests/tenant_relay_matrix.py", "tests/cluster_web_update_matrix.py", "src/storage/sql/cluster_web_update.sql"} or p.startswith("src/storage/cluster_web_update") for p in paths)


def policy_changed(paths):
    return any(path.startswith(WORKFLOWS) for path in paths)


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def changed(base, head):
    raw = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", base, head])
    return [p.decode("utf-8") for p in raw.split(b"\0") if p]


@dataclass(frozen=True)
class Evidence:
    cloud: bool = False
    frontend: bool = False
    browser: bool = False


def successful_jobs(api, repo, workflow, head, base, pr, branch, source_tree, created_at, merged_at):
    """Latest exact run, latest attempt, all named jobs actually succeeded."""
    runs = api(
        f"/repos/{repo}/actions/workflows/{workflow}/runs"
        f"?event=pull_request&head_sha={head}&per_page=30"
    )["workflow_runs"]
    matches = [
        r for r in runs
        if r.get("head_sha") == head and r.get("event") == "pull_request"
        and (r.get("head_repository") or {}).get("full_name") == repo
        and r.get("head_branch") == branch
        and created_at <= r.get("created_at", "") <= merged_at
        and (not r.get("pull_requests") or any(
            p.get("number") == pr and p.get("head", {}).get("sha") == head
            and p.get("base", {}).get("sha") == base for p in r["pull_requests"]))
    ]
    if not matches:
        return set()
    run = max(matches, key=lambda r: (int(r["run_number"]), int(r.get("run_attempt", 1))))
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        return set()
    jobs = api(f"/repos/{repo}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")
    if jobs["total_count"] != len(jobs["jobs"]):
        return set()
    # The GitHub pull_requests association may be empty after merge.
    # An actual successful plan step attests the checkout's exact tested
    # synthetic-merge tree, rather than inferring it from head_sha alone.
    planned = [j for j in jobs["jobs"] if j.get("name") == "plan"
               and j.get("status") == "completed" and j.get("conclusion") == "success"]
    if len(planned) != 1 or not any(
        step.get("name") == f"Source tree {source_tree}"
        and step.get("status") == "completed" and step.get("conclusion") == "success"
        for step in planned[0].get("steps", [])
    ):
        return set()
    return {j["name"] for j in jobs["jobs"] if j.get("status") == "completed" and j.get("conclusion") == "success"}


def proof(api, repo, merge, parents, tree, ancestor, paths):
    if len(parents) != 2 or policy_changed(paths):
        return Evidence()
    base, head = parents
    if tree(merge) != tree(head) or not ancestor(base, head):
        return Evidence()
    candidates = api(f"/repos/{repo}/commits/{merge}/pulls")
    if len(candidates) != 1:
        return Evidence()
    pr = api(f"/repos/{repo}/pulls/{candidates[0]['number']}")
    if not (
        pr.get("merged") and pr.get("merge_commit_sha") == merge
        and pr["base"]["ref"] == "main" and pr["base"]["sha"] == base
        and pr["head"]["sha"] == head
        and (pr["head"].get("repo") or {}).get("full_name") == repo
    ):
        return Evidence()
    args=(head,base,pr["number"],pr["head"]["ref"],tree(merge),pr["created_at"],pr["merged_at"])
    ci = successful_jobs(api, repo, "ci.yml", *args)
    browsers = successful_jobs(api, repo, "compatibility.yml", *args)
    return Evidence(REQUIRED_CLOUD_CI <= ci, "frontend" in ci, set(REQUIRED_BROWSER) <= browsers)


def choose(event, ref_type, only_ui, verified):
    # Explicit workflow_dispatch always runs the full matrix. PRs with only
    # UI changes skip database/native fixture jobs; formal tags never skip a
    # backend gate unless that exact tree actually passed it.
    if event == "pull_request":
        return Evidence(not only_ui, True, True)
    if event != "push":
        return Evidence(True, True, True)
    # On main, static-only changes need not repeat backend tests. Direct
    # pushes have no verified PR evidence and run full tests.
    skip_cloud = verified.cloud or (
        ref_type == "branch" and only_ui and verified.frontend and verified.browser
    )
    return Evidence(not skip_cloud, not verified.frontend, not verified.browser)


def github_api(path):
    target = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    request = urllib.request.Request(target + path, headers={
        "Authorization": "Bearer " + os.environ["GH_TOKEN"],
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def main():
    event = os.environ["GITHUB_EVENT_NAME"]
    ref_type = os.environ.get("GITHUB_REF_TYPE", "")
    only_ui = False
    signed_update = False
    verified = Evidence()
    try:
        if event == "pull_request":
            payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
            paths = changed(payload["pull_request"]["base"]["sha"], "HEAD")
            only_ui = frontend_only(paths)
            signed_update = signed_update_changed(paths)
        elif event == "push":
            sha = git("rev-parse", "HEAD")
            parents = git("show", "-s", "--format=%P", sha).split()
            if len(parents) == 2:
                paths = changed(parents[0], sha)
                only_ui = frontend_only(paths)
                verified = proof(github_api, os.environ["GITHUB_REPOSITORY"], sha, parents,
                                 lambda c: git("rev-parse", f"{c}^{{tree}}"),
                                 lambda a, b: subprocess.run(["git", "merge-base", "--is-ancestor", a, b]).returncode == 0,
                                 paths)
    except Exception as error:
        # Do not reveal API credentials or response contents. Fall back to
        # all checks if GitHub or local metadata cannot prove reuse.
        print(f"CI evidence unavailable ({type(error).__name__}); running full checks.")
        only_ui = False
        signed_update = event == "pull_request"
        verified = Evidence()
    plan = choose(event, ref_type, only_ui, verified)
    print(f"Scope frontend-only={only_ui}; verified exact PR={verified}; execute={plan}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"tree={git('rev-parse','HEAD^{tree}')}",file=output)
        for key, value in (("cloud", plan.cloud), ("frontend", plan.frontend), ("browser", plan.browser), ("signed_update", signed_update)):
            print(f"{key}={str(value).lower()}", file=output)


if __name__ == "__main__":
    main()
