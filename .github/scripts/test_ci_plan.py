import unittest
from ci_plan import (Evidence, choose, frontend_only, policy_changed, proof,
                     successful_jobs, signed_update_changed, CLOUD_LINUX_SHARDS)


class PlanTests(unittest.TestCase):
    def test_frontend_allowlist(self):
        self.assertTrue(frontend_only(["frontend/src/DeviceList.vue", "web/dashboard.js.br", "tests/dashboard_control_console.py", "release.version", "docs/releases/cloud-v1.md"]))
        for path in ("Cargo.toml", "src/relay.rs", ".github/workflows/ci.yml", ".github/scripts/ci_plan.py", "frontend/package-lock.json", "tests/tenant_relay_matrix.py", "web/new.js"):
            self.assertFalse(frontend_only(["frontend/src/DeviceList.vue", path]), path)

    def test_signed_update_path(self):
        self.assertTrue(signed_update_changed(["src/web_update.rs"]))
        self.assertTrue(signed_update_changed(["tests/tenant_relay_matrix.py"]))
        self.assertFalse(signed_update_changed(["frontend/src/DeviceList.vue", "src/storage.rs"]))

    def test_event_and_release_gates(self):
        self.assertEqual(choose("pull_request", "branch", True, Evidence()), Evidence(False, True, True))
        self.assertEqual(choose("push", "branch", True, Evidence()), Evidence(True, True, True))
        self.assertEqual(choose("push", "branch", True, Evidence(False, True, True)), Evidence(False, False, False))
        self.assertEqual(choose("push", "tag", True, Evidence(False, True, True)), Evidence(True, False, False))
        self.assertEqual(choose("push", "tag", False, Evidence(True, True, True)), Evidence(False, False, False))
        self.assertEqual(choose("workflow_dispatch", "tag", False, Evidence(True, True, True)), Evidence(True, True, True))

    def test_exact_pr_proof(self):
        repo="owner/cloud"
        base="a"*40
        head="b"*40
        merge="c"*40
        run={"head_sha":head,"event":"pull_request","head_repository":{"full_name":repo},"pull_requests":[{"number":4,"head":{"sha":head},"base":{"sha":base}}],"status":"completed","conclusion":"success","run_number":1,"run_attempt":1,"id":5,"head_branch":"feature","created_at":"2026-12-30T01:00:00Z"}
        merged={"merged":True,"merge_commit_sha":merge,"number":4,"base":{"ref":"main","sha":base},"head":{"sha":head,"ref":"feature","repo":{"full_name":repo}},"created_at":"2026-12-30T00:00:00Z","merged_at":"2026-12-30T02:00:00Z"}
        ci=[{"name":n,"status":"completed","conclusion":"success"} for n in ("cloud-linux","frontend","cloud-release-native","cloud-linux-build",
                   *(f"cloud-linux-test ({fixture})" for fixture in CLOUD_LINUX_SHARDS))]
        browsers=[{"name":n,"status":"completed","conclusion":"success"} for n in ("integration-dashboard","dashboard-browser (chromium)","dashboard-browser (webkit)")]
        attestation={"name":"plan","status":"completed","conclusion":"success","steps":[{"name":"Source tree same","status":"completed","conclusion":"success"}]}
        selected={"names":ci}
        def api(path):
            if "/commits/" in path:return [{"number":4}]
            if "/pulls/4" in path:return merged
            if "/workflows/" in path:
                selected["names"]=browsers if "compatibility.yml" in path else ci
                return {"workflow_runs":[run]}
            if "/attempts/" in path:return {"total_count":len(selected["names"])+1,"jobs":selected["names"]+[attestation]}
            raise AssertionError(path)
        def verified(paths=["src/relay.rs"],parents=[base,head],tree=lambda c:"same"):
            return proof(api,repo,merge,parents,tree,lambda a,b:True,paths)
        self.assertEqual(verified(),Evidence(True,True,True))
        # GitHub can omit the pull_requests array for completed merged PRs.
        run["pull_requests"]=[]
        self.assertEqual(verified(),Evidence(True,True,True))
        attestation["steps"][0]["name"]="Source tree different"
        self.assertEqual(verified(),Evidence())
        attestation["steps"][0]["name"]="Source tree same"
        self.assertEqual(verified(parents=[base]),Evidence())
        self.assertEqual(verified(tree=lambda c:c),Evidence())
        self.assertEqual(verified(paths=[".github/workflows/ci.yml"]),Evidence())
        ci[2]["conclusion"]="skipped"
        self.assertEqual(verified(),Evidence(False,True,True))
        ci[2]["conclusion"]="success"
        ci[0]["conclusion"]="skipped"
        self.assertEqual(verified(),Evidence(False,True,True))
        ci[0]["conclusion"]="success"
        # All shards and the build must be present, completed and successful;
        # the aggregate check alone cannot prove a skipped or missing matrix.
        for i in range(3,len(ci)):
            ci[i]["conclusion"]="skipped"
            self.assertEqual(verified(),Evidence(False,True,True))
            ci[i]["conclusion"]="success"
        missing=ci.pop()
        self.assertEqual(verified(),Evidence(False,True,True))
        ci.append(missing)
        browsers[2]["conclusion"]="failure"
        self.assertEqual(verified(),Evidence(True,True,False))
        run["conclusion"]="failure"
        self.assertEqual(verified(),Evidence())
        run["conclusion"]="success"
        run["head_repository"]={"full_name":"fork/cloud"}
        self.assertEqual(verified(),Evidence())
        run["head_repository"]={"full_name":repo}
        merged["base"]["sha"]="other"
        self.assertEqual(verified(),Evidence())


if __name__=="__main__":
    unittest.main()
