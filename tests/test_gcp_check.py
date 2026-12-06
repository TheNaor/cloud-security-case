import copy
import pathlib
import unittest

from scanner.data import load
from scanner.gcp import check, collect
from scanner.gcp.iam import CLOUD_PLATFORM
from scanner.result import FINDING, INCONCLUSIVE, NO_FINDING

FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "gcp"


def verdicts(snapshot):
    return {r["name"]: r for r in check.run(snapshot)}


def instance(snapshot, name):
    return next(i for i in snapshot["compute.instances.list"] if i["name"] == name)


class ProdProject(unittest.TestCase):
    def setUp(self):
        self.snapshot = load(FIXTURES / "prod-project.json")

    def test_verdicts(self):
        self.assertEqual(
            {name: r["verdict"] for name, r in verdicts(self.snapshot).items()},
            {
                "bastion-prod": FINDING,
                "batch-worker": NO_FINDING,
                "locked-down-jump": NO_FINDING,
                "public-web": NO_FINDING,
                "legacy-default-sa": NO_FINDING,
            },
        )

    def test_higher_priority_deny_is_named_as_the_blocker(self):
        self.assertIn("deny-ssh-restricted (priority 500)", verdicts(self.snapshot)["locked-down-jump"]["summary"])

    def test_removing_the_deny_rule_exposes_it(self):
        self.snapshot["compute.firewalls.list"] = [
            r for r in self.snapshot["compute.firewalls.list"] if r["name"] != "deny-ssh-restricted"
        ]
        self.assertEqual(verdicts(self.snapshot)["locked-down-jump"]["verdict"], FINDING)

    def test_deny_wins_a_priority_tie(self):
        for rule in self.snapshot["compute.firewalls.list"]:
            if rule["name"] == "deny-ssh-restricted":
                rule["priority"] = 1000
        self.assertEqual(verdicts(self.snapshot)["locked-down-jump"]["verdict"], NO_FINDING)

    def test_firewall_rule_for_another_tag_does_not_apply(self):
        instance(self.snapshot, "bastion-prod")["tags"]["items"] = ["batch"]
        result = verdicts(self.snapshot)["bastion-prod"]
        self.assertEqual(result["verdict"], NO_FINDING)
        self.assertIn("no firewall rule", result["summary"])

    def test_access_scopes_block_what_the_editor_role_grants(self):
        result = verdicts(self.snapshot)["legacy-default-sa"]
        self.assertTrue(any("access scopes" in e["detail"] for e in result["evidence"]["identity"]))

    def test_cloud_platform_scope_makes_the_same_instance_critical(self):
        instance(self.snapshot, "legacy-default-sa")["serviceAccounts"][0]["scopes"] = [CLOUD_PLATFORM]
        result = verdicts(self.snapshot)["legacy-default-sa"]
        self.assertEqual(result["verdict"], FINDING)
        self.assertEqual(result["severity"], "critical")
        self.assertTrue(any("Compute Engine default" in step for step in result["remediation"]))

    def test_unreadable_role_definition_is_inconclusive(self):
        del self.snapshot["iam.roles.get"]["roles/editor"]
        instance(self.snapshot, "legacy-default-sa")["serviceAccounts"][0]["scopes"] = [CLOUD_PLATFORM]
        self.assertEqual(verdicts(self.snapshot)["legacy-default-sa"]["verdict"], INCONCLUSIVE)

    def test_missing_firewall_data(self):
        self.snapshot["compute.firewalls.list"] = {"Error": {"Code": "PERMISSION_DENIED"}}
        results = verdicts(self.snapshot)
        self.assertEqual(results["bastion-prod"]["verdict"], INCONCLUSIVE)
        self.assertEqual(results["batch-worker"]["verdict"], NO_FINDING)
        self.assertTrue(results["batch-worker"]["caveats"])

    def test_conditional_binding_is_reported_with_a_caveat(self):
        for binding in self.snapshot["projects.getIamPolicy"]["bindings"]:
            if binding["role"] in ("roles/storage.objectViewer", "roles/secretmanager.secretAccessor"):
                binding["condition"] = {"title": "office-hours", "expression": "request.time.getHours() < 18"}
        result = verdicts(self.snapshot)["bastion-prod"]
        self.assertEqual(result["verdict"], FINDING)
        self.assertTrue(any("conditional" in c for c in result["caveats"]))


class ComputeApi(unittest.TestCase):
    def test_disabled_api_is_clean_but_denied_api_is_inconclusive(self):
        snapshot = load(FIXTURES / "prod-project.json")
        snapshot["compute.instances.list"] = {"Error": {"Code": "SERVICE_DISABLED"}}
        self.assertEqual([r["verdict"] for r in check.run(snapshot)], [NO_FINDING])
        snapshot["compute.instances.list"] = {"Error": {"Code": "PERMISSION_DENIED"}}
        self.assertEqual([r["verdict"] for r in check.run(snapshot)], [INCONCLUSIVE])

    def test_gcloud_errors_are_classified(self):
        disabled = "ERROR: (gcloud.compute.instances.list) Some requests did not succeed:\n - Compute Engine API has not been used\n  reason: SERVICE_DISABLED\n"
        self.assertEqual(collect.error_code(disabled), "SERVICE_DISABLED")
        self.assertTrue(collect.error_message(disabled).startswith("ERROR:"))
        self.assertEqual(collect.error_code("ERROR: caller does not have permission"), "PERMISSION_DENIED")


class IamAccessDenied(unittest.TestCase):
    def test_exposed_is_inconclusive_and_unexposed_is_clean(self):
        results = verdicts(load(FIXTURES / "iam-access-denied.json"))
        self.assertEqual(results["bastion-prod"]["verdict"], INCONCLUSIVE)
        self.assertIn("PERMISSION_DENIED", results["bastion-prod"]["summary"])
        self.assertEqual(results["batch-worker"]["verdict"], NO_FINDING)


class Collector(unittest.TestCase):
    def setUp(self):
        self.fixture = load(FIXTURES / "prod-project.json")
        self.calls = []

    def run_gcloud(self, arguments):
        self.calls.append(arguments)
        if arguments[:3] == ["compute", "instances", "list"]:
            return self.fixture["compute.instances.list"]
        if arguments[:3] == ["compute", "firewall-rules", "list"]:
            return self.fixture["compute.firewalls.list"]
        if arguments[:2] == ["projects", "get-iam-policy"]:
            return self.fixture["projects.getIamPolicy"]
        if arguments[:3] == ["iam", "roles", "describe"]:
            return self.fixture["iam.roles.get"].get(arguments[3], {"Error": {"Code": "ERROR", "Message": "not found"}})
        raise AssertionError(arguments)

    def test_snapshot_round_trips_and_only_describes_roles_of_instance_accounts(self):
        snapshot = collect.collect(self.fixture["project_id"], self.run_gcloud)
        self.assertEqual(
            {n: r["verdict"] for n, r in verdicts(snapshot).items()},
            {n: r["verdict"] for n, r in verdicts(self.fixture).items()},
        )
        self.assertNotIn("roles/owner", snapshot["iam.roles.get"])

    def test_every_command_is_a_read(self):
        collect.collect(self.fixture["project_id"], self.run_gcloud)
        verbs = {next(a for a in call if a in ("list", "describe", "get-iam-policy")) for call in self.calls}
        self.assertEqual(verbs, {"list", "describe", "get-iam-policy"})

    def test_custom_role_is_described_in_its_project(self):
        binding = {"role": "projects/p/roles/customReader", "members": self.fixture["projects.getIamPolicy"]["bindings"][0]["members"]}
        self.fixture["projects.getIamPolicy"]["bindings"].append(binding)
        collect.collect("p", self.run_gcloud)
        self.assertIn(["iam", "roles", "describe", "customReader", "--project", "p"], self.calls)


if __name__ == "__main__":
    unittest.main()
