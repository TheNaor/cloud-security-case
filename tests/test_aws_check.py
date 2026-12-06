import copy
import pathlib
import unittest

from scanner.aws import check
from scanner.data import load
from scanner.aws.policy import decide

FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "aws"


def verdicts(snapshot):
    return {r["name"]: r for r in check.run(snapshot)}


class ProdAccount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = load(FIXTURES / "prod-account.json")
        cls.results = verdicts(cls.snapshot)

    def test_exposed_instance_with_broad_role_is_a_finding(self):
        result = self.results["bastion-prod"]
        self.assertEqual(result["verdict"], check.FINDING)
        self.assertEqual(result["severity"], "high")
        self.assertTrue(result["remediation"])
        self.assertTrue(any("service control policies" in c for c in result["caveats"]))

    def test_same_group_and_role_in_private_subnet_is_not(self):
        result = self.results["batch-worker"]
        self.assertEqual(result["verdict"], check.NO_FINDING)
        self.assertIn("Not reachable", result["summary"])

    def test_network_acl_deny_overrides_open_security_group(self):
        result = self.results["locked-down-jump"]
        self.assertEqual(result["verdict"], check.NO_FINDING)
        self.assertIn("acl-0nossh", result["summary"])

    def test_exposed_instance_with_scoped_role_is_not(self):
        self.assertEqual(self.results["public-web"]["verdict"], check.NO_FINDING)

    def test_permissions_boundary_neutralises_admin_policy(self):
        result = self.results["sandbox-dev"]
        self.assertEqual(result["verdict"], check.NO_FINDING)
        self.assertTrue(any("sandbox-boundary" in e["detail"] for e in result["evidence"]["identity"]))

    def test_removing_the_boundary_makes_it_critical(self):
        snapshot = copy.deepcopy(self.snapshot)
        role = snapshot["iam:GetAccountAuthorizationDetails"]["RoleDetailList"][2]
        del role["PermissionsBoundary"]
        result = verdicts(snapshot)["sandbox-dev"]
        self.assertEqual(result["verdict"], check.FINDING)
        self.assertEqual(result["severity"], "critical")

    def test_scp_deny_removes_the_finding(self):
        snapshot = copy.deepcopy(self.snapshot)
        snapshot["organizations:EffectivePolicies"] = {"Policies": [{
            "Name": "deny-data-outside-pipeline",
            "Content": {"Statement": [{
                "Sid": "DenyData",
                "Effect": "Deny",
                "Action": ["s3:GetObject", "secretsmanager:GetSecretValue"],
                "Resource": "*",
            }]},
        }]}
        self.assertEqual(verdicts(snapshot)["bastion-prod"]["verdict"], check.NO_FINDING)

    def test_missing_network_acl_data_keeps_finding_with_caveat(self):
        snapshot = copy.deepcopy(self.snapshot)
        del snapshot["ec2:DescribeNetworkAcls"]
        result = verdicts(snapshot)["bastion-prod"]
        self.assertEqual(result["verdict"], check.FINDING)
        self.assertTrue(any("network ACLs not evaluated" in c for c in result["caveats"]))

    def test_missing_route_tables_is_inconclusive(self):
        snapshot = copy.deepcopy(self.snapshot)
        snapshot["ec2:DescribeRouteTables"] = {"Error": {"Code": "UnauthorizedOperation"}}
        self.assertEqual(verdicts(snapshot)["bastion-prod"]["verdict"], check.INCONCLUSIVE)


    def test_proven_block_holds_even_when_other_network_data_is_missing(self):
        snapshot = copy.deepcopy(self.snapshot)
        snapshot["ec2:DescribeSecurityGroups"] = {"Error": {"Code": "UnauthorizedOperation"}}
        results = verdicts(snapshot)
        self.assertEqual(results["batch-worker"]["verdict"], check.NO_FINDING)
        self.assertTrue(results["batch-worker"]["caveats"])
        self.assertEqual(results["bastion-prod"]["verdict"], check.INCONCLUSIVE)


class IamAccessDenied(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = verdicts(load(FIXTURES / "iam-access-denied.json"))

    def test_exposed_instance_is_inconclusive_not_clean(self):
        result = self.results["bastion-prod"]
        self.assertEqual(result["verdict"], check.INCONCLUSIVE)
        self.assertIn("AccessDenied", result["summary"])

    def test_unexposed_instance_does_not_need_iam_data(self):
        self.assertEqual(self.results["batch-worker"]["verdict"], check.NO_FINDING)


class PolicyEvaluation(unittest.TestCase):
    ALLOW_ALL = ("p", {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})

    def test_explicit_deny_wins(self):
        deny = ("d", {"Statement": [{"Effect": "Deny", "Action": "s3:Get*", "Resource": "*"}]})
        self.assertFalse(decide("s3:GetObject", "arn:aws:s3:::b/k", [self.ALLOW_ALL, deny]).allowed)

    def test_conditional_allow_is_reported_with_a_caveat(self):
        conditional = ("c", {"Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        }]})
        decision = decide("s3:GetObject", "arn:aws:s3:::b/k", [conditional])
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.caveats)

    def test_not_action_allow(self):
        policy = ("n", {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]})
        self.assertTrue(decide("s3:GetObject", "arn:aws:s3:::b/k", [policy]).allowed)
        self.assertFalse(decide("iam:PutRolePolicy", "arn:aws:iam::1:role/r", [policy]).allowed)


if __name__ == "__main__":
    unittest.main()
