import copy
import datetime
import json
import pathlib
import unittest

from scanner.aws import check, collect
from scanner.data import load

try:
    import boto3
    from botocore.stub import Stubber
except ImportError:
    boto3 = None

FIXTURE = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "aws" / "prod-account.json"


def wire_shape(iam):
    """The IAM API returns policy documents as JSON strings; boto3 decodes them after the call."""
    iam = copy.deepcopy(iam)
    for role in iam["RoleDetailList"]:
        for profile in role["InstanceProfileList"]:
            profile.update(Path="/", InstanceProfileId="AIPAEXAMPLEEXAMPLE00", CreateDate=datetime.datetime(2026, 1, 1), Roles=[])
        for policy in role["RolePolicyList"]:
            policy["PolicyDocument"] = json.dumps(policy["PolicyDocument"])
    for policy in iam["Policies"]:
        for version in policy["PolicyVersionList"]:
            version["Document"] = json.dumps(version["Document"])
    return iam


class StubbedSession:
    def __init__(self, fixture, denied=()):
        real = boto3.Session(aws_access_key_id="x", aws_secret_access_key="x", region_name=fixture["region"])
        self.clients = {name: real.client(name) for name in ("sts", "ec2", "iam")}
        self.stubs = {name: Stubber(client) for name, client in self.clients.items()}
        self.stubs["sts"].add_response("get_caller_identity", {"Account": fixture["account_id"]})
        for key, service, operation, _ in collect.CALLS:
            if key in denied:
                self.stubs[service].add_client_error(operation, service_error_code="AccessDenied")
            else:
                response = wire_shape(fixture[key]) if service == "iam" else fixture[key]
                self.stubs[service].add_response(operation, response)
        for stub in self.stubs.values():
            stub.activate()

    def client(self, name, region_name=None):
        return self.clients[name]


@unittest.skipUnless(boto3, "boto3 not installed")
class Collector(unittest.TestCase):
    def setUp(self):
        self.fixture = load(FIXTURE)

    def test_fixture_shapes_are_valid_aws_responses_and_round_trip(self):
        snapshot = collect.collect(StubbedSession(self.fixture), self.fixture["region"])
        self.assertEqual(
            [(r["name"], r["verdict"]) for r in check.run(snapshot)],
            [(r["name"], r["verdict"]) for r in check.run(self.fixture)],
        )

    def test_denied_call_is_recorded_not_raised(self):
        denied = "iam:GetAccountAuthorizationDetails"
        snapshot = collect.collect(StubbedSession(self.fixture, denied=[denied]), self.fixture["region"])
        self.assertEqual(snapshot[denied]["Error"]["Code"], "AccessDenied")
        results = {r["name"]: r["verdict"] for r in check.run(snapshot)}
        self.assertEqual(results["bastion-prod"], check.INCONCLUSIVE)


if __name__ == "__main__":
    unittest.main()
