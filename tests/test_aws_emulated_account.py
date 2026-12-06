import json
import unittest

from scanner.aws import check, collect

try:
    import boto3
    from moto import mock_aws
except ImportError:
    mock_aws = None

REGION = "eu-west-1"
ANYWHERE = "0.0.0.0/0"
TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
})


def policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def allow(sid, action, resource="*"):
    return {"Sid": sid, "Effect": "Allow", "Action": action, "Resource": resource}


def build_account(session):
    ec2 = session.client("ec2", region_name=REGION)
    iam = session.client("iam", region_name=REGION)

    vpc = ec2.create_vpc(CidrBlock="10.99.0.0/16")["Vpc"]["VpcId"]
    gateway = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    subnets = {
        name: ec2.create_subnet(VpcId=vpc, CidrBlock=cidr)["Subnet"]["SubnetId"]
        for name, cidr in {"public_a": "10.99.1.0/24", "private_a": "10.99.2.0/24", "public_b": "10.99.3.0/24"}.items()
    }

    public_routes = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=public_routes, DestinationCidrBlock=ANYWHERE, GatewayId=gateway)
    for name in ("public_a", "public_b"):
        ec2.associate_route_table(RouteTableId=public_routes, SubnetId=subnets[name])

    acl = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
    ec2.create_network_acl_entry(
        NetworkAclId=acl, RuleNumber=50, Protocol="6", RuleAction="deny", Egress=False,
        CidrBlock=ANYWHERE, PortRange={"From": 22, "To": 22},
    )
    for egress in (False, True):
        ec2.create_network_acl_entry(
            NetworkAclId=acl, RuleNumber=100, Protocol="-1", RuleAction="allow", Egress=egress, CidrBlock=ANYWHERE,
        )
    for existing in ec2.describe_network_acls()["NetworkAcls"]:
        for association in existing["Associations"]:
            if association["SubnetId"] == subnets["public_b"]:
                ec2.replace_network_acl_association(
                    AssociationId=association["NetworkAclAssociationId"], NetworkAclId=acl,
                )

    groups = {}
    for name, port in {"ssh-anywhere": 22, "public-https": 443}.items():
        groups[name] = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=groups[name], IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": ANYWHERE}],
        }])

    boundary = iam.create_policy(PolicyName="sandbox-boundary", PolicyDocument=policy(
        allow("Observability", ["logs:*", "cloudwatch:*"]),
        allow("SandboxBuckets", "s3:GetObject", "arn:aws:s3:::sandbox-*/*"),
    ))["Policy"]["Arn"]
    inline = {
        "app-data-role": policy(allow("AllBuckets", "s3:*"), allow("AllSecrets", "secretsmanager:GetSecretValue")),
        "web-assets-role": policy(allow("ReadAssets", "s3:GetObject", "arn:aws:s3:::web-assets/*")),
        "sandbox-admin-role": None,
    }
    for role, document in inline.items():
        extra = {"PermissionsBoundary": boundary} if role == "sandbox-admin-role" else {}
        iam.create_role(RoleName=role, AssumeRolePolicyDocument=TRUST, **extra)
        if document:
            iam.put_role_policy(RoleName=role, PolicyName="access", PolicyDocument=document)
        iam.create_instance_profile(InstanceProfileName=role)
        iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    iam.attach_role_policy(RoleName="sandbox-admin-role", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")

    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    instances = {
        "bastion-prod": ("public_a", True, "ssh-anywhere", "app-data-role"),
        "batch-worker": ("private_a", False, "ssh-anywhere", "app-data-role"),
        "locked-down-jump": ("public_b", True, "ssh-anywhere", "app-data-role"),
        "public-web": ("public_a", True, "public-https", "web-assets-role"),
        "sandbox-dev": ("public_a", True, "ssh-anywhere", "sandbox-admin-role"),
    }
    for name, (subnet, public, group, role) in instances.items():
        ec2.run_instances(
            ImageId=image, InstanceType="t4g.nano", MinCount=1, MaxCount=1,
            IamInstanceProfile={"Name": role},
            NetworkInterfaces=[{
                "DeviceIndex": 0, "SubnetId": subnets[subnet], "Groups": [groups[group]],
                "AssociatePublicIpAddress": public,
            }],
            TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
        )


@unittest.skipUnless(mock_aws, "moto not installed")
class EmulatedAccount(unittest.TestCase):
    """Resources are created and read back through the AWS SDK against moto, an AWS API emulator."""

    def test_collector_and_check_end_to_end(self):
        with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
            session = boto3.Session(aws_access_key_id="x", aws_secret_access_key="x", region_name=REGION)
            build_account(session)
            snapshot = collect.collect(session, REGION)

        self.assertFalse([key for key, value in snapshot.items() if isinstance(value, dict) and "Error" in value])
        results = {r["name"]: r for r in check.run(json.loads(json.dumps(snapshot, default=str)))}
        self.assertEqual(
            {name: r["verdict"] for name, r in results.items()},
            {
                "bastion-prod": check.FINDING,
                "batch-worker": check.NO_FINDING,
                "locked-down-jump": check.NO_FINDING,
                "public-web": check.NO_FINDING,
                "sandbox-dev": check.NO_FINDING,
            },
        )
        self.assertIn("rule 50", results["locked-down-jump"]["summary"])
        self.assertIn("Not reachable", results["batch-worker"]["summary"])
        self.assertTrue(any("sandbox-boundary" in e["detail"] for e in results["sandbox-dev"]["evidence"]["identity"]))


if __name__ == "__main__":
    unittest.main()
