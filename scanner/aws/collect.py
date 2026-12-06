import argparse
import json
import sys

CALLS = [
    ("ec2:DescribeInstances", "ec2", "describe_instances", {}),
    ("ec2:DescribeRouteTables", "ec2", "describe_route_tables", {}),
    ("ec2:DescribeSecurityGroups", "ec2", "describe_security_groups", {}),
    ("ec2:DescribeNetworkAcls", "ec2", "describe_network_acls", {}),
    (
        "iam:GetAccountAuthorizationDetails",
        "iam",
        "get_account_authorization_details",
        {"Filter": ["Role", "LocalManagedPolicy", "AWSManagedPolicy"]},
    ),
]


def _call(client, operation, params):
    from botocore.exceptions import ClientError

    try:
        return client.get_paginator(operation).paginate(**params).build_full_result()
    except ClientError as error:
        return {"Error": {"Code": error.response["Error"]["Code"], "Message": error.response["Error"]["Message"]}}


def collect(session, region):
    """Read-only: every call is a Describe/Get/List covered by the SecurityAudit policy."""
    snapshot = {
        "account_id": session.client("sts", region_name=region).get_caller_identity()["Account"],
        "region": region,
        "provider": "aws",
    }
    clients = {}
    for key, service, operation, params in CALLS:
        client = clients.setdefault(service, session.client(service, region_name=region))
        snapshot[key] = _call(client, operation, params)
    return snapshot


def main():
    parser = argparse.ArgumentParser(prog="scanner.aws.collect", description="Write a read-only snapshot of one AWS account and region")
    parser.add_argument("--profile", help="AWS profile to read from; default is the environment credentials")
    parser.add_argument("--region", required=True)
    parser.add_argument("--expect-account", help="abort unless the profile resolves to this account ID")
    parser.add_argument("-o", "--output", required=True)
    args = parser.parse_args()

    try:
        import boto3
    except ImportError:
        sys.exit("collection needs boto3: pip install boto3")

    session = boto3.Session(profile_name=args.profile)
    account = session.client("sts", region_name=args.region).get_caller_identity()["Account"]
    if args.expect_account and account != args.expect_account:
        sys.exit(f"credentials resolve to account {account}, expected {args.expect_account}; nothing collected")

    snapshot = collect(session, args.region)
    with open(args.output, "w") as handle:
        json.dump(snapshot, handle, indent=2, default=str)
    failed = [key for key, value in snapshot.items() if isinstance(value, dict) and "Error" in value]
    print(f"account {account} {args.region} -> {args.output}" + (f" (failed: {', '.join(failed)})" if failed else ""))


if __name__ == "__main__":
    main()
