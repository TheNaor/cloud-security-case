from . import network
from .data import MissingData, api
from .policy import decide

CHECK_ID = "aws-ec2-internet-exposed-privileged-role"

FINDING = "FINDING"
NO_FINDING = "NO_FINDING"
INCONCLUSIVE = "INCONCLUSIVE"

CAPABILITIES = [
    {
        "name": "change IAM permissions (privilege escalation)",
        "severity": "critical",
        "probes": [
            ("iam:AttachRolePolicy", "arn:aws:iam::{account}:role/any-role"),
            ("iam:PutRolePolicy", "arn:aws:iam::{account}:role/any-role"),
            ("iam:UpdateAssumeRolePolicy", "arn:aws:iam::{account}:role/any-role"),
            ("iam:CreatePolicyVersion", "arn:aws:iam::{account}:policy/any-policy"),
            ("iam:CreateAccessKey", "arn:aws:iam::{account}:user/any-user"),
        ],
    },
    {
        "name": "read any secret",
        "severity": "high",
        "probes": [
            ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:{region}:{account}:secret:any-secret"),
            ("ssm:GetParameter", "arn:aws:ssm:{region}:{account}:parameter/any-parameter"),
        ],
    },
    {
        "name": "read any stored data",
        "severity": "high",
        "probes": [
            ("s3:GetObject", "arn:aws:s3:::any-bucket/any-key"),
            ("dynamodb:Scan", "arn:aws:dynamodb:{region}:{account}:table/any-table"),
        ],
    },
]


def _name(instance):
    return next((t["Value"] for t in instance.get("Tags", []) if t["Key"] == "Name"), instance["InstanceId"])


def _result(instance, snapshot):
    return {
        "check_id": CHECK_ID,
        "resource": f"arn:aws:ec2:{snapshot['region']}:{snapshot['account_id']}:instance/{instance['InstanceId']}",
        "name": _name(instance),
        "verdict": NO_FINDING,
        "severity": None,
        "summary": "",
        "evidence": {"network": [], "identity": []},
        "caveats": [],
        "remediation": [],
    }


def _role_policies(role, iam):
    managed = {p["Arn"]: p for p in iam.get("Policies", [])}

    def document(arn):
        policy = managed.get(arn)
        if not policy:
            return None
        return next((v["Document"] for v in policy["PolicyVersionList"] if v["IsDefaultVersion"]), None)

    identity = [(f"inline policy {p['PolicyName']}", p["PolicyDocument"]) for p in role.get("RolePolicyList", [])]
    unreadable = []
    for attached in role.get("AttachedManagedPolicies", []):
        doc = document(attached["PolicyArn"])
        if doc is None:
            unreadable.append(attached["PolicyName"])
        else:
            identity.append((f"managed policy {attached['PolicyName']}", doc))

    boundary = None
    boundary_arn = role.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    if boundary_arn:
        boundary = (boundary_arn.split("/")[-1], document(boundary_arn))
    return identity, boundary, unreadable


def _scps(snapshot):
    try:
        return [(p["Name"], p["Content"]) for p in api(snapshot, "organizations:EffectivePolicies")["Policies"]]
    except MissingData:
        return None


def evaluate_instance(instance, snapshot):
    result = _result(instance, snapshot)

    try:
        reach = network.analyse(instance, snapshot)
    except MissingData as missing:
        result["verdict"] = INCONCLUSIVE
        result["summary"] = f"Cannot determine internet exposure: {missing}."
        result["remediation"] = [f"Grant the scanner role read access for {missing.api} and rescan."]
        return result

    result["evidence"]["network"] = reach.evidence
    result["caveats"] += reach.caveats
    if not reach.reachable:
        blocker = next(e["detail"] for e in reach.evidence if not e["pass"])
        result["summary"] = f"Not reachable from the internet: {blocker}."
        return result

    ports = ", ".join(f"tcp/{p}" for p in reach.ports)
    profile_arn = instance.get("IamInstanceProfile", {}).get("Arn")
    if not profile_arn:
        result["summary"] = f"Reachable from the internet on {ports}, but no IAM role is attached."
        return result

    try:
        iam = api(snapshot, "iam:GetAccountAuthorizationDetails")
    except MissingData as missing:
        result["verdict"] = INCONCLUSIVE
        result["summary"] = (
            f"Reachable from the internet on {ports}, but the permissions of its role "
            f"could not be read ({missing})."
        )
        result["remediation"] = ["Grant the scanner role iam:GetAccountAuthorizationDetails and rescan."]
        return result

    role = next(
        (r for r in iam["RoleDetailList"] if any(p["Arn"] == profile_arn for p in r.get("InstanceProfileList", []))),
        None,
    )
    if role is None:
        result["verdict"] = INCONCLUSIVE
        result["summary"] = f"Reachable from the internet on {ports}, but instance profile {profile_arn} has no role in the IAM data."
        return result

    identity, boundary, unreadable = _role_policies(role, iam)
    scps = _scps(snapshot)
    names = {"account": snapshot["account_id"], "region": snapshot["region"]}

    granted, blocked_notes = [], []
    for capability in CAPABILITIES:
        for action, resource in capability["probes"]:
            decision = decide(action, resource.format(**names), identity, boundary, scps)
            if decision.allowed:
                granted.append((capability, decision))
                result["caveats"] += decision.caveats
            elif decision.blocked_by != "no identity policy allows it":
                blocked_notes.append((decision.blocked_by, action))

    identity_evidence = result["evidence"]["identity"]
    identity_evidence.append({"pass": True, "detail": f"instance profile maps to role {role['RoleName']}"})
    for capability, decision in granted:
        identity_evidence.append({
            "pass": True,
            "detail": f"{decision.action} allowed on any resource by {'; '.join(decision.granted_by)}",
        })
    for reason in dict.fromkeys(reason for reason, _ in blocked_notes):
        actions = ", ".join(action for r, action in blocked_notes if r == reason)
        identity_evidence.append({"pass": False, "detail": f"{reason}: {actions}"})

    if not granted:
        if unreadable:
            result["verdict"] = INCONCLUSIVE
            result["summary"] = (
                f"Reachable from the internet on {ports}; role {role['RoleName']} has attached policies "
                f"that could not be read: {', '.join(unreadable)}."
            )
            return result
        result["summary"] = (
            f"Reachable from the internet on {ports}, but role {role['RoleName']} has no unscoped "
            "access to data, secrets or IAM."
        )
        return result

    imds_v1 = instance.get("MetadataOptions", {}).get("HttpTokens") != "required"
    if imds_v1:
        identity_evidence.append({
            "pass": True,
            "detail": "IMDSv1 is enabled, so a request-forgery bug in the service is enough to steal the role credentials",
        })
    if scps is None:
        result["caveats"].append("organization service control policies were not collected; one could still deny these actions")
    for name in unreadable:
        result["caveats"].append(f"attached policy {name} could not be read; the role may allow more than listed")
    result["caveats"] = list(dict.fromkeys(result["caveats"]))

    capabilities = list(dict.fromkeys(c["name"] for c, _ in granted))
    result["verdict"] = FINDING
    result["severity"] = "critical" if any(c["severity"] == "critical" for c, _ in granted) else "high"
    result["summary"] = (
        f"Reachable from the internet on {ports} and its role {role['RoleName']} can "
        f"{', '.join(capabilities)}. Compromising the service on this instance gives an attacker those permissions."
    )

    for rule in reach.open_rules:
        span = rule["from"] if rule["from"] == rule["to"] else f"{rule['from']}-{rule['to']}"
        result["remediation"].append(
            f"Restrict {rule['group_id']} ({rule['group_name']}) tcp/{span} to known source ranges, "
            "or remove the rule and reach the instance through SSM Session Manager or a load balancer."
        )
    for statement in dict.fromkeys(label for _, d in granted for label in d.granted_by):
        result["remediation"].append(
            f"Scope {statement} on role {role['RoleName']} to the specific resources this workload needs."
        )
    if imds_v1:
        result["remediation"].append("Require IMDSv2 on the instance (HttpTokens=required, hop limit 1).")
    return result


def run(snapshot):
    try:
        reservations = api(snapshot, "ec2:DescribeInstances")["Reservations"]
    except MissingData as missing:
        return [{
            "check_id": CHECK_ID,
            "resource": f"arn:aws:iam::{snapshot.get('account_id', 'unknown')}:root",
            "name": "account",
            "verdict": INCONCLUSIVE,
            "severity": None,
            "summary": f"Instances could not be listed ({missing}); nothing was evaluated.",
            "evidence": {"network": [], "identity": []},
            "caveats": [],
            "remediation": ["Grant the scanner role ec2:DescribeInstances and rescan."],
        }]
    instances = [i for r in reservations for i in r["Instances"] if i.get("State", {}).get("Name") == "running"]
    return [evaluate_instance(instance, snapshot) for instance in instances]
