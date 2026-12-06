from . import network
from ..data import MissingData, api
from ..result import FINDING, INCONCLUSIVE, NO_FINDING, new_result
from .iam import decide, grants_for

CHECK_ID = "gcp-compute-internet-exposed-privileged-service-account"

CAPABILITIES = [
    {
        "name": "change IAM policy or mint service account credentials (privilege escalation)",
        "severity": "critical",
        "permissions": [
            "resourcemanager.projects.setIamPolicy",
            "iam.serviceAccountKeys.create",
            "iam.serviceAccounts.getAccessToken",
        ],
    },
    {
        "name": "read any secret in the project",
        "severity": "high",
        "permissions": ["secretmanager.versions.access"],
    },
    {
        "name": "read any stored data in the project",
        "severity": "high",
        "permissions": ["storage.objects.get", "bigquery.tables.getData"],
    },
]


def scope(snapshot):
    return f"GCP project {snapshot['project_id']}"


def _result(instance, snapshot):
    zone = instance.get("zone", "").rsplit("/", 1)[-1]
    resource = f"//compute.googleapis.com/projects/{snapshot['project_id']}/zones/{zone}/instances/{instance['name']}"
    return new_result(CHECK_ID, resource, instance["name"])


def _role_permissions(roles, snapshot):
    definitions = snapshot.get("iam.roles.get") or {}
    readable, unreadable = {}, []
    for role in roles:
        definition = definitions.get(role)
        if not definition or "Error" in definition:
            unreadable.append(role)
        else:
            readable[role] = set(definition.get("includedPermissions", []))
    return readable, unreadable


def evaluate_instance(instance, snapshot):
    result = _result(instance, snapshot)

    try:
        reach = network.analyse(instance, snapshot)
    except MissingData as missing:
        result["verdict"] = INCONCLUSIVE
        result["summary"] = f"Cannot determine internet exposure: {missing}."
        result["remediation"] = ["Grant the scanner roles/compute.viewer on the project and rescan."]
        return result

    result["evidence"]["network"] = reach.evidence
    result["caveats"] += reach.caveats
    if not reach.reachable:
        blocker = next(e["detail"] for e in reach.evidence if not e["pass"])
        result["summary"] = f"Not reachable from the internet: {blocker}."
        return result

    ports = ", ".join(f"tcp/{p}" for p in reach.ports)
    account = next(iter(instance.get("serviceAccounts", [])), None)
    if not account:
        result["summary"] = f"Reachable from the internet on {ports}, but no service account is attached."
        return result
    email, scopes = account["email"], account.get("scopes", [])

    try:
        policy = api(snapshot, "projects.getIamPolicy")
    except MissingData as missing:
        result["verdict"] = INCONCLUSIVE
        result["summary"] = (
            f"Reachable from the internet on {ports}, but the roles of its service account "
            f"could not be read ({missing})."
        )
        result["remediation"] = ["Grant the scanner roles/iam.securityReviewer on the project and rescan."]
        return result

    grants = grants_for(email, policy)
    role_permissions, unreadable = _role_permissions([role for role, _ in grants], snapshot)

    granted, blocked = [], []
    for capability in CAPABILITIES:
        for permission in capability["permissions"]:
            decision = decide(permission, grants, role_permissions, scopes)
            if decision.allowed:
                granted.append((capability, decision))
                result["caveats"] += decision.caveats
            elif decision.granted_by:
                blocked.append((decision.blocked_by, permission, decision.granted_by))

    identity = result["evidence"]["identity"]
    identity.append({"pass": True, "detail": f"runs as service account {email}"})
    for _, decision in granted:
        identity.append({
            "pass": True,
            "detail": f"{decision.permission} granted project-wide by {', '.join(decision.granted_by)}",
        })
    for reason in dict.fromkeys(reason for reason, _, _ in blocked):
        held = ", ".join(f"{p} (from {', '.join(roles)})" for r, p, roles in blocked if r == reason)
        identity.append({"pass": False, "detail": f"{reason}: {held}"})

    if not granted:
        if unreadable:
            result["verdict"] = INCONCLUSIVE
            result["summary"] = (
                f"Reachable from the internet on {ports}; service account {email} has roles whose "
                f"definition could not be read: {', '.join(unreadable)}."
            )
            return result
        result["summary"] = (
            f"Reachable from the internet on {ports}, but service account {email} has no usable "
            "project-wide access to data, secrets or IAM."
        )
        return result

    result["caveats"] += [
        "hierarchical and network firewall policies were not collected; one could still block these ports",
        "IAM deny policies and organization policies were not collected; one could still deny these permissions",
    ]
    result["caveats"] += [f"role {role} could not be read; the service account may allow more than listed" for role in unreadable]
    result["caveats"] = list(dict.fromkeys(result["caveats"]))

    capabilities = list(dict.fromkeys(c["name"] for c, _ in granted))
    result["verdict"] = FINDING
    result["severity"] = "critical" if any(c["severity"] == "critical" for c, _ in granted) else "high"
    result["summary"] = (
        f"Reachable from the internet on {ports} and its service account {email} can "
        f"{', '.join(capabilities)}. Compromising the service on this instance gives an attacker those permissions."
    )

    for rule in reach.open_rules:
        result["remediation"].append(
            f"Narrow firewall rule {rule['name']} from 0.0.0.0/0 to known source ranges, or drop the external "
            "IP and connect through IAP TCP forwarding (source range 35.235.240.0/20)."
        )
    for role in dict.fromkeys(role for _, d in granted for role in d.granted_by):
        result["remediation"].append(
            f"Replace the project-level binding of {role} for {email} with grants on the specific "
            "resources this workload needs."
        )
    if email.endswith("-compute@developer.gserviceaccount.com"):
        result["remediation"].append("Run the instance as a dedicated service account, not the Compute Engine default.")
    return result


def run(snapshot):
    try:
        instances = api(snapshot, "compute.instances.list")
    except MissingData as missing:
        result = new_result(CHECK_ID, f"//cloudresourcemanager.googleapis.com/projects/{snapshot.get('project_id', 'unknown')}", "project")
        if missing.reason == "SERVICE_DISABLED":
            result["summary"] = "The Compute Engine API is disabled in this project, so it has no instances to evaluate."
            return [result]
        result["verdict"] = INCONCLUSIVE
        result["summary"] = f"Instances could not be listed ({missing}); nothing was evaluated."
        result["remediation"] = ["Grant the scanner roles/compute.viewer on the project and rescan."]
        return [result]
    return [evaluate_instance(i, snapshot) for i in instances if i.get("status") == "RUNNING"]
