from dataclasses import dataclass, field

SCOPE_PREFIX = "https://www.googleapis.com/auth/"
CLOUD_PLATFORM = SCOPE_PREFIX + "cloud-platform"

NARROW_SCOPES = {
    "storage.objects.get": {"devstorage.read_only", "devstorage.read_write", "devstorage.full_control"},
    "bigquery.tables.getData": {"bigquery"},
}


@dataclass
class Decision:
    permission: str
    allowed: bool = False
    granted_by: list = field(default_factory=list)
    blocked_by: str = ""
    caveats: list = field(default_factory=list)


def grants_for(email, policy):
    member = f"serviceAccount:{email}"
    return [
        (binding["role"], bool(binding.get("condition")))
        for binding in policy.get("bindings", [])
        if member in binding.get("members", [])
    ]


def scope_allows(permission, scopes):
    if CLOUD_PLATFORM in scopes:
        return True
    return any(SCOPE_PREFIX + name in scopes for name in NARROW_SCOPES.get(permission, ()))


def decide(permission, grants, role_permissions, scopes):
    """Effective access from a VM is the IAM grant intersected with the instance access scopes.

    grants:           [(role, conditional)] project-level bindings of the service account.
    role_permissions: {role: set of permissions}; roles whose definition could not be read are absent.
    Binding conditions are not evaluated: a conditional grant counts, with a caveat.
    """
    decision = Decision(permission)
    holders = [(role, conditional) for role, conditional in grants if permission in role_permissions.get(role, ())]
    if not holders:
        decision.blocked_by = "no project-level role grants it"
        return decision
    if not scope_allows(permission, scopes):
        decision.blocked_by = "instance access scopes do not allow it"
        decision.granted_by = [role for role, _ in holders]
        return decision
    decision.allowed = True
    decision.granted_by = [role for role, _ in holders]
    if all(conditional for _, conditional in holders):
        decision.caveats.append(f"{permission} is granted only by conditional bindings; conditions are not evaluated")
    return decision
