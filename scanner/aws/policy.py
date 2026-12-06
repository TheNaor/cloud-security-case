import fnmatch
from dataclasses import dataclass, field


@dataclass
class Decision:
    action: str
    resource: str
    allowed: bool
    granted_by: list = field(default_factory=list)
    blocked_by: str = ""
    caveats: list = field(default_factory=list)


def _listify(value):
    return value if isinstance(value, list) else [value]


def _match(patterns, value, ignore_case=False):
    for pattern in _listify(patterns):
        if ignore_case:
            pattern, candidate = pattern.lower(), value.lower()
        else:
            candidate = value
        if fnmatch.fnmatchcase(candidate, pattern):
            return True
    return False


def _applies(statement, action, resource):
    if "Action" in statement:
        action_hit = _match(statement["Action"], action, ignore_case=True)
    elif "NotAction" in statement:
        action_hit = not _match(statement["NotAction"], action, ignore_case=True)
    else:
        return False
    if "Resource" in statement:
        resource_hit = _match(statement["Resource"], resource)
    elif "NotResource" in statement:
        resource_hit = not _match(statement["NotResource"], resource)
    else:
        resource_hit = True
    return action_hit and resource_hit


def _scan(documents, action, resource):
    hits = {"allow": [], "allow_if": [], "deny": [], "deny_if": []}
    for name, document in documents:
        for index, statement in enumerate(_listify(document.get("Statement", []))):
            if not _applies(statement, action, resource):
                continue
            label = f"{name} / {statement.get('Sid', f'statement {index}')}"
            key = statement["Effect"].lower() + ("_if" if statement.get("Condition") else "")
            hits[key].append(label)
    return hits


def decide(action, resource, identity, boundary=None, scps=None):
    """Can the role perform action on resource?

    identity: [(name, document)] attached and inline policies.
    boundary: None when the role has none, else (name, document or None if unreadable).
    scps:     None when not collected, else [(name, document)].
    Conditions are never evaluated: a conditional allow counts as an allow with a
    caveat, a conditional deny is not trusted to block and is reported as a caveat.
    """
    decision = Decision(action, resource, allowed=False)

    hits = _scan(identity, action, resource)
    if hits["deny"]:
        decision.blocked_by = f"explicit deny in {hits['deny'][0]}"
        return decision
    grants = hits["allow"] + hits["allow_if"]
    if not grants:
        decision.blocked_by = "no identity policy allows it"
        return decision
    if not hits["allow"]:
        decision.caveats.append(f"{action} is granted only by conditional statements; conditions are not evaluated")
    for label in hits["deny_if"]:
        decision.caveats.append(f"conditional deny in {label} is not evaluated")

    if boundary:
        name, document = boundary
        if document is None:
            decision.caveats.append(f"permissions boundary {name} could not be read")
        else:
            bound = _scan([(name, document)], action, resource)
            if bound["deny"] or not (bound["allow"] or bound["allow_if"]):
                decision.blocked_by = f"permissions boundary {name} does not allow it"
                return decision
            if not bound["allow"]:
                decision.caveats.append(f"permissions boundary {name} allows {action} only conditionally")

    if scps:
        org = _scan(scps, action, resource)
        if org["deny"]:
            decision.blocked_by = f"service control policy {org['deny'][0]}"
            return decision
        for label in org["deny_if"]:
            decision.caveats.append(f"conditional deny in SCP {label} is not evaluated")

    decision.allowed = True
    decision.granted_by = grants
    return decision
