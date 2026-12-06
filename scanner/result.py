FINDING = "FINDING"
NO_FINDING = "NO_FINDING"
INCONCLUSIVE = "INCONCLUSIVE"


def new_result(check_id, resource, name):
    return {
        "check_id": check_id,
        "resource": resource,
        "name": name,
        "verdict": NO_FINDING,
        "severity": None,
        "summary": "",
        "evidence": {"network": [], "identity": []},
        "caveats": [],
        "remediation": [],
    }
