from ..data import MissingData, api
from ..reach import INTERNET, Reachability, probe_ports


def _network_id(url):
    return url.split("/projects/")[-1]


def _targets(rule, instance):
    tags = rule.get("targetTags")
    accounts = rule.get("targetServiceAccounts")
    if not tags and not accounts:
        return True
    if tags and set(tags) & set(instance.get("tags", {}).get("items", [])):
        return True
    emails = {account["email"] for account in instance.get("serviceAccounts", [])}
    return bool(accounts and set(accounts) & emails)


def _port_ranges(entries):
    ranges = []
    for entry in entries:
        if entry["IPProtocol"] not in ("tcp", "all"):
            continue
        for spec in entry.get("ports") or ["0-65535"]:
            low, _, high = spec.partition("-")
            ranges.append((int(low), int(high or low)))
    return ranges


def _covers(rule, port):
    entries = rule.get("allowed") or rule.get("denied") or []
    return any(low <= port <= high for low, high in _port_ranges(entries))


def _winner(rules, port):
    matching = [r for r in rules if INTERNET in r.get("sourceRanges", []) and _covers(r, port)]
    if not matching:
        return None
    return min(matching, key=lambda r: (r.get("priority", 1000), "allowed" in r))


def _label(rule):
    return f"{rule['name']} (priority {rule.get('priority', 1000)})"


def analyse(instance, snapshot):
    result = Reachability()

    interfaces = instance.get("networkInterfaces", [])
    external = [
        (interface, config["natIP"])
        for interface in interfaces
        for config in interface.get("accessConfigs", [])
        if config.get("natIP")
    ]
    if external:
        result.step(True, f"external IPv4 address {external[0][1]} on {external[0][0].get('name', 'nic0')}")
    else:
        result.step(False, "no external IPv4 address")
    networks = {_network_id(i["network"]) for i, _ in external} or {_network_id(i["network"]) for i in interfaces}

    missing = None
    open_ports, rules = [], []
    try:
        firewalls = api(snapshot, "compute.firewalls.list")
    except MissingData as error:
        missing = error
    else:
        rules = [
            rule for rule in firewalls
            if _network_id(rule["network"]) in networks
            and rule.get("direction", "INGRESS") == "INGRESS"
            and not rule.get("disabled")
            and _targets(rule, instance)
        ]
        opened = [r for r in rules if "allowed" in r and INTERNET in r.get("sourceRanges", [])]
        candidates = sorted({
            port for rule in opened for low, high in _port_ranges(rule["allowed"]) for port in probe_ports(low, high)
        })
        if not candidates:
            result.step(False, f"no firewall rule that applies to this instance allows {INTERNET} on TCP")
        for port in candidates:
            winner = _winner(rules, port)
            if "allowed" in winner:
                open_ports.append(port)
                result.step(True, f"firewall rule {_label(winner)} allows tcp/{port} from {INTERNET}")
            else:
                allow = next(r for r in opened if _covers(r, port))
                result.step(False, f"firewall rule {_label(winner)} denies tcp/{port} ahead of {_label(allow)}")
        if any("denied" in r and INTERNET not in r.get("sourceRanges", []) for r in rules):
            result.caveats.append("deny rules for narrower source ranges were not evaluated")

    blocked = any(not step["pass"] for step in result.evidence) and not open_ports or not external
    if missing and not blocked:
        raise missing
    if missing:
        result.caveats.append(f"{missing.api} was unavailable, but another layer already blocks the path")

    result.reachable = not blocked and bool(open_ports)
    result.ports = open_ports if result.reachable else []
    result.open_rules = [r for r in rules if "allowed" in r and any(_winner(rules, p) is r for p in open_ports)]
    return result
