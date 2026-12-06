from dataclasses import dataclass, field

from .data import MissingData, api

INTERNET = "0.0.0.0/0"
WELL_KNOWN_PORTS = [22, 80, 443, 3389, 3306, 5432, 6379, 9200, 27017]


@dataclass
class Reachability:
    reachable: bool = False
    ports: list = field(default_factory=list)
    open_rules: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    caveats: list = field(default_factory=list)

    def step(self, passed, text):
        self.evidence.append({"pass": passed, "detail": text})
        return passed


def _route_table(instance, snapshot):
    tables = api(snapshot, "ec2:DescribeRouteTables")["RouteTables"]
    main = None
    for table in tables:
        for association in table.get("Associations", []):
            if association.get("SubnetId") == instance["SubnetId"]:
                return table
            if association.get("Main") and table["VpcId"] == instance["VpcId"]:
                main = table
    return main


def _internet_rules(instance, snapshot):
    groups = {g["GroupId"]: g for g in api(snapshot, "ec2:DescribeSecurityGroups")["SecurityGroups"]}
    rules = []
    attached = list(instance.get("SecurityGroups", []))
    for interface in instance.get("NetworkInterfaces", []):
        attached += interface.get("Groups", [])
    for group_id in dict.fromkeys(a["GroupId"] for a in attached):
        group = groups.get(group_id)
        if group is None:
            raise MissingData("ec2:DescribeSecurityGroups", f"{group_id} not returned")
        for permission in group.get("IpPermissions", []):
            if permission["IpProtocol"] not in ("tcp", "-1"):
                continue
            if not any(r.get("CidrIp") == INTERNET for r in permission.get("IpRanges", [])):
                continue
            everything = permission["IpProtocol"] == "-1"
            rules.append({
                "group_id": group["GroupId"],
                "group_name": group.get("GroupName", ""),
                "from": 0 if everything else permission["FromPort"],
                "to": 65535 if everything else permission["ToPort"],
            })
    return rules


def _probe_ports(low, high):
    if high - low < 16:
        return list(range(low, high + 1))
    return [p for p in WELL_KNOWN_PORTS if low <= p <= high] or [low]


def _network_acl(instance, snapshot):
    default = None
    for acl in api(snapshot, "ec2:DescribeNetworkAcls")["NetworkAcls"]:
        if any(a.get("SubnetId") == instance["SubnetId"] for a in acl.get("Associations", [])):
            return acl
        if acl.get("IsDefault") and acl["VpcId"] == instance["VpcId"]:
            default = acl
    return default


def _acl_verdict(acl, port):
    ingress = sorted((e for e in acl["Entries"] if not e["Egress"]), key=lambda e: e["RuleNumber"])
    for entry in ingress:
        if entry["Protocol"] not in ("-1", "6") or entry.get("CidrBlock") != INTERNET:
            continue
        ports = entry.get("PortRange")
        if ports and not ports["From"] <= port <= ports["To"]:
            continue
        return entry["RuleAction"], entry["RuleNumber"]
    return "deny", 32767


def analyse(instance, snapshot):
    result = Reachability()

    public_ip = instance.get("PublicIpAddress")
    result.step(bool(public_ip), f"public IPv4 address {public_ip}" if public_ip else "no public IPv4 address")

    missing = None
    try:
        table = _route_table(instance, snapshot)
        if table is None:
            raise MissingData("ec2:DescribeRouteTables", f"no route table found for {instance['SubnetId']}")
        default_route = next((r for r in table["Routes"] if r.get("DestinationCidrBlock") == INTERNET), None)
        target = (default_route or {}).get("GatewayId") or (default_route or {}).get("NatGatewayId") or "nothing"
        result.step(
            target.startswith("igw-"),
            f"subnet {instance['SubnetId']} uses {table['RouteTableId']}, default route goes to {target}",
        )
    except MissingData as error:
        missing = error

    rules = None
    try:
        rules = _internet_rules(instance, snapshot)
    except MissingData as error:
        missing = missing or error
    if rules:
        described = ", ".join(f"{r['group_id']} ({r['group_name']}) tcp/{_span(r)}" for r in rules)
        result.step(True, f"security groups allow {INTERNET} on {described}")
    elif rules is not None:
        result.step(False, f"no security group rule allows {INTERNET} on TCP")
    rules = rules or []

    candidates = sorted({port for r in rules for port in _probe_ports(r["from"], r["to"])})
    open_ports = candidates
    if candidates:
        try:
            acl = _network_acl(instance, snapshot)
        except MissingData as error:
            acl = None
            result.caveats.append(f"network ACLs not evaluated ({error}); one could still block these ports")
        if acl:
            verdicts = {port: _acl_verdict(acl, port) for port in candidates}
            open_ports = [port for port, (action, _) in verdicts.items() if action == "allow"]
            blocked = [f"tcp/{port} by rule {rule}" for port, (action, rule) in verdicts.items() if action == "deny"]
            if blocked:
                result.step(bool(open_ports), f"network ACL {acl['NetworkAclId']} denies {', '.join(blocked)}")
            else:
                result.step(True, f"network ACL {acl['NetworkAclId']} allows {_ports(open_ports)} from {INTERNET}")
            if any(e.get("CidrBlock") not in (None, INTERNET) for e in acl["Entries"] if not e["Egress"]):
                result.caveats.append(
                    f"network ACL {acl['NetworkAclId']} has rules for narrower source ranges that were not evaluated"
                )

    blocked = any(not step["pass"] for step in result.evidence)
    if missing and not blocked:
        raise missing
    if missing:
        result.caveats.append(f"{missing.api} was unavailable, but another layer already blocks the path")

    result.reachable = not blocked and bool(open_ports)
    result.ports = open_ports if result.reachable else []
    result.open_rules = [r for r in rules if any(r["from"] <= p <= r["to"] for p in open_ports)]
    return result


def _span(rule):
    return str(rule["from"]) if rule["from"] == rule["to"] else f"{rule['from']}-{rule['to']}"


def _ports(ports):
    return ", ".join(f"tcp/{p}" for p in ports)
