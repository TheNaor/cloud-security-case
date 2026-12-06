from dataclasses import dataclass, field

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


def probe_ports(low, high):
    if high - low < 16:
        return list(range(low, high + 1))
    return [p for p in WELL_KNOWN_PORTS if low <= p <= high] or [low]
