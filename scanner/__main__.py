import argparse
import json
import sys

from . import check
from .data import load

MARK = {True: "+", False: "-"}


def render(snapshot, results):
    lines = [f"Account {snapshot['account_id']} ({snapshot['region']}) - {check.CHECK_ID}", ""]
    for result in results:
        severity = f" {result['severity']}" if result["severity"] else ""
        lines.append(f"[{result['verdict']}{severity}] {result['name']}  {result['resource']}")
        lines.append(f"  {result['summary']}")
        for section in ("network", "identity"):
            if result["evidence"][section]:
                lines.append(f"  {section.capitalize()} evidence")
                lines += [f"    {MARK[e['pass']]} {e['detail']}" for e in result["evidence"][section]]
        if result["caveats"]:
            lines.append("  Not verified")
            lines += [f"    ? {caveat}" for caveat in result["caveats"]]
        if result["remediation"]:
            lines.append("  Remediation")
            lines += [f"    {n}. {step}" for n, step in enumerate(result["remediation"], 1)]
        lines.append("")
    counts = {v: sum(r["verdict"] == v for r in results) for v in (check.FINDING, check.INCONCLUSIVE, check.NO_FINDING)}
    lines.append(", ".join(f"{count} {verdict}" for verdict, count in counts.items()))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(prog="scanner", description="Internet-exposed EC2 instances with a privileged role")
    parser.add_argument("snapshot", help="JSON file of collected AWS API responses")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    snapshot = load(args.snapshot)
    results = check.run(snapshot)
    print(json.dumps(results, indent=2) if args.json else render(snapshot, results))
    return 1 if any(r["verdict"] == check.FINDING for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
