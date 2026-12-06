import argparse
import json
import subprocess
import sys


def gcloud(arguments, account):
    command = ["gcloud", *arguments, "--account", account, "--format", "json", "--quiet"]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        return {"Error": {"Code": error_code(done.stderr), "Message": error_message(done.stderr)}}
    return json.loads(done.stdout or "null")


def error_code(stderr):
    if "SERVICE_DISABLED" in stderr:
        return "SERVICE_DISABLED"
    if "PERMISSION_DENIED" in stderr or "does not have" in stderr:
        return "PERMISSION_DENIED"
    return "ERROR"


def error_message(stderr):
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    return next((line for line in lines if line.startswith("ERROR:")), lines[-1] if lines else "gcloud failed")


def _describe_role(role, project, run):
    if role.startswith("projects/"):
        return run(["iam", "roles", "describe", role.rsplit("/", 1)[-1], "--project", project])
    if role.startswith("organizations/"):
        _, organization, _, name = role.split("/")
        return run(["iam", "roles", "describe", name, "--organization", organization])
    return run(["iam", "roles", "describe", role])


def collect(project, run):
    """Read-only: list and get calls covered by roles/compute.viewer and roles/iam.securityReviewer."""
    snapshot = {
        "provider": "gcp",
        "project_id": project,
        "compute.instances.list": run(["compute", "instances", "list", "--project", project]),
        "compute.firewalls.list": run(["compute", "firewall-rules", "list", "--project", project]),
        "projects.getIamPolicy": run(["projects", "get-iam-policy", project]),
        "iam.roles.get": {},
    }
    instances, policy = snapshot["compute.instances.list"], snapshot["projects.getIamPolicy"]
    if isinstance(instances, list) and "Error" not in policy:
        members = {f"serviceAccount:{a['email']}" for i in instances for a in i.get("serviceAccounts", [])}
        roles = sorted({b["role"] for b in policy.get("bindings", []) if members & set(b.get("members", []))})
        snapshot["iam.roles.get"] = {role: _describe_role(role, project, run) for role in roles}
    return snapshot


def main():
    parser = argparse.ArgumentParser(prog="scanner.gcp.collect", description="Write a read-only snapshot of one GCP project")
    parser.add_argument("--project", required=True)
    parser.add_argument("--account", required=True, help="gcloud account to read with; never taken from the active config")
    parser.add_argument("-o", "--output", required=True)
    args = parser.parse_args()

    snapshot = collect(args.project, lambda arguments: gcloud(arguments, args.account))
    with open(args.output, "w") as handle:
        json.dump(snapshot, handle, indent=2)
    failed = [key for key, value in snapshot.items() if isinstance(value, dict) and "Error" in value]
    failed += [f"iam.roles.get {role}" for role, value in snapshot["iam.roles.get"].items() if "Error" in value]
    print(f"project {args.project} -> {args.output}" + (f" (failed: {', '.join(failed)})" if failed else ""))


if __name__ == "__main__":
    main()
