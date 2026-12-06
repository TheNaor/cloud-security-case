# Cloud security case: exposed compute with a privileged identity

A small proof of concept for one check, implemented for **AWS** and **GCP**:

> A virtual machine that is reachable from the internet and whose attached identity has
> broad access to data, secrets or IAM.

It runs on JSON snapshots of cloud API responses. The examples need no cloud account,
no credentials and no dependencies.

## Run it

Python 3.9+ and nothing else.

```bash
python3 -m scanner fixtures/aws/prod-account.json
python3 -m scanner fixtures/gcp/prod-project.json
python3 -m scanner fixtures/gcp/prod-project.json --json
python3 -m scanner fixtures/aws/iam-access-denied.json
python3 -m unittest discover -s tests
```

Exit code is 1 when there is at least one finding, otherwise 0. The AWS collector tests
are skipped unless `boto3` and `moto` are installed (`pip install boto3 "moto[ec2,iam,sts]"`).

```
scanner/
  __main__.py   CLI, picks the provider from the snapshot
  result.py     verdicts and the finding shape, shared
  reach.py      reachability result and port sampling, shared
  aws/          network path, IAM policy evaluation, check, collector
  gcp/          firewall evaluation, IAM and access scopes, check, collector
fixtures/       one finding account and one missing-permission account per provider
live-test/      Terraform that builds the fixture cases in a throwaway account
```

## 1. Three checks I would propose

| # | Check | Customer risk | Why prioritise |
|---|---|---|---|
| 1 | **Internet-exposed compute with a privileged identity** (implemented) | A bug in one public service (RCE, SSRF) hands the attacker the machine's identity. If that identity can read every bucket or change IAM, one bug becomes an account-wide breach. | It is the path behind most real cloud breaches, and it needs network and identity evaluated together. Either half alone is noise: most open firewall rules are not reachable, and most broad roles are not exposed. |
| 2 | **Effective public access to stored data** | Data readable by anyone. | High impact, and single-setting checks get it wrong both ways: a "public" S3 bucket policy is harmless when account-level Block Public Access is on, and a "private" bucket can be public through an access point or an ACL. |
| 3 | **Cross-account trust without an external ID or with a wildcard principal** | A third party, or anyone who compromises one, can assume a role in the customer account (confused deputy). | Cheap to collect (trust policies only), very few false positives, and customers rarely audit trust after a vendor is offboarded. |

I chose 1 because it is the one where combining signals removes the most noise, which
is the stated goal.

## 2. Approach

The check answers two questions per running instance and reports a finding only when
both are yes. The logic is the same on both clouds; only the controls differ.

```mermaid
flowchart TD
    I["Running instance"] --> N{"Reachable from the internet?"}
    N -- "a layer blocks it" --> C["NO_FINDING<br/>names the blocking layer"]
    N -- "data missing and nothing blocks" --> U["INCONCLUSIVE<br/>names the missing permission"]
    N -- yes --> R{"Identity has broad access to<br/>data, secrets or IAM?"}
    R -- no --> C2["NO_FINDING<br/>exposed, but low blast radius"]
    R -- "definitions unreadable" --> U
    R -- yes --> F["FINDING<br/>both evidence chains + remediation"]
```

| | AWS | GCP |
|---|---|---|
| **Reachable?** | public IPv4, subnet default route to an internet gateway, security group allows `0.0.0.0/0`, network ACL allows the port (rules in number order) | external IPv4, a VPC firewall rule that targets the instance allows `0.0.0.0/0`, and no higher-priority deny rule wins (lowest priority number first, deny wins a tie) |
| **Identity** | instance profile role | attached service account |
| **Broad access?** | a high-impact action is allowed on a placeholder resource the customer never named (e.g. `arn:aws:s3:::any-bucket/any-key`) | a high-impact permission is granted by a project-level role binding |
| **Controls that cut it back** | explicit deny, permissions boundary, SCP deny | instance access scopes: the VM's token is limited to its scopes whatever IAM grants |
| **Network APIs** | `ec2:DescribeInstances`, `DescribeRouteTables`, `DescribeSecurityGroups`, `DescribeNetworkAcls` | `compute.instances.list`, `compute.firewalls.list` |
| **Identity APIs** | `iam:GetAccountAuthorizationDetails` (one paginated call) | `projects.getIamPolicy`, `iam.roles.get` for each role the instance accounts hold |
| **Read-only access** | AWS managed `SecurityAudit` policy, cross-account role with an external ID | `roles/compute.viewer` and `roles/iam.securityReviewer` on the project |
| **Collector** | `scanner/aws/collect.py` (boto3) | `scanner/gcp/collect.py` (the `gcloud` CLI) |

Fixture keys are the API call names and the values are the responses as the SDK or CLI
returns them. Two exceptions are my own shapes: `organizations:EffectivePolicies` (the
SCPs that apply to an AWS account) and `iam.roles.get` (a map of role name to its
definition). The GCP role definitions in the fixtures were read from the live IAM API;
`roles/editor` is trimmed from its 12,645 permissions.

**Existing tools.** I would not hand-roll the policy engines in production. On AWS I
would evaluate `iam:SimulatePrincipalPolicy` (authoritative, but one throttled call per
question), PMapper or Cloudsplaining for offline evaluation, and Network Access
Analyzer for the network half (accurate, but paid and it needs write permissions). On
GCP, Policy Analyzer and Connectivity Tests are the equivalents, and Cloud Asset
Inventory replaces per-service listing. For a scanner that must stay read-only and
cheap across thousands of environments, offline evaluation over collected data is the
right default, with the cloud's own analyzers as a correctness oracle in tests.

## 3. What the proof of concept shows

Each provider has five instances that look alike in a per-setting scan. Four share the
same "SSH open to the world" rule.

**AWS** (`fixtures/aws/prod-account.json`)

| Instance | Looks like | Verdict | Why |
|---|---|---|---|
| `bastion-prod` | open SSH, broad role | **FINDING (high)** | reachable on tcp/22, role reads any bucket and any secret |
| `batch-worker` | same group, same role | no finding | no public IP, default route goes to a NAT gateway |
| `locked-down-jump` | same group, same role, public subnet | no finding | network ACL rule 50 denies tcp/22 |
| `public-web` | public on 443 | no finding | role is scoped to one bucket and log writes |
| `sandbox-dev` | open SSH, `AdministratorAccess` | no finding | permissions boundary allows only logs, metrics and sandbox buckets |

**GCP** (`fixtures/gcp/prod-project.json`)

| Instance | Looks like | Verdict | Why |
|---|---|---|---|
| `bastion-prod` | open SSH, broad service account | **FINDING (high)** | reachable on tcp/22, account reads any object and any secret in the project |
| `batch-worker` | same tag, same account | no finding | no external IP |
| `locked-down-jump` | same tag, same account, external IP | no finding | deny rule at priority 500 wins over the allow at 1000 |
| `public-web` | public on 443 | no finding | account can only write logs |
| `legacy-default-sa` | open SSH, default account with `roles/editor` | no finding | access scopes do not allow what Editor grants |

Give `legacy-default-sa` the `cloud-platform` scope and it becomes a **critical**
finding, because Editor can create service account keys. That case is a test.

The `iam-access-denied.json` fixture of each provider is the missing-permission case:
`bastion-prod` becomes **INCONCLUSIVE**, while `batch-worker` stays a clean no-finding
because the network data alone is enough to rule it out.

Sample output:

```text
[FINDING high] bastion-prod  arn:aws:ec2:eu-west-1:111122223333:instance/i-0a11111111111111a
  Reachable from the internet on tcp/22 and its role app-data-role can read any secret, read any stored data. ...
  Network evidence
    + public IPv4 address 198.51.100.10
    + subnet subnet-0public0a uses rtb-0public, default route goes to igw-0f1f1f1f
    + security groups allow 0.0.0.0/0 on sg-0ssh0open (ssh-anywhere) tcp/22
    + network ACL acl-0default allows tcp/22 from 0.0.0.0/0
  Identity evidence
    + instance profile maps to role app-data-role
    + secretsmanager:GetSecretValue allowed on any resource by inline policy data-access / AllSecrets
    + s3:GetObject allowed on any resource by inline policy data-access / AllBuckets
    + IMDSv1 is enabled, so a request-forgery bug in the service is enough to steal the role credentials
  Not verified
    ? organization service control policies were not collected; one could still deny these actions
  Remediation
    1. Restrict sg-0ssh0open (ssh-anywhere) tcp/22 to known source ranges, or remove the rule ...
    2. Scope inline policy data-access / AllSecrets on role app-data-role to the specific resources ...
    4. Require IMDSv2 on the instance (HttpTokens=required, hop limit 1).

[NO_FINDING] legacy-default-sa  //compute.googleapis.com/projects/acme-prod-417302/zones/europe-west1-b/instances/legacy-default-sa
  Reachable from the internet on tcp/22, but service account 417302118845-compute@developer.gserviceaccount.com has no usable project-wide access to data, secrets or IAM.
  Network evidence
    + external IPv4 address 198.51.100.50 on nic0
    + firewall rule allow-ssh-anywhere (priority 1000) allows tcp/22 from 0.0.0.0/0
  Identity evidence
    + runs as service account 417302118845-compute@developer.gserviceaccount.com
    - instance access scopes do not allow it: iam.serviceAccountKeys.create (from roles/editor)
```

Severity is `critical` when the identity can change IAM or mint credentials, and `high`
when it can read data or secrets.

### How it was tested

- **Unit tests** on the fixtures and on variations of them, for both providers.
- **AWS, end to end against an API emulator.** `tests/test_aws_emulated_account.py`
  creates the VPC, subnets, route tables, network ACL, security groups, roles and five
  instances through the AWS SDK against [moto](https://github.com/getmoto/moto), then
  runs the collector and the check on what the APIs return. This found a real bug:
  security groups attached at the network interface were ignored, so the exposed
  instance was reported clean. It is fixed.
- **AWS fixture shapes.** A test replays the fixtures through botocore's response
  validation.
- **GCP collector.** Tested with a stubbed `gcloud`, including that every command it
  issues is a list, describe or get.
- **GCP, live but partial.** The collector and check were run against a real, empty
  GCP project, and the fixture role definitions were read from the live IAM API. Both
  runs corrected something: a permission I had wrongly attributed to `roles/editor`,
  and a disabled Compute Engine API that was reported as a missing permission. A
  disabled API now reports "no instances to evaluate".
- **AWS, live on real instances.** `live-test/aws` was applied to a fresh personal AWS
  account (26 resources, five running instances), the collector read it with a
  read-only snapshot, and the check returned the same five verdicts as the fixture:
  one finding and four look-alike non-findings, each for the expected reason (no
  public IP, network ACL rule 50, scoped role, permissions boundary). The stack was
  destroyed afterwards and the account checked for leftovers.
- **Terraform.** `live-test/gcp` passes `terraform validate` but has not been applied;
  no real GCP instances were scanned.

### Against a live account (optional)

Both collectors are read-only and write the same snapshot format as the fixtures. A
denied call is stored as an error in the snapshot, and the check reports it as
inconclusive.

```bash
pip install boto3
python3 -m scanner.aws.collect --region <region> --expect-account <account-id> -o live-snapshot.json   # add --profile <name> if needed

python3 -m scanner.gcp.collect --project <project-id> --account <gcloud-account> -o live-snapshot.json

python3 -m scanner live-snapshot.json
```

`live-test/aws` and `live-test/gcp` build the five instances of each fixture in a
throwaway account or project. They deliberately open SSH to the internet on instances
with broad identities: the instances have no SSH keys, and the stack should be
destroyed straight after the scan.

```bash
cd live-test/aws
terraform init
terraform apply -var account_id=<account-id> -var region=<region>
terraform destroy -var account_id=<account-id> -var region=<region>
```

The AWS stack refuses to apply to any account other than `account_id`. The GCP one
takes `-var project=<project-id>`.

## 4. Limits of the conclusion

**Missing data.** The rule is: never report "clean" on something that was not checked.

- Data needed to *establish* exposure is missing (instances, routes, firewall rules,
  IAM): the verdict is `INCONCLUSIVE`, with the failed API named and the permission to
  grant.
- A layer that blocks the path with real data settles it, even if another layer could
  not be read: an instance with no public IP is not reachable whatever its firewall
  rules say. The unread layer is listed, and the verdict stays `NO_FINDING`.
- Data that could only *reduce* exposure is missing (AWS network ACLs and SCPs, an
  unreadable boundary, GCP firewall policies and deny policies): the finding stands and
  the control is listed under "Not verified".
- A policy or role definition that cannot be read, on an identity with no other risky
  grant, is `INCONCLUSIVE`, because it could add permissions.

**Controls that could remove a finding and are not modelled:**

- Conditions. A conditional allow or binding counts as a grant with a caveat. A
  conditional deny is not trusted to block.
- Resource-side policies: bucket policies, KMS key policies, VPC endpoint policies and
  resource control policies on AWS; VPC Service Controls on GCP.
- AWS SCPs are modelled as explicit denies only. GCP IAM deny policies, organization
  policies, and hierarchical or network firewall policies are not collected.
- Rules for source ranges narrower than `0.0.0.0/0`, AWS network ACL egress rules for
  return traffic, network firewalls and host firewalls.
- GCP access scopes are checked for six probe permissions with a hand-written map of
  which scope allows which permission.

**Things that could add a finding and are missed:**

- Reachability through a load balancer, API gateway, CDN or a peered network. An
  instance with no public IP behind a public load balancer is exposed and is reported
  clean. This is the largest gap.
- IPv6, UDP, AWS prefix lists, and source ranges that are wide but not `0.0.0.0/0`.
- Grants outside the level that is read: an AWS role scoped to one resource that
  happens to be the crown jewels; GCP roles inherited from a folder or organization, or
  granted on a single bucket or secret. The check tests for *unscoped* access.
- Indirect escalation such as `iam:PassRole` with `ec2:RunInstances`, or
  `iam.serviceAccounts.actAs` with permission to create instances.
- Whether anything listens on the open port. This is configuration analysis, not a
  port scan.

## 5. Scaling to 3,000 environments

**Design**

- **Split collection from evaluation.** Collectors write raw API responses to object
  storage, keyed by environment, region and service. Checks run offline on those
  snapshots, exactly as this proof of concept does. New checks then cost no API
  calls, results are reproducible, and a check can be replayed after a bug fix.
- **Queue of small jobs**, one per environment and region, with idempotent workers that
  scale horizontally. A failure retries one job, not one customer.
- **Rate limits are per account or project**, so concurrency across environments is
  nearly free and concurrency within one is what must be capped. Use adaptive retries
  with jitter, a per-environment limit, and a global limit for the few shared quotas
  (STS `AssumeRole` in the scanner's own account).
- **Collect less.** Skip regions that are not enabled. Prefer bulk calls
  (`GetAccountAuthorizationDetails`, or one Cloud Asset Inventory export for a whole
  GCP organization). Use change feeds (AWS Config, CloudTrail, GCP asset feeds) to
  rescan only what changed, with a periodic full scan as the safety net.
- **Organization-level onboarding.** One StackSet or one organization-level role
  binding grants read access to every member, and new accounts or projects are
  discovered automatically. Organization-wide controls are collected once.
- **Stable finding identity.** A finding is keyed by check, resource and cause, so a
  rescan updates the same finding. One open rule attached to 400 instances is one root
  cause with 400 affected resources, not 400 alerts.
- **Findings close only on evidence.** A finding is auto-resolved only when a later
  scan had the data to evaluate it and found it fixed. A scan that was throttled or
  lost a permission leaves it open, so losing access never looks like remediation.

**Before production, in order**

1. Correctness of the evaluators against the clouds themselves: differential tests
   versus `SimulatePrincipalPolicy`, Reachability Analyzer, Policy Analyzer and
   Connectivity Tests on a corpus of real policies and network layouts. False
   positives are what make customers stop reading.
2. Partial-failure behaviour: every missing permission or throttled call ends in an
   explicit "not evaluated" state per check and per environment, visible to the
   customer.
3. Customer isolation and least privilege: external ID per customer, short sessions,
   no long-lived keys, snapshots encrypted and partitioned per tenant.
4. Observability of the scanner itself: scan freshness per environment, API error and
   throttle rates, and cost per environment.
5. Load test with synthetic organizations, including a few very large accounts, since
   one account with 50,000 roles behaves differently from 3,000 small ones.

## Assumptions

- Fixtures are hand-written, not captured from a live account. The AWS ones are
  replayed through botocore's response validation, and the live AWS run produced the
  same verdicts on real API responses.
- One region per AWS snapshot and one project per GCP snapshot.
- Only running instances are evaluated.

## What I would do next

1. Add load balancers to the reachability graph, since that is the biggest blind spot.
2. Evaluate permissions against the real resource inventory instead of a placeholder,
   to answer "which buckets and secrets exactly".
3. Collect the organization-level controls: AWS SCPs, GCP inherited bindings, deny
   policies and firewall policies.
4. Extend the same exposure and identity join to Lambda function URLs, Cloud Run, and
   Kubernetes workloads with IRSA or Workload Identity.
