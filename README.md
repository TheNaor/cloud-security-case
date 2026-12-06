# Cloud security case: exposed compute with a privileged role (AWS)

A small proof of concept for one check: **an EC2 instance that is reachable from the
internet and whose IAM role has unscoped access to data, secrets or IAM.**

It runs on JSON snapshots of AWS API responses. No AWS account, credentials or
dependencies are needed.

## Run it

Python 3.9+ and nothing else.

```bash
python3 -m scanner fixtures/prod-account.json
python3 -m scanner fixtures/prod-account.json --json
python3 -m scanner fixtures/iam-access-denied.json
python3 -m unittest discover -s tests
```

Exit code is 1 when there is at least one finding, otherwise 0.

### Against a live account (optional)

`scanner/collect.py` writes the same snapshot format from a real account. It needs
`boto3` and makes only `Describe`/`Get` calls, all covered by the AWS managed
`SecurityAudit` policy. A denied call is stored as an error in the snapshot, which the
check then reports as inconclusive.

```bash
pip install boto3
python3 -m scanner.collect --profile <profile> --region eu-west-1 --expect-account <account-id> -o live-snapshot.json
python3 -m scanner live-snapshot.json
```

`live-test/main.tf` builds the five instances from the fixture in a throwaway account,
so the live verdicts can be compared with the fixture verdicts. It deliberately opens
SSH to the internet on instances with broad roles: the instances have no key pair, and
the stack should be destroyed straight after the scan. It refuses to apply to any
account other than the one named in `account_id`.

```bash
cd live-test
terraform init
terraform apply -var profile=<profile> -var account_id=<account-id>
terraform destroy -var profile=<profile> -var account_id=<account-id>
```

Status:

- **End to end against an AWS API emulator.** `tests/test_emulated_account.py` creates
  the VPC, subnets, route tables, network ACL, security groups, roles and five
  instances through the AWS SDK against [moto](https://github.com/getmoto/moto), then
  runs the collector and the check on what the APIs return. The verdicts match the
  fixtures. This run found a real bug: security groups attached at the network
  interface were ignored, so the exposed instance was reported clean. It is fixed.
- **Fixture shapes.** A second test replays the fixtures through botocore's response
  validation.
- **Not done:** a run against a real AWS account. The Terraform passes
  `terraform validate` but has not been applied.

```bash
pip install boto3 "moto[ec2,iam,sts]"
python3 -m unittest discover -s tests
```

## 1. Three checks I would propose

| # | Check | Customer risk | Why prioritise |
|---|---|---|---|
| 1 | **Internet-exposed compute with a privileged role** (implemented) | A bug in one public service (RCE, SSRF) hands the attacker the instance role. If that role can read every bucket or edit IAM, one bug becomes an account-wide breach. | It is the path behind most real cloud breaches, and it needs network and identity evaluated together. Either half alone is noise: most open security groups are not reachable, and most broad roles are not exposed. |
| 2 | **Effective public access to S3 data** | Data readable by anyone. | High impact, and single-setting checks get it wrong in both directions: a "public" bucket policy is harmless when account-level Block Public Access is on, and a "private" bucket can be public through an access point or an ACL. |
| 3 | **Cross-account role trust without an external ID or with a wildcard principal** | A third party, or anyone who compromises one, can assume a role in the customer account (confused deputy). | Cheap to collect (trust policies only), very few false positives, and customers rarely audit trust policies after a vendor is offboarded. |

I chose 1 because it is the one where combining signals removes the most noise, which
is the stated goal.

## 2. Approach

The check answers two questions per running instance and reports a finding only when
both are yes.

```mermaid
flowchart TD
    I["Running EC2 instance"] --> N{"Reachable from the internet?<br/>public IP, internet route,<br/>security group, network ACL"}
    N -- "a layer blocks it" --> C["NO_FINDING<br/>names the blocking layer"]
    N -- "data missing and nothing blocks" --> U["INCONCLUSIVE<br/>names the missing permission"]
    N -- yes --> R{"Role has unscoped access to<br/>data, secrets or IAM?<br/>policies, boundary, SCP denies"}
    R -- no --> C2["NO_FINDING<br/>exposed, but low blast radius"]
    R -- "policies unreadable" --> U
    R -- yes --> F["FINDING<br/>both evidence chains + remediation"]
```

**Is it reachable from the internet?** All four layers must agree:

| Layer | API | Permission |
|---|---|---|
| Public IPv4 address | `ec2:DescribeInstances` | same |
| Subnet default route goes to an internet gateway | `ec2:DescribeRouteTables` | same |
| A security group allows `0.0.0.0/0` on a TCP port | `ec2:DescribeSecurityGroups` | same |
| The subnet network ACL allows that port (rules in number order) | `ec2:DescribeNetworkAcls` | same |

**Does its role matter?** The instance profile is mapped to its role, then a short list
of high-impact actions is tested against a placeholder resource the customer never
named (for example `arn:aws:s3:::any-bucket/any-key`). An action counts only if:

- an identity policy (inline or managed) allows it and none explicitly denies it,
- the permissions boundary, if one is set, also allows it,
- no service control policy explicitly denies it.

| Data | API | Permission |
|---|---|---|
| Roles, inline and managed policies, boundaries, instance profiles | `iam:GetAccountAuthorizationDetails` (one paginated call per account) | same |
| Service control policies | `organizations:ListPoliciesForTarget` + `DescribePolicy`, from the management or a delegated admin account | same |

Everything is read-only and covered by the AWS managed `SecurityAudit` policy. In a
real integration the customer creates a cross-account role with that policy and an
external ID, and the scanner assumes it. The fixture keys are the API call names and
the values are the responses as boto3 returns them, so the collector is a thin loop
that writes the same file. The one exception is `organizations:EffectivePolicies`, which is
my own flattened shape for the SCPs that apply to the account.

**Existing tools.** I would not hand-roll the policy engine in production. Options I
would evaluate: `iam:SimulatePrincipalPolicy` (authoritative, but one throttled API
call per question), PMapper or Cloudsplaining for offline IAM evaluation, and AWS
Network Access Analyzer / Reachability Analyzer for the network half (accurate, but
paid per analysis and it needs write permissions to create the analysis). For a
scanner that must stay read-only and cheap across thousands of accounts, offline
evaluation over collected data is the right default, with the AWS services as a
correctness oracle in tests.

## 3. What the proof of concept shows

`fixtures/prod-account.json` has five instances that look alike in a per-setting scan.
Four of them share the same "SSH open to the world" security group.

| Instance | Looks like | Verdict | Why |
|---|---|---|---|
| `bastion-prod` | open SSH, broad role | **FINDING (high)** | reachable on tcp/22, role reads any bucket and any secret |
| `batch-worker` | same group, same role | no finding | no public IP, default route goes to a NAT gateway |
| `locked-down-jump` | same group, same role, public subnet | no finding | network ACL rule 50 denies tcp/22 |
| `public-web` | public on 443 | no finding | role is scoped to one bucket and log writes |
| `sandbox-dev` | open SSH, `AdministratorAccess` | no finding | permissions boundary allows only logs, metrics and sandbox buckets |

`fixtures/iam-access-denied.json` is the missing-permission case: `bastion-prod` becomes
**INCONCLUSIVE**, while `batch-worker` stays a clean no-finding because the network
data alone is enough to rule it out.

Sample output for the finding:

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
```

Severity is `critical` when the role can change IAM permissions and `high` when it can
read data or secrets.

## 4. Limits of the conclusion

**Missing data.** The rule is: never report "clean" on something that was not checked.

- Data needed to *establish* exposure is missing (instances, route tables, security
  groups, IAM details): the verdict is `INCONCLUSIVE`, with the failed API named and
  the permission to grant.
- A layer that blocks the path with real data settles it, even if another layer could
  not be read: an instance with no public IP is not reachable whatever its security
  groups say. The unread layer is listed, and the verdict stays `NO_FINDING`.
- Data that could only *reduce* exposure is missing (network ACLs, SCPs, an unreadable
  boundary): the finding stands and the control is listed under "Not verified".
- An attached policy that cannot be read, on a role with no other risky grant, is
  `INCONCLUSIVE`, because it could add permissions.

**Controls that could remove a finding and are not modelled:**

- IAM conditions. A conditional allow is treated as an allow with a caveat. A
  conditional deny is not trusted to block.
- Resource-side policies: bucket policies, KMS key policies, VPC endpoint policies and
  resource control policies can deny what the role allows.
- SCPs are modelled as explicit denies only, not as allow-lists, and session policies
  are ignored.
- Network ACL rules for source ranges narrower than `0.0.0.0/0`, egress rules for
  return traffic, AWS Network Firewall, and host firewalls.

**Things that could add a finding and are missed:**

- Reachability through a load balancer, API Gateway, CloudFront or a peered network.
  An instance with no public IP behind a public ALB is exposed and is reported clean.
  This is the largest gap.
- IPv6, UDP, security group rules that use prefix lists, and source ranges that are
  wide but not `0.0.0.0/0`.
- Roles scoped to one resource that happens to be the crown jewels. The check tests
  for *unscoped* access, not access to sensitive data.
- Indirect escalation such as `iam:PassRole` with `ec2:RunInstances`, or
  `sts:AssumeRole` into a stronger role.
- Whether anything listens on the open port. This is configuration analysis, not a
  port scan.

## 5. Scaling to 3,000 environments

**Design**

- **Split collection from evaluation.** Collectors write raw API responses to object
  storage, keyed by account, region and service. Checks run offline on those
  snapshots, exactly as this proof of concept does. New checks then cost no API
  calls, results are reproducible, and a check can be replayed after a bug fix.
- **Queue of small jobs**, one per account and region, with idempotent workers that
  scale horizontally. A failure retries one job, not one customer.
- **Rate limits are per account**, so concurrency across accounts is nearly free and
  concurrency within one account is what must be capped. Use adaptive retries with
  jitter, a per-account limit, and a global limit for the few shared quotas (STS
  `AssumeRole` in the scanner's own account).
- **Collect less.** Skip regions the account has not enabled. Prefer bulk calls
  (`GetAccountAuthorizationDetails` instead of per-role calls). Use AWS Config
  aggregators or CloudTrail events where the customer has them, to rescan only what
  changed, with a periodic full scan as the safety net.
- **Organization-level onboarding.** One StackSet deploys the read-only role to every
  member account, and new accounts are discovered through `organizations:ListAccounts`.
  SCPs are collected once per organization, not once per account.
- **Stable finding identity.** A finding is keyed by check, resource and cause, so a
  rescan updates the same finding. One open security group attached to 400 instances
  is one root cause with 400 affected resources, not 400 alerts.
- **Findings close only on evidence.** A finding is auto-resolved only when a later
  scan had the data to evaluate it and found it fixed. A scan that was throttled or
  lost a permission leaves it open, so losing access never looks like remediation.

**Before production, in order**

1. Correctness of the two evaluators against AWS itself: differential tests versus
   `SimulatePrincipalPolicy` and Reachability Analyzer on a corpus of real policies
   and network layouts. False positives are what make customers stop reading.
2. Partial-failure behaviour: every missing permission or throttled call ends in an
   explicit "not evaluated" state per check and per account, visible to the customer.
3. Customer isolation and least privilege: external ID per customer, short sessions,
   no long-lived keys, snapshots encrypted and partitioned per tenant.
4. Observability of the scanner itself: scan freshness per account, API error and
   throttle rates, and cost per account.
5. Load test with synthetic organizations, including a few very large accounts, since
   one account with 50,000 roles behaves differently from 3,000 small ones.

## Assumptions

- Fixtures are hand-written, not captured from a live account. A test replays them
  through botocore's response validation, so their shapes match the real APIs.
- One region per snapshot. IAM is global and would be collected once per account.
- Only running instances are evaluated.

## What I would do next

1. Add load balancers to the reachability graph, since that is the biggest blind spot.
2. Evaluate role permissions against the real resource inventory instead of a
   placeholder, to answer "which buckets and secrets exactly".
3. Run the collector and the live test environment against a real AWS account (so far
   only an emulator), and add SCP collection from the organization management account.
4. Extend the same exposure and identity join to Lambda function URLs, ECS tasks and
   EKS pods with IRSA.
