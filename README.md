# hanuman

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue) ![Read-only](https://img.shields.io/badge/AWS-read--only-success) [![PyPI](https://img.shields.io/pypi/v/hanuman-cli)](https://pypi.org/project/hanuman-cli/) [![Downloads](https://static.pepy.tech/badge/hanuman-cli)](https://pepy.tech/projects/hanuman-cli)

An **ultra-fast**, lightweight AWS security scanner: one command runs 19 checks **in parallel** for common
misconfigurations (public S3 buckets, root account without MFA, old IAM access keys, security groups open to
0.0.0.0/0, ...) and prints what failed, right in your terminal. **Add your own checks with a single Python file.**
Read-only, runs on your machine, talks only to AWS.

## Quickstart

Run it without installing:

```sh
uvx hanuman-cli
```

Or install it, then run `hanuman`:

```sh
pipx install hanuman-cli
# or
pip install hanuman-cli
```

Requirements: Python 3.11+ and AWS credentials on your machine (any profile the AWS CLI can use).

## What it looks like

![hanuman in a terminal: failed checks by severity, with the affected resources](https://raw.githubusercontent.com/shivtej1505/hanuman/main/docs/terminal.png)

## Options

```sh
hanuman                                      # asks for profile and region
hanuman --profile prod --region us-east-1    # asks nothing
```

| Option | What it does |
|---|---|
| `--profile NAME` | AWS profile to use |
| `--region REGION` | Region to scan (one per run) |
| `--output text\|html` | `text` (default) prints the failed checks; `html` saves a report with suggested fixes and opens it |
| `--match PATTERN` | Only check resources whose name, id or `Name` tag matches, e.g. `'prod-*'` |
| `--config PATH` | Policy file to use (default: `./hanuman.toml` if it exists) |
| `--copy-config` | Write a starter `hanuman.toml` and exit |

- Your last profile and region become the defaults next time.
- Agents and CI are never asked anything: without a terminal, pass `--profile` and `--region`.
- `--match` ignores case and can be repeated. Account-level checks (root user, CloudTrail, ...) don't run with it.
- Using SSO? Run `aws sso login --profile <name>` first.

## Why use this?

- **One command, no setup:** no config files, no agents to install, no SaaS account to sign up for.
- **Ultra fast:** checks run in parallel, and so do the per-bucket and per-snapshot calls inside them. Data shared by
  several checks is fetched only once.
- **Made for the terminal, and for coding agents:** short plain-text output that Claude Code, Cursor or Copilot can
  run and read by themselves.
- **Bring your own checks:** drop a `custom_checks.py` in the folder you run it from. Your checks run in parallel with
  the built-in ones and appear in the same report. No fork needed. [See how](#custom-checks-no-fork-needed)
- **Read-only and local:** it only makes read calls to AWS. Nothing is sent anywhere else; no telemetry.
- **Works with partial permissions:** checks you don't have permission for are skipped and listed, the rest still run.
- **Context to decide and delegate:** findings show the owner (from tags), age, and whether the resource is managed by
  CloudFormation or another IaC tool, when AWS has that information.
- **Fixes when you want them:** `--output html` adds a suggested fix for every failed check, `aws` commands where they
  apply, and a "Copy fix prompt" button for your coding agent.
- **No bloat:** one dependency (boto3), about 2,300 lines of code.

## What it checks

- IAM: 7 checks
- S3: 2 checks
- EC2: 5 checks
- RDS: 3 checks
- CloudTrail: 1 check
- GuardDuty: 1 check
- Yours: [add custom checks](#custom-checks-no-fork-needed)

[View details](https://github.com/shivtej1505/hanuman/blob/main/src/hanuman/default.toml)

## Permissions

hanuman only needs read access. The AWS managed policy **`SecurityAudit`** covers every check.

If you'd rather grant exactly what is used:

| Check(s)                         | Permissions |
|----------------------------------|-------------|
| Root keys, root MFA, root used recently, user MFA, old keys, unused credentials | `iam:GenerateCredentialReport`, `iam:GetCredentialReport` |
| Users with AdministratorAccess   | `iam:ListUsers`, `iam:ListAttachedUserPolicies` |
| Account Block Public Access      | `s3:GetAccountPublicAccessBlock` |
| Public S3 buckets                | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPolicy`, `s3:GetBucketAcl`, `s3:GetBucketPublicAccessBlock` |
| Open security groups (SSH/RDP and database ports) | `ec2:DescribeSecurityGroups` |
| IMDSv2                           | `ec2:DescribeInstances` |
| Public EBS snapshots             | `ec2:DescribeSnapshots`, `ec2:DescribeSnapshotAttribute` |
| Public AMIs                      | `ec2:DescribeImages` |
| Public / unencrypted RDS instances | `rds:DescribeDBInstances` |
| Public RDS snapshots             | `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshots`, `rds:DescribeDBClusterSnapshotAttributes` |
| CloudTrail                       | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus` |
| GuardDuty                        | `guardduty:ListDetectors`, `guardduty:GetDetector` |

Optional, only to show the owner of flagged IAM users and S3 buckets: `iam:ListUserTags`, `s3:GetBucketTagging`.
Without them the owner is left out; nothing is skipped.

`iam:GenerateCredentialReport` only builds IAM's credential report (a CSV of users and their credential
status); it doesn't change any user or credential.

## Configuration (optional)

hanuman works with no configuration. To change its behaviour, run `hanuman --copy-config` and edit the
`hanuman.toml` it writes. Keep only what you want to change; the rest uses the
[built-in defaults](https://github.com/shivtej1505/hanuman/blob/main/src/hanuman/default.toml):

```toml
[checks.iam-old-access-keys]
max_age_days = 45                  # stricter rotation than the default 90

[checks.guardduty-enabled]
enabled = false                    # don't run this check

[checks.ec2-open-db-ports]
severity = "Critical"              # raise the severity

[checks.s3-public-buckets]
allow = ["my-website-bucket"]      # intentionally public: reported as "accepted", not failed

[report]
owner_tags = ["owner", "team"]     # tags that name a resource's owner
```

IAM user and RDS names can repeat across accounts, so keep one folder and `hanuman.toml` per account.

## Custom checks (no fork needed)

Put your checks in the folder you run hanuman from, under a fixed name: `custom_checks.py`, or a `custom_checks/`
folder where every `.py` file is picked up (except files starting with `_`, which can hold shared helpers:
`from custom_checks._shared import ...`). Each file defines a `CHECKS` list, using the same classes as the built-in
checks:

```python
from hanuman.checks.base import Check, Finding, tag_dict


def run_unencrypted_volumes(ctx, settings):
    findings, scanned = [], 0
    for page in ctx.client("ec2").get_paginator("describe_volumes").paginate():
        for vol in page["Volumes"]:
            if not ctx.in_scope(vol["VolumeId"], tags=vol.get("Tags")):  # --match
                continue
            scanned += 1
            if not vol["Encrypted"] and vol["Size"] >= settings["min_size_gb"]:
                findings.append(Finding(
                    vol["VolumeId"], "EBS volume is not encrypted.",
                    created=vol.get("CreateTime"), tags=tag_dict(vol.get("Tags")),
                ))
    return findings, scanned


CHECKS = [
    Check(
        id="ec2-unencrypted-volumes",
        title="Unencrypted EBS volumes of {min_size_gb} GB or more",
        service="EC2",
        permission="ec2:DescribeVolumes",      # shown when the check is skipped
        fix="Encrypt new volumes by default; copy existing ones through an encrypted snapshot.",
        fix_cmd="aws ec2 enable-ebs-encryption-by-default --region {region}",
        unit="volume",                         # "account" or "region" for checks that --match should skip
        probe=lambda ctx: ctx.client("ec2").describe_volumes(MaxResults=5),  # one cheap call: is access allowed?
        run=run_unencrypted_volumes,
        severity="Medium",
        settings={"min_size_gb": 1},           # optional
    ),
]
```

- Severity, settings and exceptions of custom checks are changed in `hanuman.toml` like any other check, e.g.
  `[checks.ec2-unencrypted-volumes]`.
- Custom checks are code that runs with your AWS credentials, so hanuman lists the files and asks before loading them.
  Only say yes to files you trust. Without a terminal it can't ask, so they are skipped with a warning.
- Clients from `ctx.client(...)` only allow `Get*`, `List*` and `Describe*` calls (and `GenerateCredentialReport`).
  This catches mistakes; it is not a sandbox.
- Checks run in parallel threads. For one call per resource, use `ctx.map(fn, items)`; to share a result between
  checks, use `ctx.cached(key, fetch)`.
- In `fix_cmd` and `title`, write literal braces as `{{` and `}}`.

## How is this different from Prowler or ScoutSuite?

Prowler and ScoutSuite are full audit frameworks: hundreds of checks, compliance mappings (CIS, SOC2, PCI),
multi-account and multi-region scans. hanuman is the opposite trade-off: 19 high-signal checks run in parallel,
plus your own, one command, one dependency, a report in seconds. Use hanuman for a quick health check; use Prowler
or other tools for a full audit.

## Contributing

Bug reports, check ideas and PRs are welcome. To set up and run the tests (AWS is mocked with moto, so no
account is needed):

```bash
uv venv --python 3.11 && uv pip install -e ".[dev]"
.venv/bin/pytest -q
```

A check is a `run` function plus a `Check` entry. For example, unencrypted EBS volumes, in
`src/hanuman/checks/ec2.py`:

```python
def run_unencrypted_volumes(ctx, settings):
    findings, scanned = [], 0
    for page in ctx.client("ec2").get_paginator("describe_volumes").paginate():
        for vol in page["Volumes"]:
            if not ctx.in_scope(vol["VolumeId"], tags=vol.get("Tags")):  # --match
                continue
            scanned += 1
            if not vol["Encrypted"]:
                findings.append(Finding(
                    vol["VolumeId"], "EBS volume is not encrypted.",
                    created=vol.get("CreateTime"), tags=tag_dict(vol.get("Tags")),
                ))
    return findings, scanned


CHECKS = [
    ...,
    Check(
        id="ec2-unencrypted-volumes",
        title="Unencrypted EBS volumes",
        service="EC2",
        permission="ec2:DescribeVolumes",
        fix="Encrypt new volumes by default; copy existing ones through an encrypted snapshot.",
        fix_cmd="aws ec2 enable-ebs-encryption-by-default --region {region}",
        unit="volume",
        probe=lambda ctx: ctx.client("ec2").describe_volumes(MaxResults=5),
        run=run_unencrypted_volumes,
    ),
]
```

Then add its defaults to `src/hanuman/default.toml` (same order as `CHECKS`) and a moto test in `tests/`:

```toml
[checks.ec2-unencrypted-volumes]              # Unencrypted EBS volumes
enabled = true
severity = "Medium"
allow = []
```

Checks make read-only AWS calls only and add no dependencies beyond boto3.

## License

MIT. See [LICENSE](https://github.com/shivtej1505/hanuman/blob/main/LICENSE).
