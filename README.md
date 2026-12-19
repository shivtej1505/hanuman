# hanuman

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue) ![Read-only](https://img.shields.io/badge/AWS-read--only-success) [![Downloads](https://static.pepy.tech/badge/hanuman)](https://pepy.tech/projects/hanuman)

A lightweight AWS security scanner: one command checks your AWS account for common misconfigurations
(public S3 buckets, root account without MFA, old IAM access keys, security groups open to 0.0.0.0/0, ...)
and writes a single HTML report with suggested fixes. Read-only, runs on your machine, talks only to AWS.

> **TODO: add screenshot of the report here** (`docs/report.png`, e.g. `![hanuman report](docs/report.png)`)

## Quickstart

Run it without installing:

```sh
uvx hanuman
```

Or install it:

```sh
pipx install hanuman
# or
pip install hanuman
```

Requirements: Python 3.11+ and AWS credentials on your machine (any profile the AWS CLI can use).

## What it looks like


// Add screenshots

## What it checks

| Service    | Check                                                          | Severity |
|------------|----------------------------------------------------------------|----------|
| IAM        | Root account has access keys                                   | Critical |
| IAM        | Root account without MFA                                       | Critical |
| S3         | S3 bucket public via ACL or bucket policy                      | Critical |
| IAM        | Console users without MFA                                      | High     |
| EC2        | Security group open to the internet on database ports (MySQL, PostgreSQL, SQL Server, Oracle, Redis, MongoDB, Elasticsearch) | High |
| EC2        | EC2 instance doesn't require IMDSv2                            | High     |
| EC2        | Security group open to the internet on SSH (22), RDP (3389) or all ports | High |
| EC2        | Public EBS snapshots                                           | High     |
| RDS        | RDS instance publicly accessible                               | High     |
| RDS        | Public RDS snapshots (instance and cluster)                    | High     |
| IAM        | Root account used in the last 90 days                          | Medium   |
| IAM        | Access keys older than 90 days                                 | Medium   |
| IAM        | Users with AdministratorAccess attached directly               | Medium   |
| S3         | Account-level S3 Block Public Access disabled                  | Medium   |
| EC2        | Public AMIs                                                    | Medium   |
| RDS        | RDS storage not encrypted                                      | Medium   |
| CloudTrail | CloudTrail not enabled or not multi-region                     | Medium   |
| IAM        | Credentials (password or access key) unused for 90+ days       | Low      |
| GuardDuty  | GuardDuty not enabled                                          | Low      |

IAM and S3 checks cover the whole account. EC2, RDS, CloudTrail and GuardDuty checks cover the selected region.

## Why use this?

- **One command, no setup:** no config files, no agents, no SaaS account to sign up for.
- **Read-only and local:** it only makes read calls to AWS. Nothing is sent anywhere else; no telemetry.
- **Works with partial permissions:** checks you don't have permission for are skipped and listed, the rest still run.
- **Context to decide and delegate:** each finding shows its owner (from tags), age, and whether it's managed by
  CloudFormation or another IaC tool.
- **Hand it to your coding agent:** "Copy fix prompt" gives Claude Code, Cursor or Copilot a prompt to
  fix the issue in your Terraform/CDK/CloudFormation code first, and only fall back to CLI commands with your OK.
- **Fixes, not just findings:** every finding comes with a suggested fix and a ready-to-paste `aws` CLI command for that exact resource.
- **No bloat:** one dependency (boto3), about 1,700 lines of code, a single self-contained HTML report.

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

Optional, only to fill the Owner column for flagged IAM users and S3 buckets: `iam:ListUserTags`,
`s3:GetBucketTagging`. Without them those cells show "–"; nothing is skipped.

`iam:GenerateCredentialReport` only builds IAM's credential report (a CSV of users and their credential
status); it doesn't change any user or credential.

## Profiles, regions, roles and SSO

- **Profile:** if you have more than one AWS profile, hanuman asks which one to use. Set `AWS_PROFILE` to skip
  the question. With no profiles, it uses the default credential chain (environment variables, instance role).
- **Region:** hanuman asks which region to scan, with the profile's region as the default (press Enter to keep
  it). One region per run; run it again for another region or account.
- **SSO:** run `aws sso login --profile <name>` first, then pick that profile.
- **Assuming a role:** add a role profile to `~/.aws/config` and pick it:

  ```ini
  [profile prod-audit]
  role_arn = arn:aws:iam::123456789012:role/Auditor
  source_profile = default
  # mfa_serial = arn:aws:iam::111111111111:mfa/me   (if the role requires MFA)
  ```

The report is saved in the current directory as `hanuman-report-<account>-<region>-<time>.html`.

## Configuration (optional)

hanuman works with no configuration. To change its behaviour, create a policy file:

```sh
hanuman --copy-config     # writes ./hanuman.toml, every option listed and commented out
```

Uncomment and edit only what you want to change; everything else keeps the built-in defaults
([`src/hanuman/default.toml`](src/hanuman/default.toml)). For example:

```toml
[checks.iam-old-access-keys]
max_age_days = 45                  # stricter rotation than the default 90

[checks.guardduty-enabled]
enabled = false                    # don't run this check

[checks.ec2-open-db-ports]
severity = "Critical"              # raise the severity

[checks.s3-public-buckets]
allow = ["my-website-bucket"]      # intentionally public: reported as "accepted", not failed
```

- hanuman reads `./hanuman.toml` if it exists, or the file given with `--config path/to/file.toml`.
- Every check has `enabled`, `severity` and `allow`; some have extra settings (`max_age_days`, `ports`).
- `[report] owner_tags` sets which tags fill the Owner column (default: `owner`, `team`, `created-by`, `createdby`,
  first match, any case); `iac_tags` marks IaC-managed resources (default: `managed-by`, `managedby`;
  CloudFormation stacks are detected automatically).
- Typos fail loudly: an unknown check id, setting or value stops the run with an error instead of being ignored.
- `allow` matches resource ids, which are mostly unique across accounts. IAM user and RDS names can repeat, so
  if you scan several accounts, keep one folder (and one `hanuman.toml`) per account.
- New checks in future versions are picked up automatically; your file only holds your changes.

## How is this different from Prowler or ScoutSuite?

Prowler and ScoutSuite are full audit frameworks: hundreds of checks, compliance mappings (CIS, SOC2, PCI),
multi-account and multi-region scans. hanuman is the opposite trade-off: 19 high-signal checks, one command,
one dependency, a report in seconds. Use hanuman for a quick health check; use Prowler or other tools for a
full audit.

## Contributing

```sh
git clone https://github.com/shivtej1505/hanuman && cd hanuman
uv venv && uv pip install -e ".[dev]"
.venv/bin/hanuman            # run it
.venv/bin/python -m pytest   # tests run against mocked AWS (moto), no account needed
```

To add a check, write two small functions in the matching module under `src/hanuman/checks/`:

- `probe(ctx)`: one cheap read call, used to find out up front whether you have permission.
- `run(ctx)`: returns `(findings, number_of_resources_scanned)`.

Then add a `Check(...)` entry with its title, severity, required permissions and suggested fix to that
module's `CHECKS` list, and add a test.

## License

MIT. See [LICENSE](LICENSE).
