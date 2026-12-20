import csv
import io
import time

from botocore.exceptions import ClientError

from hanuman.checks.base import Check, Finding, days_since, parse_time, tag_dict

ROOT = "<root_account>"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def credential_report(ctx):
    """Fetch the IAM credential report once per run: one CSV row per user (plus root)."""
    if "credential_report" not in ctx.cache:
        iam = ctx.client("iam")
        for _ in range(30):
            if iam.generate_credential_report()["State"] == "COMPLETE":
                break
            time.sleep(1)
        content = iam.get_credential_report()["Content"].decode("utf-8")
        ctx.cache["credential_report"] = list(csv.DictReader(io.StringIO(content)))
    return ctx.cache["credential_report"]


def _users(ctx):
    return [row for row in credential_report(ctx) if row["user"] != ROOT and ctx.in_scope(row["user"])]


def _root(ctx):
    return next((row for row in credential_report(ctx) if row["user"] == ROOT), None)


def _active_keys(row):
    """Yield (key number, row prefix) for each active access key of a credential report row."""
    for n in (1, 2):
        if row.get(f"access_key_{n}_active") == "true":
            yield n, f"access_key_{n}"


def _with_user_tags(ctx, findings):
    """Best effort: one ListUserTags call per flagged user (cached). No permission -> no tags."""
    cache = ctx.cache.setdefault("iam_user_tags", {})
    for finding in findings:
        if finding.resource not in cache:
            try:
                tags = ctx.client("iam").list_user_tags(UserName=finding.resource).get("Tags", [])
                cache[finding.resource] = tag_dict(tags)
            except ClientError:
                cache[finding.resource] = {}
        finding.tags = cache[finding.resource]
    return findings


def run_root_keys(ctx, settings):
    root = _root(ctx)
    keys = [str(n) for n, _ in _active_keys(root)] if root else []
    if not keys:
        return [], 1
    return [Finding("root account", f"Root has {len(keys)} active access key(s) (key slot {', '.join(keys)}).")], 1


def run_root_mfa(ctx, settings):
    root = _root(ctx)
    if root and root.get("mfa_active") != "true":
        return [Finding("root account", "MFA is not enabled for the root user.")], 1
    return [], 1


def run_root_used(ctx, settings):
    root = _root(ctx)
    if not root:
        return [], 1
    uses = []
    password_used = parse_time(root.get("password_last_used"))
    if password_used and days_since(password_used) <= settings["max_age_days"]:
        uses.append(f"console sign-in {days_since(password_used)} day(s) ago")
    for n, prefix in _active_keys(root):
        key_used = parse_time(root.get(f"{prefix}_last_used_date"))
        if key_used and days_since(key_used) <= settings["max_age_days"]:
            uses.append(f"access key {n} used {days_since(key_used)} day(s) ago")
    if not uses:
        return [], 1
    return [Finding("root account", f"Root was used recently: {'; '.join(uses)}.")], 1


def run_users_without_mfa(ctx, settings):
    users = _users(ctx)
    findings = [
        Finding(
            row["user"],
            "Console password enabled but no MFA device.",
            f"aws iam enable-mfa-device --user-name {row['user']} --serial-number <mfa-arn> "
            "--authentication-code1 <code1> --authentication-code2 <code2>\n"
            f"# or, if console access is not needed:\naws iam delete-login-profile --user-name {row['user']}",
            created=parse_time(row.get("user_creation_time")),
        )
        for row in users
        if row.get("password_enabled") == "true" and row.get("mfa_active") != "true"
    ]
    return _with_user_tags(ctx, findings), len(users)


def run_old_keys(ctx, settings):
    findings = []
    for row in _users(ctx):
        for n, prefix in _active_keys(row):
            rotated = parse_time(row.get(f"{prefix}_last_rotated"))
            if rotated and days_since(rotated) > settings["max_age_days"]:
                user = row["user"]
                findings.append(
                    Finding(
                        user,
                        f"Access key {n} is {days_since(rotated)} days old.",
                        f"aws iam list-access-keys --user-name {user}   # find the old key id\n"
                        f"aws iam create-access-key --user-name {user}\n"
                        f"aws iam update-access-key --user-name {user} --access-key-id <old-key-id> --status Inactive\n"
                        f"aws iam delete-access-key --user-name {user} --access-key-id <old-key-id>",
                        created=rotated,
                    )
                )
    return _with_user_tags(ctx, findings), len(_users(ctx))


def run_unused_credentials(ctx, settings):
    findings = []
    for row in _users(ctx):
        created = parse_time(row.get("user_creation_time"))
        if row.get("password_enabled") == "true":
            last = parse_time(row.get("password_last_used")) or created
            if last and days_since(last) > settings["max_age_days"]:
                findings.append(
                    Finding(
                        row["user"],
                        f"Console password not used in {days_since(last)} days.",
                        f"aws iam delete-login-profile --user-name {row['user']}",
                        created=created,
                    )
                )
        for n, prefix in _active_keys(row):
            last = parse_time(row.get(f"{prefix}_last_used_date")) or parse_time(row.get(f"{prefix}_last_rotated"))
            if last and days_since(last) > settings["max_age_days"]:
                findings.append(
                    Finding(
                        row["user"],
                        f"Access key {n} not used in {days_since(last)} days.",
                        f"aws iam list-access-keys --user-name {row['user']}   # find the unused key id\n"
                        f"aws iam update-access-key --user-name {row['user']} --access-key-id <key-id> --status Inactive",
                        created=parse_time(row.get(f"{prefix}_last_rotated")),
                    )
                )
    return _with_user_tags(ctx, findings), len(_users(ctx))


def probe_list_users(ctx):
    ctx.client("iam").list_users(MaxItems=1)


def run_admin_users(ctx, settings):
    iam = ctx.client("iam")
    findings, scanned = [], 0
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            if not ctx.in_scope(name):
                continue
            scanned += 1
            for policies in iam.get_paginator("list_attached_user_policies").paginate(UserName=name):
                if any(p["PolicyArn"] == ADMIN_POLICY_ARN for p in policies["AttachedPolicies"]):
                    findings.append(
                        Finding(
                            name,
                            "AdministratorAccess is attached directly to the user.",
                            f"aws iam detach-user-policy --user-name {name} --policy-arn {ADMIN_POLICY_ARN}",
                            created=user.get("CreateDate"),
                        )
                    )
                    break
    return _with_user_tags(ctx, findings), scanned


REPORT_PERMISSION = "iam:GenerateCredentialReport, iam:GetCredentialReport"

CHECKS = [
    Check(
        id="iam-root-access-keys",
        title="Root account has access keys",
        service="IAM",
        permission=REPORT_PERMISSION,
        fix="Delete the root access keys (sign in as root > Security credentials > Access keys). "
        "Use IAM roles or IAM Identity Center for programmatic access instead.",
        fix_cmd="# run with root credentials\naws iam delete-access-key --access-key-id <root-key-id>",
        unit="account",
        probe=credential_report,
        run=run_root_keys,
    ),
    Check(
        id="iam-root-mfa",
        title="Root account without MFA",
        service="IAM",
        permission=REPORT_PERMISSION,
        fix="Sign in as root and enable MFA (a hardware key or authenticator app) under Security credentials.",
        fix_cmd="",
        unit="account",
        probe=credential_report,
        run=run_root_mfa,
    ),
    Check(
        id="iam-root-used",
        title="Root account used in the last {max_age_days} days",
        service="IAM",
        permission=REPORT_PERMISSION,
        fix="Use IAM Identity Center or IAM users/roles for daily work and keep root for the few tasks that need it. "
        "Find out who used root and why, and set up an alert on root sign-ins.",
        fix_cmd="",
        unit="account",
        probe=credential_report,
        run=run_root_used,
    ),
    Check(
        id="iam-user-mfa",
        title="Console users without MFA",
        service="IAM",
        permission=REPORT_PERMISSION,
        fix="Enable MFA for every user who can sign in to the console, or remove their console password "
        "if they don't need it.",
        fix_cmd="aws iam enable-mfa-device --user-name <user> --serial-number <mfa-arn> "
        "--authentication-code1 <code1> --authentication-code2 <code2>\n"
        "# or, if console access is not needed:\naws iam delete-login-profile --user-name <user>",
        unit="user",
        probe=credential_report,
        run=run_users_without_mfa,
    ),
    Check(
        id="iam-old-access-keys",
        title="Access keys older than {max_age_days} days",
        service="IAM",
        permission=REPORT_PERMISSION,
        fix="Rotate the key: create a new one, update whatever uses it, then deactivate and delete the old one. "
        "Prefer roles with short-lived credentials over long-lived keys.",
        fix_cmd="aws iam create-access-key --user-name <user>\n"
        "aws iam update-access-key --user-name <user> --access-key-id <old-key-id> --status Inactive\n"
        "aws iam delete-access-key --user-name <user> --access-key-id <old-key-id>",
        unit="user",
        probe=credential_report,
        run=run_old_keys,
    ),
    Check(
        id="iam-unused-credentials",
        title="Credentials unused for {max_age_days}+ days",
        service="IAM",
        permission=REPORT_PERMISSION,
        fix="Deactivate unused access keys and remove unused console passwords. Delete the user if it is no longer needed.",
        fix_cmd="aws iam update-access-key --user-name <user> --access-key-id <key-id> --status Inactive\n"
        "aws iam delete-login-profile --user-name <user>",
        unit="user",
        probe=credential_report,
        run=run_unused_credentials,
    ),
    Check(
        id="iam-admin-users",
        title="Users with AdministratorAccess attached directly",
        service="IAM",
        permission="iam:ListUsers, iam:ListAttachedUserPolicies",
        fix="Detach AdministratorAccess from the user. Grant least-privilege permissions through groups or roles.",
        fix_cmd=f"aws iam detach-user-policy --user-name <user> --policy-arn {ADMIN_POLICY_ARN}",
        unit="user",
        probe=probe_list_users,
        run=run_admin_users,
    ),
]
