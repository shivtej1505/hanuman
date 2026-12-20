import json

from botocore.exceptions import ClientError

from hanuman.checks.base import Check, Finding, error_code, tag_dict

BPA_FLAGS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "everyone",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "any AWS user",
}


def account_bpa(ctx):
    """Account-level Block Public Access settings (all False when not configured)."""
    if "s3_account_bpa" not in ctx.cache:
        try:
            resp = ctx.client("s3control").get_public_access_block(AccountId=ctx.account_id)
            config = resp["PublicAccessBlockConfiguration"]
        except ClientError as err:
            if error_code(err) != "NoSuchPublicAccessBlockConfiguration":
                raise
            config = {}
        ctx.cache["s3_account_bpa"] = {flag: bool(config.get(flag)) for flag in BPA_FLAGS}
    return ctx.cache["s3_account_bpa"]


def run_account_bpa(ctx, settings):
    config = account_bpa(ctx)
    off = [flag for flag in BPA_FLAGS if not config[flag]]
    if not off:
        return [], 1
    return [Finding(f"account {ctx.account_id}", f"Block Public Access settings disabled: {', '.join(off)}.")], 1


def _bucket_region(s3, bucket):
    location = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(location, location)


def _bucket_bpa(s3, bucket):
    try:
        config = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if error_code(err) != "NoSuchPublicAccessBlockConfiguration":
            raise
        config = {}
    return {flag: bool(config.get(flag)) for flag in BPA_FLAGS}


def _public_policy_statements(s3, bucket):
    """Allow statements open to any principal without conditions."""
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as err:
        if error_code(err) == "NoSuchBucketPolicy":
            return []
        raise
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    public = []
    for stmt in statements:
        principal = stmt.get("Principal")
        open_principal = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
        if stmt.get("Effect") == "Allow" and open_principal and not stmt.get("Condition"):
            actions = stmt.get("Action", [])
            public.append(", ".join(actions) if isinstance(actions, list) else actions)
    return public


def _public_acl_grants(s3, bucket):
    grants = s3.get_bucket_acl(Bucket=bucket).get("Grants", [])
    return [
        f"{grant['Permission']} to {PUBLIC_GRANTEES[grant['Grantee']['URI']]}"
        for grant in grants
        if grant.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES
    ]


def _bucket_tags(s3, bucket):
    """Best effort: no tags or no permission -> {}."""
    try:
        return tag_dict(s3.get_bucket_tagging(Bucket=bucket).get("TagSet", []))
    except ClientError:
        return {}


def probe_list_buckets(ctx):
    ctx.client("s3").list_buckets()


def run_public_buckets(ctx, settings):
    try:
        account = account_bpa(ctx)
    except ClientError:
        account = {flag: False for flag in BPA_FLAGS}  # can't read account settings: judge on bucket settings only
    findings = []
    buckets = [b for b in ctx.client("s3").list_buckets().get("Buckets", []) if ctx.in_scope(b["Name"])]
    for bucket in buckets:
        name = bucket["Name"]
        try:
            s3 = ctx.client("s3", _bucket_region(ctx.client("s3"), name))
            bpa = _bucket_bpa(s3, name)
            reasons = []
            if not (account["RestrictPublicBuckets"] or bpa["RestrictPublicBuckets"]):
                reasons += [f"bucket policy allows {a} to anyone" for a in _public_policy_statements(s3, name)]
            if not (account["IgnorePublicAcls"] or bpa["IgnorePublicAcls"]):
                reasons += [f"ACL grants {g}" for g in _public_acl_grants(s3, name)]
        except ClientError as err:
            ctx.warn(f"S3 bucket {name}: could not inspect ({error_code(err) or err}).")
            continue
        if reasons:
            findings.append(
                Finding(
                    name,
                    "; ".join(reasons) + ".",
                    f"aws s3api put-public-access-block --bucket {name} --public-access-block-configuration "
                    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                    created=bucket.get("CreationDate"),
                    tags=_bucket_tags(s3, name),
                )
            )
    return findings, len(buckets)


CHECKS = [
    Check(
        id="s3-account-block-public-access",
        title="Account-level S3 Block Public Access disabled",
        service="S3",
        permission="s3:GetAccountPublicAccessBlock",
        fix="Turn on all four Block Public Access settings for the account, unless some bucket really must be public.",
        fix_cmd="aws s3control put-public-access-block --account-id {account_id} --public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        unit="account",
        probe=account_bpa,
        run=run_account_bpa,
    ),
    Check(
        id="s3-public-buckets",
        title="S3 bucket public via ACL or policy",
        service="S3",
        permission="s3:ListAllMyBuckets, s3:GetBucketLocation, s3:GetBucketPolicy, s3:GetBucketAcl, "
        "s3:GetBucketPublicAccessBlock",
        fix="Block public access on the bucket and remove public grants from its policy/ACL. "
        "If the content must be public (e.g. a website), serve it through CloudFront with Origin Access Control.",
        fix_cmd="aws s3api put-public-access-block --bucket <bucket> --public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        unit="bucket",
        probe=probe_list_buckets,
        run=run_public_buckets,
    ),
]
