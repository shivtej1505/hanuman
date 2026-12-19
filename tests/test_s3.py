from conftest import settings_for
import json

from hanuman.checks import s3

ALL_ON = {flag: True for flag in s3.BPA_FLAGS}


def public_policy(bucket):
    return json.dumps({"Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*",
    }]})


def test_account_bpa_missing(ctx):
    assert len(s3.run_account_bpa(ctx, settings_for(s3.run_account_bpa))[0]) == 1


def test_account_bpa_on(ctx):
    ctx.client("s3control").put_public_access_block(AccountId=ctx.account_id, PublicAccessBlockConfiguration=ALL_ON)
    assert s3.run_account_bpa(ctx, settings_for(s3.run_account_bpa))[0] == []


def test_public_buckets(ctx):
    client = ctx.client("s3")
    for name in ("private", "public-policy", "public-acl", "blocked"):
        client.create_bucket(Bucket=name)
    client.put_bucket_policy(Bucket="public-policy", Policy=public_policy("public-policy"))
    client.put_bucket_acl(Bucket="public-acl", ACL="public-read")
    client.put_bucket_policy(Bucket="blocked", Policy=public_policy("blocked"))
    client.put_public_access_block(Bucket="blocked", PublicAccessBlockConfiguration=ALL_ON)

    s3.probe_list_buckets(ctx)
    result, scanned = s3.run_public_buckets(ctx, settings_for(s3.run_public_buckets))
    findings = {f.resource: f.detail for f in result}
    assert scanned == 4
    assert sorted(findings) == ["public-acl", "public-policy"]
    assert "everyone" in findings["public-acl"]
    assert all("--bucket " + f.resource in f.fix_cmd for f in result)


def test_account_bpa_hides_bucket_exposure(ctx):
    ctx.client("s3control").put_public_access_block(AccountId=ctx.account_id, PublicAccessBlockConfiguration=ALL_ON)
    ctx.client("s3").create_bucket(Bucket="public-acl")
    ctx.client("s3").put_bucket_acl(Bucket="public-acl", ACL="public-read")
    assert s3.run_public_buckets(ctx, settings_for(s3.run_public_buckets))[0] == []


def test_bucket_in_other_region(ctx):
    client = ctx.client("s3", "eu-west-1")
    client.create_bucket(Bucket="eu-bucket", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    client.put_bucket_policy(Bucket="eu-bucket", Policy=public_policy("eu-bucket"))
    assert [f.resource for f in s3.run_public_buckets(ctx, settings_for(s3.run_public_buckets))[0]] == ["eu-bucket"]


def test_bucket_tags_and_created(ctx):
    client = ctx.client("s3")
    client.create_bucket(Bucket="tagged")
    client.put_bucket_acl(Bucket="tagged", ACL="public-read")
    client.put_bucket_tagging(Bucket="tagged", Tagging={"TagSet": [{"Key": "team", "Value": "web"}]})
    [finding] = s3.run_public_buckets(ctx, settings_for(s3.run_public_buckets))[0]
    assert finding.tags == {"team": "web"} and finding.created is not None
