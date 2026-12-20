"""--match: glob filter on resource names, ids and Name tags."""
from dataclasses import replace

import pytest
from conftest import ACCOUNT, REGION, settings_for
from test_iam import row, with_report

from hanuman import cli
from hanuman.checks import ALL_CHECKS, ec2, iam, rds, s3
from hanuman.checks.base import ACCOUNT_UNITS, Check, Result
from hanuman.report import render, to_markdown
from hanuman.session import Context


def name_tag(value):
    return [{"Key": "Name", "Value": value}]


# ---------------------------------------------------------------- in_scope

@pytest.mark.parametrize(
    "match, names, tags, expected",
    [
        ([], ["anything"], None, True),
        (["prod-*"], ["prod-api"], None, True),
        (["prod-*"], ["dev-api"], None, False),
        (["prod-*"], ["Prod-API"], None, True),  # case ignored
        (["PROD-*"], ["prod-api"], None, True),
        (["prod-*"], ["sg-123", "web"], name_tag("prod-web"), True),  # Name tag
        (["prod-*"], ["sg-123", "web"], name_tag("dev-web"), False),
        (["prod-*", "*-payments"], ["eu-payments"], None, True),  # any pattern
        (["db-?"], ["db-1"], None, True),
        (["db-?"], ["db-10"], None, False),
        (["db-[ab]"], ["db-a"], None, True),
        (["db-[ab]"], ["db-c"], None, False),
        (["prod-*"], ["", None], None, False),
    ],
)
def test_in_scope(match, names, tags, expected):
    ctx = Context(None, REGION, ACCOUNT)
    ctx.match = match
    assert ctx.in_scope(*names, tags=tags) is expected


# ---------------------------------------------------------------- checks

def test_iam_report_checks_filter_users(ctx):
    with_report(ctx, [row("prod-alice", pw="true"), row("dev-bob", pw="true")])
    ctx.match = ["prod-*"]
    findings, scanned = iam.run_users_without_mfa(ctx, settings_for(iam.run_users_without_mfa))
    assert [f.resource for f in findings] == ["prod-alice"]
    assert scanned == 1


def test_iam_admin_users_filter(ctx):
    client = ctx.client("iam")
    for name in ("prod-admin", "dev-admin"):
        client.create_user(UserName=name)
        client.attach_user_policy(UserName=name, PolicyArn=iam.ADMIN_POLICY_ARN)
    ctx.match = ["prod-*"]
    findings, scanned = iam.run_admin_users(ctx, settings_for(iam.run_admin_users))
    assert [f.resource for f in findings] == ["prod-admin"]
    assert scanned == 1


def test_s3_public_buckets_filter(ctx):
    client = ctx.client("s3")
    for name in ("prod-assets", "dev-assets"):
        client.create_bucket(Bucket=name)
        client.put_bucket_acl(Bucket=name, ACL="public-read")
    ctx.match = ["prod-*"]
    findings, scanned = s3.run_public_buckets(ctx, settings_for(s3.run_public_buckets))
    assert [f.resource for f in findings] == ["prod-assets"]
    assert scanned == 1


def test_ec2_security_groups_match_name_tag(ctx):
    client = ctx.client("ec2")
    tagged = client.create_security_group(
        GroupName="web", Description="web",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": name_tag("prod-web")}],
    )["GroupId"]
    other = client.create_security_group(GroupName="other", Description="other")["GroupId"]
    for group in (tagged, other):
        client.authorize_security_group_ingress(
            GroupId=group, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                           "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        )
    ctx.match = ["prod-*"]
    findings, scanned = ec2.run_open_admin_ports(ctx, settings_for(ec2.run_open_admin_ports))
    assert [f.id for f in findings] == [tagged]
    assert scanned == 1
    ctx.match = []  # the cached group list is still complete
    assert len(ec2.security_groups(ctx)) >= 3  # plus the default group


def test_ec2_snapshots_amis_instances_filter(ctx):
    client = ctx.client("ec2")
    vol = client.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    snaps = {}
    for name in ("prod-snap", "dev-snap"):
        snaps[name] = client.create_snapshot(
            VolumeId=vol, TagSpecifications=[{"ResourceType": "snapshot", "Tags": name_tag(name)}]
        )["SnapshotId"]
        client.modify_snapshot_attribute(
            SnapshotId=snaps[name], Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
        )
    base_ami = client.describe_images()["Images"][0]["ImageId"]
    instances = {}
    for name in ("prod-box", "dev-box"):
        instances[name] = client.run_instances(
            ImageId=base_ami, MinCount=1, MaxCount=1,
            TagSpecifications=[{"ResourceType": "instance", "Tags": name_tag(name)}],
        )["Instances"][0]["InstanceId"]
    amis = {}
    for name in ("prod-ami", "dev-ami"):
        amis[name] = client.create_image(InstanceId=instances["prod-box"], Name=name)["ImageId"]
        client.modify_image_attribute(ImageId=amis[name], LaunchPermission={"Add": [{"Group": "all"}]})

    ctx.match = ["prod-*"]
    found, scanned = ec2.run_public_snapshots(ctx, settings_for(ec2.run_public_snapshots))
    assert [f.resource for f in found] == [snaps["prod-snap"]] and scanned == 1
    found, scanned = ec2.run_public_amis(ctx, settings_for(ec2.run_public_amis))
    assert [f.id for f in found] == [amis["prod-ami"]] and scanned == 1
    found, scanned = ec2.run_imdsv1(ctx, settings_for(ec2.run_imdsv1))
    assert [f.id for f in found] == [instances["prod-box"]] and scanned == 1


def test_rds_filter(ctx):
    client = ctx.client("rds")
    for name in ("prod-db", "dev-db"):
        client.create_db_instance(
            DBInstanceIdentifier=name, DBInstanceClass="db.t3.micro", Engine="postgres",
            MasterUsername="admin", MasterUserPassword="password123", AllocatedStorage=20,
            PubliclyAccessible=True,
        )
        client.create_db_snapshot(DBInstanceIdentifier=name, DBSnapshotIdentifier=f"{name}-snap")
        client.modify_db_snapshot_attribute(
            DBSnapshotIdentifier=f"{name}-snap", AttributeName="restore", ValuesToAdd=["all"]
        )
    ctx.match = ["prod-*"]
    found, scanned = rds.run_public_instances(ctx, settings_for(rds.run_public_instances))
    assert [f.resource for f in found] == ["prod-db"] and scanned == 1
    found, scanned = rds.run_unencrypted_instances(ctx, settings_for(rds.run_unencrypted_instances))
    assert [f.resource for f in found] == ["prod-db"] and scanned == 1
    found, scanned = rds.run_public_snapshots(ctx, settings_for(rds.run_public_snapshots))
    assert [f.resource for f in found] == ["prod-db-snap"] and scanned == 1


# ---------------------------------------------------------------- cli

def fake_check(scanned):
    return Check(
        id=f"c{scanned}", title="Test", service="Test", severity="High", permission="x", fix="", fix_cmd="",
        unit="thing", probe=lambda ctx: None, run=lambda ctx, settings: ([], scanned),
    )


def test_run_checks_marks_no_match(ctx):
    ctx.match = ["prod-*"]
    results = cli.run_checks(ctx, [fake_check(0), fake_check(2)])
    assert [r.status for r in results] == ["no-match", "passed"]
    ctx.match = []
    assert cli.run_checks(ctx, [fake_check(0)])[0].status == "passed"  # no filter: 0 scanned is a pass


def test_scan_with_match_that_matches_nothing(ctx, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "pick_profile", lambda: None)
    monkeypatch.setattr(cli, "pick_region", lambda session, profile=None: REGION)
    monkeypatch.setattr(cli, "open_in_browser", lambda path: None)
    captured = {}
    monkeypatch.setattr(cli, "render", lambda ctx, arn, results: captured.update(ctx=ctx, results=results) or "")

    assert cli.main(["--match", "prdo-*", "--match", "x-*"]) == 0
    results, run_ctx = captured["results"], captured["ctx"]
    assert run_ctx.match == ["prdo-*", "x-*"]
    by_status = {}
    for r in results:
        by_status.setdefault(r.status, []).append(r.check)
    assert sorted(c.id for c in by_status["out-of-scope"]) == sorted(c.id for c in ALL_CHECKS if c.unit in ACCOUNT_UNITS)
    assert len(by_status["out-of-scope"]) == 6
    assert "passed" not in by_status and "failed" not in by_status
    assert any("No resources matched 'prdo-*', 'x-*'" in w for w in run_ctx.warnings)
    out = capsys.readouterr().out
    assert "Filter:   prdo-*, x-* (6 account-level checks not run)" in out


# ---------------------------------------------------------------- report

def account_check():
    return next(c for c in ALL_CHECKS if c.unit in ACCOUNT_UNITS)


def test_report_no_match(ctx):
    ctx.match = ["prdo-*"]
    account = replace(account_check(), severity="Critical")
    results = [Result(fake_check(0), "no-match", []), Result(account, "out-of-scope", [], message="x")]
    html = render(ctx, "arn:aws:iam::123:user/me", results)
    assert "No match</span>" in html
    assert "No resources matched &#x27;prdo-*&#x27;" in html
    assert "<dt>Filter</dt><dd>prdo-*</dd>" in html
    assert "0 matched" in html and "&ndash; No match" in html and "&ndash; Not run" in html
    assert "0 of 1 checks had matching resources" in html
    assert "1 account-level check not run (--match)" in html
    assert "Nothing to show: no resources matched" in html
    md = to_markdown(ctx, "arn", results, "No match", "No resources matched 'prdo-*'")
    assert "Filter: `prdo-*`" in md
    assert results[1].check.title not in md


def test_report_partial_match_is_healthy(ctx):
    ctx.match = ["prod-*"]
    html = render(ctx, "arn:aws:iam::123:user/me", [Result(fake_check(2), "passed", [], 2), Result(fake_check(0), "no-match", [])])
    assert "Healthy" in html and "1 of 2 checks had matching resources" in html


def test_report_without_match_has_no_filter_row(ctx):
    html = render(ctx, "arn:aws:iam::123:user/me", [Result(fake_check(2), "passed", [], 2)])
    assert "<dt>Filter</dt>" not in html and "checks ran" in html


def test_checks_toggle_hides_quiet_rows(ctx):
    ctx.match = ["prod-*"]
    account = replace(account_check(), severity="Critical")
    html = render(ctx, "arn:aws:iam::123:user/me", [
        Result(fake_check(2), "passed", [], 2),
        Result(fake_check(0), "no-match", []),
        Result(account, "out-of-scope", [], message="account-level; --match skips these"),
    ])
    assert "Show 2 more (1 no match, 1 not run)" in html
    assert html.count("<tr class='quiet'>") == 2
    assert "tr.quiet { display: none; }" in html


def test_checks_toggle_absent_when_nothing_to_hide(ctx):
    html = render(ctx, "arn:aws:iam::123:user/me", [Result(fake_check(2), "passed", [], 2)])
    assert "id='show-quiet'" not in html and "class='quiet'" not in html


def test_checks_toggle_starts_checked_when_every_row_is_quiet(ctx):
    ctx.match = ["prdo-*"]
    html = render(ctx, "arn:aws:iam::123:user/me", [Result(fake_check(0), "no-match", [])])
    assert "id='show-quiet' checked" in html
