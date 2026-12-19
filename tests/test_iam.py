from conftest import settings_for
from datetime import datetime, timedelta, timezone

from hanuman.checks import iam

HEADER = (
    "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
    "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
    "access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,"
    "cert_1_last_rotated,cert_2_active,cert_2_last_rotated"
)


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def row(user, created=None, pw="false", pw_used="N/A", mfa="false", k1="false", k1_rot="N/A", k1_used="N/A"):
    return {
        "user": user, "user_creation_time": created or ago(400), "password_enabled": pw,
        "password_last_used": pw_used, "mfa_active": mfa, "access_key_1_active": k1,
        "access_key_1_last_rotated": k1_rot, "access_key_1_last_used_date": k1_used,
        "access_key_2_active": "false", "access_key_2_last_rotated": "N/A", "access_key_2_last_used_date": "N/A",
    }


def with_report(ctx, rows):
    ctx.cache["credential_report"] = rows
    return ctx


def test_root_keys_and_mfa(ctx):
    with_report(ctx, [row("<root_account>", pw="not_supported", k1="true", k1_rot=ago(10))])
    assert len(iam.run_root_keys(ctx, settings_for(iam.run_root_keys))[0]) == 1
    assert len(iam.run_root_mfa(ctx, settings_for(iam.run_root_mfa))[0]) == 1


def test_root_clean(ctx):
    with_report(ctx, [row("<root_account>", pw="not_supported", mfa="true")])
    assert iam.run_root_keys(ctx, settings_for(iam.run_root_keys))[0] == []
    assert iam.run_root_mfa(ctx, settings_for(iam.run_root_mfa))[0] == []


def test_users_without_mfa(ctx):
    with_report(ctx, [
        row("alice", pw="true", mfa="false"),
        row("bob", pw="true", mfa="true"),
        row("ci-bot", pw="false", mfa="false"),
    ])
    findings, scanned = iam.run_users_without_mfa(ctx, settings_for(iam.run_users_without_mfa))
    assert [f.resource for f in findings] == ["alice"] and scanned == 3


def test_old_keys(ctx):
    with_report(ctx, [
        row("old", k1="true", k1_rot=ago(120), k1_used=ago(1)),
        row("new", k1="true", k1_rot=ago(10), k1_used=ago(1)),
        row("inactive", k1="false", k1_rot=ago(500)),
    ])
    assert [f.resource for f in iam.run_old_keys(ctx, settings_for(iam.run_old_keys))[0]] == ["old"]


def test_unused_credentials(ctx):
    with_report(ctx, [
        row("stale-key", k1="true", k1_rot=ago(200), k1_used=ago(100)),
        row("never-used-key", k1="true", k1_rot=ago(95)),
        row("stale-pw", pw="true", pw_used=ago(91)),
        row("never-logged-in", pw="true", created=ago(120)),
        row("active", pw="true", pw_used=ago(1), k1="true", k1_rot=ago(200), k1_used=ago(2)),
        row("new-user", pw="true", created=ago(5)),
    ])
    assert sorted(f.resource for f in iam.run_unused_credentials(ctx, settings_for(iam.run_unused_credentials))[0]) == [
        "never-logged-in", "never-used-key", "stale-key", "stale-pw"
    ]


def test_credential_report_fetch(ctx):
    ctx.client("iam").create_user(UserName="alice")
    rows = iam.credential_report(ctx)
    assert any(r["user"] == "alice" for r in rows)


def test_admin_users(ctx):
    client = ctx.client("iam")
    client.create_user(UserName="admin")
    client.create_user(UserName="dev")
    client.attach_user_policy(UserName="admin", PolicyArn=iam.ADMIN_POLICY_ARN)
    iam.probe_list_users(ctx)
    assert [f.resource for f in iam.run_admin_users(ctx, settings_for(iam.run_admin_users))[0]] == ["admin"]


def test_root_used_recently(ctx):
    with_report(ctx, [row("<root_account>", pw="not_supported", pw_used=ago(3))])
    assert "console sign-in 3 day(s) ago" in iam.run_root_used(ctx, settings_for(iam.run_root_used))[0][0].detail


def test_root_not_used_recently(ctx):
    with_report(ctx, [row("<root_account>", pw="not_supported", pw_used=ago(200), k1="true", k1_used=ago(150))])
    assert iam.run_root_used(ctx, settings_for(iam.run_root_used)) == ([], 1)


def test_fix_commands_name_the_user(ctx):
    with_report(ctx, [row("alice", pw="true", k1="true", k1_rot=ago(120), k1_used=ago(1))])
    assert "--user-name alice" in iam.run_users_without_mfa(ctx, settings_for(iam.run_users_without_mfa))[0][0].fix_cmd
    assert "--user-name alice" in iam.run_old_keys(ctx, settings_for(iam.run_old_keys))[0][0].fix_cmd


def test_admin_user_tags_and_created(ctx):
    client = ctx.client("iam")
    client.create_user(UserName="admin", Tags=[{"Key": "owner", "Value": "platform"}])
    client.attach_user_policy(UserName="admin", PolicyArn=iam.ADMIN_POLICY_ARN)
    [finding] = iam.run_admin_users(ctx, settings_for(iam.run_admin_users))[0]
    assert finding.tags == {"owner": "platform"} and finding.created is not None
