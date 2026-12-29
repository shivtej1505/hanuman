import pytest

from hanuman.checks.base import Check, Finding, Result
from hanuman.report import _truncate, _verdict, describe_identity, render


@pytest.mark.parametrize("arn,expected", [
    ("arn:aws:iam::123456789012:root", "root user"),
    ("arn:aws:iam::123456789012:user/alice", "alice (IAM user)"),
    ("arn:aws:iam::123456789012:user/team/ops/alice", "alice (IAM user)"),
    ("arn:aws:sts::123456789012:assumed-role/Auditor/botocore-session-1733912", "Auditor (role)"),
    ("arn:aws:sts::123456789012:assumed-role/Auditor/alice", "alice · Auditor (role)"),
    ("arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_4a2a47f850edf1d3/alice@example.com",
     "alice@example.com · AdministratorAccess (SSO)"),
    ("arn:aws:sts::123456789012:federated-user/alice", "alice (federated)"),
    ("arn:aws-us-gov:iam::123456789012:user/alice", "alice (IAM user)"),
    ("something-unexpected", "something-unexpected"),
])
def test_describe_identity(arn, expected):
    assert describe_identity(arn) == expected


def test_truncate():
    assert _truncate("short") == "short"
    long = "x" * 100
    assert len(_truncate(long)) == 48 and _truncate(long).endswith("…")


def result(severity, status, n_findings=0):
    check = Check(id=f"{severity}-{status}", title="t", service="s", severity=severity, permission="p",
                  fix="f", fix_cmd="", unit="thing", probe=None, run=None)
    return Result(check, status, [Finding(f"r{i or ''}", "d") for i in range(n_findings)], 3)


def test_verdicts():
    assert _verdict([result("Critical", "passed")])[:2] == ("good", "Healthy")
    assert _verdict([result("Low", "failed", 1)]) == ("warn", "Needs attention", "1 low issue to review")
    assert _verdict([result("Medium", "failed", 4), result("Low", "failed", 2)])[2] == "4 medium and 2 low issues to review"
    assert _verdict([result("Critical", "failed", 1)])[2] == "1 critical issue needs attention"
    assert _verdict([result("Critical", "failed", 3), result("High", "failed", 4), result("Low", "failed", 1)]) == (
        "bad", "Unhealthy", "3 critical and 4 high issues need attention")


def test_render_overview(ctx):
    ctx.profile = "prod-sso"
    arn = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_ReadOnly_abc123/bob"
    html = render(ctx, arn, [result("High", "failed", 2), result("Low", "skipped")])
    assert "prod-sso" in html
    assert f'title="{arn}"' in html and "bob · ReadOnly (SSO)" in html
    assert "Unhealthy" in html and "2 high issues need attention" in html
    assert "1 of 2 checks ran" in html and "1 skipped (missing permissions" in html


def test_fix_commands_use_real_ids_and_dedupe(ctx):
    from hanuman.report import fix_commands
    check = Check(id="c", title="t", service="s", severity="High", permission="p", fix="f",
                  fix_cmd="aws generic --region {region}", unit="thing", probe=None, run=None)
    res = Result(check, "failed", [Finding("a", "d", "aws fix a"), Finding("b", "d", "aws fix a"), Finding("c", "d")], 3)
    assert fix_commands(res, ctx) == ["aws fix a", "aws generic --region us-east-1"]


def test_markdown_summary(ctx):
    from hanuman.report import to_markdown
    md = to_markdown(ctx, "arn", [result("High", "failed", 2), result("Low", "skipped")], "Unhealthy", "2 high issues")
    assert md.startswith("## AWS health report: Unhealthy")
    assert "| High | t | 2 of 3 things |" in md
    assert "- `r`: d" in md and "Not run: t" in md


def test_render_has_copy_buttons(ctx):
    html = render(ctx, "arn:aws:iam::123456789012:user/a", [result("High", "failed", 1)])
    assert "data-copy='markdown'" in html and "<textarea id=\"markdown\" hidden readonly>" in html


def _ctx_with_tags(ctx):
    ctx.report_settings = {"owner_tags": ["owner", "team"], "iac_tags": ["managed-by"]}
    return ctx


def test_owner_iac_age(ctx):
    from datetime import datetime, timedelta, timezone
    from hanuman.report import age_of, iac_of, owner_of
    _ctx_with_tags(ctx)
    f = Finding("sg-1", "d", tags={"Team": "payments", "Owner": "", "aws:cloudformation:stack-name": "web-prod"},
                created=datetime.now(timezone.utc) - timedelta(days=412))
    assert owner_of(f, ctx) == "payments"  # empty Owner skipped, Team matched in any case
    assert iac_of(f, ctx) == "CloudFormation stack web-prod"
    assert age_of(f)[0] == "1 y 1 m 17 d"  # 412 days
    tf = Finding("b", "d", tags={"Managed-By": "terraform"})
    assert iac_of(tf, ctx) == "managed by terraform" and owner_of(tf, ctx) == "" and age_of(tf) == ("", "")


def test_agent_prompt(ctx):
    from hanuman.report import agent_prompt
    _ctx_with_tags(ctx)
    check = Check(id="c", title="Open SG", service="EC2", permission="p", fix="Close it.",
                  fix_cmd="", unit="security group", probe=None, run=None, severity="High")
    res = Result(check, "failed", [Finding("sg-1 (web)", "port 22 open", "aws ec2 revoke 1", tags={"owner": "alice"}),
                                   Finding("sg-2", "port 3389 open", "aws ec2 revoke 2")], 5)
    prompt = agent_prompt(res, ctx)
    assert "account 123456789012, region us-east-1" in prompt
    assert "- sg-1 (web): port 22 open (owner: alice)" in prompt and "- sg-2: port 3389 open" in prompt
    assert "Terraform, CDK, CloudFormation" in prompt and "ask me before running it" in prompt
    assert "aws ec2 revoke 1\naws ec2 revoke 2" in prompt


def test_card_has_owner_age_and_prompt(ctx):
    _ctx_with_tags(ctx)
    html = render(ctx, "arn:aws:iam::123456789012:user/a", [result("High", "failed", 1)])
    assert "<th>Owner</th>" in html and ">Age</th>" in html
    assert "data-copy='prompt-High-failed'" in html and "Copy fix prompt" in html


@pytest.mark.parametrize("days,expected", [
    (-3, "today"), (0, "today"), (1, "1 d"), (27, "27 d"),
    (28, "1 m"), (30, "1 m"), (32, "1 m"), (33, "1 m 3 d"),          # month window: 28..32
    (57, "1 m 27 d"), (58, "2 m"), (62, "2 m"), (63, "2 m 3 d"),
    (90, "3 m"), (180, "6 m"), (334, "11 m 4 d"), (357, "11 m 27 d"),
    (358, "11 m 28 d"), (359, "11 m 29 d"),                          # never "12 m"
    (360, "1 y"), (365, "1 y"), (370, "1 y"), (371, "1 y 6 d"),      # year window: 360..370
    (393, "1 y 1 m"), (425, "1 y 2 m"), (2226, "6 y 1 m 6 d"), (2248, "6 y 2 m"),
    (725, "2 y"), (735, "2 y"), (736, "2 y 6 d"), (3650, "10 y"), (3999, "10 y 11 m 19 d"),
])
def test_humanize_days(days, expected):
    from hanuman.report import humanize_days
    assert humanize_days(days) == expected
