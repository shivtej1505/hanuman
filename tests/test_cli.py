from botocore.exceptions import ClientError

from hanuman import cli
from hanuman.checks import ALL_CHECKS
from hanuman.checks.base import Check, Finding, Result
from hanuman.report import render


def denied(ctx):
    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Op")


def make_check(probe, findings=()):
    return Check(
        id="x", title="Test check", service="Test", severity="High", permission="test:Read",
        fix="Fix it.", fix_cmd="aws test --region {region}", unit="thing", probe=probe,
        run=lambda ctx, settings: (list(findings), 5),
    )


def test_all_checks_registered():
    assert len(ALL_CHECKS) == 19
    assert len({c.id for c in ALL_CHECKS}) == 19


def test_probe_skips_denied_checks(ctx):
    ok = make_check(lambda ctx: None)
    runnable, skipped = cli.probe_checks(ctx, [ok, make_check(denied)])
    assert runnable == [ok]
    assert skipped[0].status == "skipped"
    assert "test:Read" in skipped[0].message


def test_run_records_errors(ctx):
    def boom(ctx, settings):
        raise ClientError({"Error": {"Code": "Throttling", "Message": "slow down"}}, "Op")

    broken = make_check(lambda ctx: None)
    broken.run = boom
    results = cli.run_checks(ctx, [make_check(lambda ctx: None, [Finding("r", "d")]), broken])
    assert [r.status for r in results] == ["failed", "error"]
    assert results[0].scanned == 5


def test_report_escapes_and_fills_placeholders(ctx):
    check = make_check(lambda ctx: None)
    skipped = make_check(denied)
    skipped.id, skipped.severity = "y", "Critical"
    html = render(ctx, "arn:aws:iam::123:user/me", [
        Result(check, "failed", [Finding("<script>", "bad & worse")], 5),
        Result(skipped, "skipped", [], 0, "missing permission: test:Read"),
    ])
    assert html.count("<script>") == 1  # only the report's own copy-button script
    assert "&lt;script&gt;" in html and "bad &amp; worse" in html
    assert "aws test --region us-east-1" in html
    assert "<a href='#check-x'>1</a> / 5 things" in html
    assert "missing permission: test:Read" in html
    # fixed severity order: the Critical (skipped) row comes before the High (failed) row
    assert html.index("missing permission") < html.index("#check-x")


def test_allow_list_accepts_findings(ctx):
    check = make_check(lambda ctx: None, [Finding("sg-1 (web)", "d", id="sg-1"), Finding("bucket-a", "d")])
    check.allow = ("sg-1",)
    [result] = cli.run_checks(ctx, [check])
    assert [f.resource for f in result.findings] == ["bucket-a"]
    assert [f.key for f in result.accepted] == ["sg-1"]

    check.allow = ("sg-1", "bucket-a")
    [result] = cli.run_checks(ctx, [check])
    assert result.status == "passed" and len(result.accepted) == 2


def test_all_fix_commands_format(ctx):
    for check in ALL_CHECKS:
        check.fix_cmd.format(account_id="1", region="r")
