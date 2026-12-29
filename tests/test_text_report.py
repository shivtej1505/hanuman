from datetime import datetime, timedelta, timezone

import boto3
import pytest

from hanuman import cli
from hanuman.checks.base import Check, Finding, Result
from hanuman.report import render
from hanuman.session import SelectionError, default_profile, default_region, load_last, save_last
from hanuman.text_report import render_text

REGION = "us-east-1"


def make_check(id="x", severity="High", **kwargs):
    defaults = dict(title=f"Check {id}", service="T", permission="p", fix="Fix it.", fix_cmd="", unit="thing",
                    probe=lambda ctx: None, run=lambda ctx, settings: ([], 1))
    return Check(id=id, severity=severity, **(defaults | kwargs))


# ---------------------------------------------------------------- report

def test_failed_checks_worst_first_without_fixes(ctx):
    ctx.report_settings = {"owner_tags": ["owner"], "iac_tags": []}
    old = datetime.now(timezone.utc) - timedelta(days=40)
    many = [Finding(f"r{i}", "bad", f"aws fix r{i}") for i in range(50)]
    many[0].tags, many[0].created = {"Owner": "web"}, old
    out = render_text(ctx, [
        Result(make_check("low", "Low"), "failed", [Finding("z", "meh")], 3),
        Result(make_check("quiet"), "passed", [], 3),
        Result(make_check("crit", "Critical"), "failed", many, 60),
    ])
    assert out.index("CRITICAL  Check crit [crit]: 50 of 60 things") < out.index("LOW  Check low [low]: 1 of 3 things")
    assert all(f"  - r{i}: bad" in out for i in range(50))  # nothing is cut off
    assert "aws fix" not in out and "Fix" not in out
    assert "  - r0: bad (owner: web; age: 1 m 10 d)" in out
    assert "Check quiet" not in out and "Checks: 2 failed, 1 passed" in out
    assert "\033" not in out


def test_counts_resources_not_findings(ctx):
    keys = [Finding("alice", "Access key 1 is old."), Finding("alice", "Access key 2 is old."), Finding("bob", "old")]
    results = [Result(make_check(unit="user"), "failed", keys, 2)]
    text = render_text(ctx, results)
    assert "[x]: 2 of 2 users" in text and "Access key 1" in text and "Access key 2" in text
    html = render(ctx, "arn", results)
    assert "&middot; 2 of 2 users" in html and "<a href='#check-x'>2</a> / 2 users" in html
    assert "| 2 of 2 users |" in html and "3 of 2" not in html


def test_incomplete_scan_is_visible(ctx):
    ctx.warnings = ["careful"]
    out = render_text(ctx, [
        Result(make_check("ok"), "passed", [], 1),
        Result(make_check("denied"), "skipped", [], message="missing permission: a:B"),
        Result(make_check("broken"), "error", [], message="boom"),
    ])
    assert "No issues found by the checks that ran." in out
    assert "  - Check denied [denied]: missing permission: a:B" in out and "  - Check broken [broken]: boom" in out
    assert "1 passed, 1 error, 1 skipped" in out and "  - careful" in out
    assert "No issues found" not in render_text(ctx, [Result(make_check(), "error", [], message="boom")])


def test_control_characters_are_removed_and_color_is_optional(ctx):
    ctx.report_settings = {"owner_tags": ["owner"], "iac_tags": []}
    bad = Finding("na\033[2Jme", "d\007", tags={"owner": "me\nCRITICAL  fake"})
    results = [Result(make_check(), "failed", [bad], 1)]
    out = render_text(ctx, results)
    assert "\033" not in out and "\007" not in out and "\nCRITICAL  fake" not in out
    assert "\033[31mHIGH\033[0m" in render_text(ctx, results, color=True)


# ---------------------------------------------------------------- unattended runs

@pytest.fixture
def unattended(ctx, tmp_path, monkeypatch):
    def no_input(prompt=""):
        raise AssertionError(f"asked: {prompt}")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("builtins.input", no_input)
    monkeypatch.setattr(cli, "is_interactive", lambda: False)
    monkeypatch.setattr(cli, "ALL_CHECKS", [c for c in cli.ALL_CHECKS if c.service == "S3"])
    monkeypatch.setattr(cli, "open_in_browser", lambda path: None)
    return tmp_path


def test_text_is_the_default_and_writes_no_file(unattended, capsys):
    save_last("someone", "eu-west-1")
    assert cli.main(["--region", REGION]) == 0
    out, err = capsys.readouterr()
    assert out.startswith("hanuman ") and "[s3-account-block-public-access]" in out
    assert err == ""  # no progress without a terminal
    assert not list(unattended.glob("*.html"))
    assert load_last()["profile"] == "someone"  # a person's defaults are left alone


def test_html_output_writes_the_file(unattended, capsys):
    assert cli.main(["--region", REGION, "--output", "html"]) == 0
    [report] = unattended.glob("hanuman-report-*.html")
    assert report.name in capsys.readouterr().out


def test_custom_checks_are_skipped_with_a_warning(unattended, capsys):
    (unattended / "custom_checks.py").write_text("raise SystemExit('must not run')")
    assert cli.main(["--region", REGION]) == 0
    assert "Custom checks were not loaded" in capsys.readouterr().out


def test_unknown_region_and_profile_fail(unattended, capsys):
    assert cli.main(["--region", "mars-1"]) == 2
    assert "Unknown region 'mars-1'" in capsys.readouterr().err
    assert cli.main(["--profile", "nope", "--region", REGION]) == 1
    assert "nope" in capsys.readouterr().err


def test_all_denied_says_why(unattended, monkeypatch, capsys):
    monkeypatch.setattr(cli, "probe_checks", lambda ctx, checks: (
        [], [Result(checks[0], "skipped", [], message="missing permission: a:B")]))
    assert cli.main(["--region", REGION]) == 1
    assert "missing permission: a:B" in capsys.readouterr().err


def test_flags_win_without_asking(unattended, tmp_path, monkeypatch, capsys):
    path = tmp_path / "config"
    path.write_text("[profile dev]\nregion = eu-west-1\n[profile prod]\nregion = eu-west-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(path))
    monkeypatch.setenv("AWS_PROFILE", "dev")
    monkeypatch.setattr(cli, "is_interactive", lambda: True)
    creds = tmp_path / "credentials"
    creds.write_text("[prod]\naws_access_key_id = testing\naws_secret_access_key = testing\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds))
    assert cli.main(["--profile", "prod", "--region", REGION]) == 0
    assert "| us-east-1 | profile prod" in capsys.readouterr().out


def test_default_profile(monkeypatch, tmp_path):
    assert default_profile() is None  # credentials in the environment
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    path = tmp_path / "config"
    monkeypatch.setenv("AWS_CONFIG_FILE", str(path))
    path.write_text("[profile only]\n")
    assert default_profile() == "only"
    path.write_text("[profile a]\n[profile b]\n")
    save_last("b", REGION)  # the last used profile is not a safe guess
    with pytest.raises(SelectionError, match="--profile: a, b"):
        default_profile()
    monkeypatch.setenv("AWS_PROFILE", "a")
    assert default_profile() == "a"


def test_default_region(monkeypatch):
    save_last(None, "eu-west-1")
    assert default_region(boto3.Session()) == REGION  # not the last used one
    monkeypatch.setenv("AWS_REGION", "ap-south-1")
    assert default_region(boto3.Session()) == "ap-south-1"
    monkeypatch.delenv("AWS_REGION")
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    with pytest.raises(SelectionError, match="--region"):
        default_region(boto3.Session())
