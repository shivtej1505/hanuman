import pytest

from conftest import REGION
from hanuman import cli, config, plugins
from hanuman.checks.base import Finding, Result
from hanuman.report import render

CHECK = '''
from hanuman.checks.base import Check, Finding

def run(ctx, settings):
    names = [b["Name"] for b in ctx.client("s3").list_buckets()["Buckets"]]
    return [Finding(n, f"Name is longer than {{settings['max_length']}}.") for n in names
            if len(n) > settings["max_length"]], len(names)

CHECKS = [Check(
    id="{id}", title="Bucket names over {{max_length}} characters", service="S3", permission="s3:ListAllMyBuckets",
    fix="Rename it.", fix_cmd="", unit="bucket", probe=lambda ctx: ctx.client("s3").list_buckets(), run=run,
    severity="Low", settings={{"max_length": 5}}, {extra}
)]
'''


def source(id="long-names", extra=""):
    return CHECK.format(id=id, extra=extra)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def package(folder, **files):
    (folder / "custom_checks").mkdir()
    for name, text in files.items():
        (folder / "custom_checks" / f"{name}.py").write_text(text)


def test_nothing_to_find(folder):
    (folder / "custom_checks").mkdir()
    assert plugins.find() == []


def test_single_file(folder):
    (folder / "custom_checks.py").write_text(source())
    [check] = plugins.load(plugins.find())
    assert check.id == "long-names" and check.custom


def test_package_picks_up_every_file_with_helpers(folder):
    package(folder, b=source("b"), a="from custom_checks._shared import X\n" + source("a"), _shared="X = 1\n")
    files = plugins.find()
    assert [f.name for f in files] == ["a.py", "b.py"]
    assert [c.id for c in plugins.load(files)] == ["a", "b"]


def test_package_with_init(folder):
    package(folder, a="from . import LIMIT\n" + source("a"), __init__="LIMIT = 3\n")
    assert [c.id for c in plugins.load(plugins.find())] == ["a"]


def test_both_names_is_an_error(folder):
    package(folder, a=source())
    (folder / "custom_checks.py").write_text(source())
    with pytest.raises(plugins.PluginError, match="Keep only one"):
        plugins.find()


@pytest.mark.parametrize("text,message", [
    ("import nope", "ModuleNotFoundError"),
    ("raise SystemExit(1)", "SystemExit"),
    ("x = 1", "must define a CHECKS list"),
    ("CHECKS = [{'id': 'x'}]", "Check objects, got dict"),
    (source("iam-root-mfa"), "already used by a built-in check"),
    (source("bad id"), "id may only contain"),
    (source().replace('severity="Low"', 'severity=""'), "severity must be one of"),
    (source().replace('fix_cmd=""', "fix_cmd='{\"a\": 1}'"), "unknown placeholder"),
    (source().replace("max_length} characters", "nope} characters"), "unknown placeholder"),
    (source().replace('{"max_length": 5}', '{"allow": []}'), "settings must be a dict without"),
    (source(extra="allow=(1,)"), "list of resource ids"),
    (source(extra="enabled='no'"), "expected true or false"),
])
def test_invalid_files_fail_clearly(folder, text, message):
    (folder / "custom_checks.py").write_text(text)
    with pytest.raises(plugins.PluginError, match=message):
        plugins.load(plugins.find())


def test_duplicate_id_across_files(folder):
    package(folder, a=source(), b=source())
    with pytest.raises(plugins.PluginError, match="already used by .*a.py"):
        plugins.load(plugins.find())


@pytest.mark.parametrize("answer,expected", [("y", True), ("YES", True), ("", False), ("n", False), (EOFError, False)])
def test_confirm_defaults_to_no(monkeypatch, answer, expected):
    def fake_input(prompt):
        if answer is EOFError:
            raise EOFError
        return answer
    monkeypatch.setattr("builtins.input", fake_input)
    assert plugins.confirm(["custom_checks.py"]) is expected


def test_report_marks_custom_checks(folder, ctx):
    (folder / "custom_checks.py").write_text(source())
    [check] = plugins.load(plugins.find())
    assert "S3 &middot; custom" in render(ctx, "arn", [Result(check, "failed", [Finding("r", "d")], 1)])


@pytest.fixture
def scan(folder, ctx, monkeypatch):
    """Run the whole CLI against moto; returns (exit code, results by check id, context)."""
    monkeypatch.setattr(cli, "is_interactive", lambda: True)
    monkeypatch.setattr(cli, "pick_profile", lambda: None)
    monkeypatch.setattr(cli, "pick_region", lambda session, profile=None: REGION)
    monkeypatch.setattr(cli, "open_in_browser", lambda path: None)
    for name in ("short", "a-long-name", "another-long-name"):
        ctx.client("s3").create_bucket(Bucket=name)

    def run(answer):
        monkeypatch.setattr("builtins.input", lambda prompt: answer)
        captured = {}
        monkeypatch.setattr(cli, "render", lambda ctx, arn, results: captured.update(ctx=ctx, results=results) or "")
        code = cli.main(["--output", "html"])
        return code, {r.check.id: r for r in captured.get("results", [])}, captured.get("ctx")

    return run


POLICY = '[checks.long-names]\nmax_length = 8\nallow = ["a-long-name"]\n'


def test_scan_with_custom_check_and_exception(folder, scan):
    (folder / "custom_checks.py").write_text(source())
    (folder / "hanuman.toml").write_text(POLICY)
    code, results, _ = scan("y")
    result = results["long-names"]
    assert code == 0 and result.check.title == "Bucket names over 8 characters"
    assert [f.resource for f in result.findings] == ["another-long-name"]
    assert [f.resource for f in result.accepted] == ["a-long-name"]


def test_scan_declined_ignores_custom_policy_with_a_warning(folder, scan):
    marker = folder / "ran"
    (folder / "custom_checks.py").write_text(f"open({str(marker)!r}, 'w')\n" + source())
    (folder / "hanuman.toml").write_text(POLICY)
    code, results, run_ctx = scan("")
    assert code == 0 and "long-names" not in results and not marker.exists()
    assert any("[checks.long-names] ignored" in w for w in run_ctx.warnings)


def test_unknown_check_still_fails_without_custom_files(folder, scan, capsys):
    (folder / "hanuman.toml").write_text(POLICY)
    assert scan("")[0] == 2
    assert "unknown check 'long-names'" in capsys.readouterr().err


def test_scan_stops_on_a_broken_file(folder, scan, capsys):
    (folder / "custom_checks.py").write_text("import nope")
    assert scan("y")[0] == 2
    assert "could not be loaded" in capsys.readouterr().err


def test_custom_check_cannot_write(folder, scan):
    text = source().replace('ctx.client("s3").list_buckets()["Buckets"]]', 'ctx.client("s3").create_bucket(Bucket="x")]')
    (folder / "custom_checks.py").write_text(text)
    result = scan("y")[1]["long-names"]
    assert result.status == "error" and "CreateBucket is not a read-only" in result.message


def test_custom_defaults_reach_the_policy(folder):
    (folder / "custom_checks.py").write_text(source())
    checks = plugins.load(plugins.find())
    entry = config.load(custom_checks=checks).checks["long-names"]
    assert entry == {"enabled": True, "severity": "Low", "allow": [], "max_length": 5}
