import re
import tomllib

import pytest

from hanuman import config
from hanuman.checks import ALL_CHECKS


@pytest.fixture
def in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def write(path, text):
    path.write_text(text, encoding="utf-8")
    return path


# ---- default.toml stays in sync with the code (no drift) ----

def test_every_check_has_exactly_one_policy_section():
    defaults = config.load_defaults()
    assert list(defaults) == [c.id for c in ALL_CHECKS]


def test_every_setting_is_used_and_every_used_setting_exists():
    defaults = config.load_defaults()
    for check in ALL_CHECKS:
        entry = defaults[check.id]
        assert set(config.COMMON_KEYS) <= set(entry), check.id
        settings = set(entry) - set(config.COMMON_KEYS)
        source = open(check.run.__code__.co_filename).read()
        used = set(re.findall(r'settings\["(\w+)"\]', source))  # settings read anywhere in the module
        title_used = set(re.findall(r"\{(\w+)\}", check.title))
        for key in settings:
            assert key in used or key in title_used, f"{check.id}: '{key}' in default.toml is never read"
        for key in title_used:
            assert key in settings, f"{check.id}: title uses '{key}' which is not in default.toml"


def test_configure_applies_defaults():
    checks = {c.id: c for c in config.configure(ALL_CHECKS, config.load_defaults())}
    assert checks["iam-old-access-keys"].title == "Access keys older than 90 days"
    assert checks["s3-public-buckets"].severity == "Critical"
    assert checks["ec2-open-db-ports"].settings["ports"][0] == 1433


# ---- user overrides ----

def test_no_file_uses_defaults(in_tmp):
    policy = config.load()
    assert policy.file is None and policy.overrides == {}
    assert policy.checks == config.load_defaults()
    assert policy.report["owner_tags"] == ["owner", "team", "created-by", "createdby"]


def test_overrides_merge_key_by_key(in_tmp):
    write(in_tmp / "hanuman.toml", """
[checks.iam-old-access-keys]
max_age_days = 45

[checks.guardduty-enabled]
enabled = false

[checks.s3-public-buckets]
allow = ["my-site"]
""")
    policy = config.load()
    assert policy.file.name == "hanuman.toml"
    assert policy.checks["iam-old-access-keys"]["max_age_days"] == 45
    assert policy.checks["iam-old-access-keys"]["severity"] == "Medium"  # untouched keys keep defaults
    assert policy.checks["guardduty-enabled"]["enabled"] is False
    assert policy.checks["s3-public-buckets"]["allow"] == ["my-site"]
    assert config.summarize(policy) == "1 disabled, 1 accepted, 1 setting changed"
    checks = {c.id: c for c in config.configure(ALL_CHECKS, policy.checks)}
    assert checks["iam-old-access-keys"].title == "Access keys older than 45 days"


@pytest.mark.parametrize("text,message", [
    ("[checks.not-a-check]\nenabled = false", "unknown check 'not-a-check'"),
    ("[checks.iam-root-mfa]\nmax_age_days = 3", "has no setting 'max_age_days'"),
    ('[checks.iam-root-mfa]\nseverity = "critical"', 'expected one of "Critical"'),
    ('[checks.iam-root-mfa]\nenabled = "no"', "expected true or false"),
    ("[checks.iam-old-access-keys]\nmax_age_days = -5", "positive whole number"),
    ("[checks.ec2-open-db-ports]\nports = [5432, 70000]", "list of port numbers"),
    ('[checks.s3-public-buckets]\nallow = "my-site"', "list of resource ids"),
    ("[settings]\nx = 1", "unknown top-level key"),
    ("[report]\nowner = [\"x\"]", "[report] has no setting 'owner'"),
    ("[report]\nowner_tags = \"owner\"", "list of tag keys"),
    ("[checks.iam-root-mfa\n", "invalid TOML"),
])
def test_invalid_overrides_fail_clearly(in_tmp, text, message):
    write(in_tmp / "hanuman.toml", text)
    with pytest.raises(config.ConfigError, match=re.escape(message)):
        config.load()


def test_explicit_config_path(in_tmp):
    path = write(in_tmp / "prod.toml", "[checks.guardduty-enabled]\nenabled = false\n")
    policy = config.load(str(path))
    assert policy.file == path and policy.checks["guardduty-enabled"]["enabled"] is False
    with pytest.raises(config.ConfigError, match="not found"):
        config.load(str(in_tmp / "missing.toml"))


# ---- --copy-config ----

def test_copy_config_is_all_commented_out(in_tmp):
    path = config.copy_config()
    text = path.read_text(encoding="utf-8")
    assert tomllib.loads(text) == {}  # nothing active, so defaults apply
    assert "# [checks.iam-old-access-keys]" in text and "# max_age_days = 90" in text
    assert config.load().checks == config.load_defaults()
    assert config.load().report == config.load_default_report()


def test_copy_config_uncommented_line_overrides(in_tmp):
    path = config.copy_config()
    text = path.read_text(encoding="utf-8")
    text = text.replace("# [checks.guardduty-enabled]", "[checks.guardduty-enabled]")
    text = text.replace("# [checks.guardduty-enabled]", "[checks.guardduty-enabled]")
    # uncomment only the enabled line of the guardduty section and set it to false
    head, tail = text.split("[checks.guardduty-enabled]", 1)
    tail = tail.replace("# enabled = true", "enabled = false", 1)
    write(path, head + "[checks.guardduty-enabled]" + tail)
    assert config.load().checks["guardduty-enabled"]["enabled"] is False


def test_copy_config_never_overwrites(in_tmp):
    write(in_tmp / "hanuman.toml", "# mine\n")
    with pytest.raises(config.ConfigError, match="already exists"):
        config.copy_config()
    assert (in_tmp / "hanuman.toml").read_text() == "# mine\n"


def test_report_override(in_tmp):
    write(in_tmp / "hanuman.toml", '[report]\nowner_tags = ["squad"]\n')
    policy = config.load()
    assert policy.report["owner_tags"] == ["squad"]
    assert policy.report["iac_tags"] == ["managed-by", "managedby"]
    assert config.summarize(policy) == "1 setting changed"
