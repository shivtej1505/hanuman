import os

import boto3
import pytest
from moto import mock_aws

from hanuman import config
from hanuman.checks import ALL_CHECKS
from hanuman.session import Context

CONFIGURED = config.configure(ALL_CHECKS, config.load_defaults())


def settings_for(run_fn):
    """Default settings (from default.toml) of the check whose run function is run_fn."""
    return next(c.settings for c in CONFIGURED if c.run is run_fn)

REGION = "us-east-1"
ACCOUNT = "123456789012"  # moto's default account id


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))  # never touch the real last.json
    for key in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")


@pytest.fixture
def ctx():
    with mock_aws():
        yield Context(boto3.Session(region_name=REGION), REGION, ACCOUNT, read_only=False)  # tests create resources with it
