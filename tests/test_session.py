import json

import boto3

from hanuman.session import load_last, pick_profile, pick_region, save_last, state_file


def answers(monkeypatch, *values):
    it = iter(values)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(it))


def test_enter_keeps_profile_region(monkeypatch):
    answers(monkeypatch, "")
    assert pick_region(boto3.Session(region_name="us-east-1")) == "us-east-1"


def test_can_change_region(monkeypatch):
    answers(monkeypatch, "eu-west-1")
    assert pick_region(boto3.Session(region_name="us-east-1")) == "eu-west-1"


def test_no_default_retries_until_valid(monkeypatch):
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    answers(monkeypatch, "", "mars-1", "ap-south-1")
    assert pick_region(boto3.Session()) == "ap-south-1"


# ---------------------------------------------------------------- remembered profile and region

def with_profiles(monkeypatch, tmp_path, *names):
    path = tmp_path / "config"
    path.write_text("".join(f"[profile {n}]\nregion = us-east-1\n" for n in names))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(path))


def test_state_file_follows_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    assert state_file() == tmp_path / "hanuman" / "last.json"
    monkeypatch.delenv("XDG_STATE_HOME")
    assert str(state_file()).endswith("/.local/state/hanuman/last.json")


def test_save_and_load_per_profile_region():
    assert load_last() == {}
    save_last("dev", "us-east-1")
    save_last("prod", "eu-west-1")
    save_last(None, "ap-south-1")
    assert load_last() == {"profile": None, "regions": {"dev": "us-east-1", "prod": "eu-west-1", "": "ap-south-1"}}
    assert json.loads(state_file().read_text())["regions"]["prod"] == "eu-west-1"


def test_corrupt_state_is_ignored():
    state_file().parent.mkdir(parents=True)
    state_file().write_text("{not json")
    assert load_last() == {}
    save_last("dev", "us-east-1")  # overwrites the bad file
    assert load_last()["profile"] == "dev"
    state_file().write_text('["a list"]')
    assert load_last() == {}


def test_enter_picks_last_profile(monkeypatch, tmp_path):
    with_profiles(monkeypatch, tmp_path, "alpha", "beta", "gamma")
    save_last("beta", "us-east-1")
    seen = []
    monkeypatch.setattr("builtins.input", lambda prompt="": seen.append(prompt) or "")
    assert pick_profile() == "beta"
    assert seen == ["Pick a profile [2]: "]


def test_typed_number_still_wins(monkeypatch, tmp_path):
    with_profiles(monkeypatch, tmp_path, "alpha", "beta", "gamma")
    save_last("beta", "us-east-1")
    answers(monkeypatch, "3")
    assert pick_profile() == "gamma"


def test_stale_profile_has_no_default(monkeypatch, tmp_path):
    with_profiles(monkeypatch, tmp_path, "alpha", "beta")
    save_last("deleted", "us-east-1")
    seen = []
    replies = iter(["", "1"])
    monkeypatch.setattr("builtins.input", lambda prompt="": seen.append(prompt) or next(replies))
    assert pick_profile() == "alpha"  # Enter alone was rejected
    assert seen[0] == "Pick a profile [1-2]: "


def test_aws_profile_env_ignores_saved(monkeypatch):
    save_last("beta", "us-east-1")
    monkeypatch.setenv("AWS_PROFILE", "from-env")
    assert pick_profile() == "from-env"


def test_enter_picks_last_region_for_this_profile(monkeypatch):
    save_last("dev", "eu-west-1")
    save_last("prod", "ap-south-1")
    answers(monkeypatch, "")
    assert pick_region(boto3.Session(region_name="us-east-1"), "dev") == "eu-west-1"
    answers(monkeypatch, "")
    assert pick_region(boto3.Session(region_name="us-east-1"), "other") == "us-east-1"  # profile's own region


def test_invalid_saved_region_falls_back(monkeypatch):
    save_last("dev", "mars-1")
    answers(monkeypatch, "")
    assert pick_region(boto3.Session(region_name="us-east-1"), "dev") == "us-east-1"
