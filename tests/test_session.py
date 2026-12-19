import boto3

from hanuman.session import pick_region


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
