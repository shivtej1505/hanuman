import sys
import threading
import time

import pytest

from hanuman import cli
from hanuman.checks import ALL_CHECKS
from hanuman.checks.base import Check, Finding
from hanuman.session import Cancelled, Context, WriteBlocked


def make_check(name, run):
    return Check(id=name, title=name, service="T", severity="High", permission="p", fix="", fix_cmd="", unit="thing",
                 probe=lambda ctx: None, run=run)


def test_checks_overlap_and_keep_order(ctx, capsys, monkeypatch):
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)  # progress is only shown in a terminal
    barrier = threading.Barrier(3, timeout=10)  # only passes when all three run at the same time

    def run(delay):
        def inner(ctx, settings):
            barrier.wait()
            time.sleep(delay)
            return [], 1
        return inner

    results = cli.run_checks(ctx, [make_check("a", run(0.1)), make_check("b", run(0)), make_check("c", run(0))])
    assert [r.check.id for r in results] == ["a", "b", "c"] and {r.status for r in results} == {"passed"}
    out = capsys.readouterr().err
    assert out.index("[ 1/3] a ... ok") < out.index("[ 2/3] b ... ok") < out.index("[ 3/3] c ... ok")


def test_cached_fetches_once(ctx):
    calls = []

    def fetch():
        calls.append(1)
        time.sleep(0.05)
        return "value"

    assert ctx.map(lambda _: ctx.cached("k", fetch), range(8)) == ["value"] * 8 and len(calls) == 1


def test_cached_does_not_remember_failures(ctx):
    def fail():
        raise ValueError
    with pytest.raises(ValueError):
        ctx.cached("k", fail)
    assert ctx.cached("k", lambda: 1) == 1


def test_client_is_created_once(ctx):
    assert len({id(c) for c in ctx.map(lambda _: ctx.client("ec2"), range(8))}) == 1


def test_map_keeps_order_and_can_be_nested(ctx):
    assert ctx.map(lambda n: sum(ctx.map(lambda m: m, range(n))), range(20)) == [sum(range(n)) for n in range(20)]


def test_map_stops_when_cancelled(ctx):
    ctx.cancelled.set()
    with pytest.raises(Cancelled):
        ctx.map(lambda x: x, [1])


def test_interrupt_cancels_the_scan(ctx):
    def interrupted(ctx, settings):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        cli.run_checks(ctx, [make_check("a", interrupted)])
    assert ctx.cancelled.is_set()


def test_a_broken_check_does_not_stop_the_others(ctx):
    def boom(ctx, settings):
        return {}["missing"]
    checks = [
        make_check("a", boom),
        make_check("b", lambda ctx, settings: (["not a finding"], 1)),
        make_check("c", lambda ctx, settings: ([Finding("r", "d", tags=["x"])], 1)),
        make_check("d", lambda ctx, settings: ([Finding("r", "d")], 1)),
    ]
    results = cli.run_checks(ctx, checks)
    assert [r.status for r in results] == ["error", "error", "error", "failed"]
    assert "KeyError" in results[0].message and "Finding objects" in results[1].message


def test_writes_are_blocked(ctx):
    safe = Context(ctx.session, ctx.region, ctx.account_id)
    with pytest.raises(WriteBlocked, match="CreateBucket"):
        safe.client("s3").create_bucket(Bucket="b")
    assert safe.client("s3").list_buckets()["Buckets"] == []


def test_builtin_checks_only_read(ctx):
    """Every built-in check works on a read-only context."""
    ctx.client("ec2").run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1)
    ctx.client("s3").create_bucket(Bucket="some-bucket")
    ctx.client("iam").create_user(UserName="u")
    safe = Context(ctx.session, ctx.region, ctx.account_id)
    from conftest import CONFIGURED
    runnable, skipped = cli.probe_checks(safe, CONFIGURED)
    assert skipped == [] and len(runnable) == len(ALL_CHECKS)
    assert [r.message for r in cli.run_checks(safe, runnable) if r.status == "error"] == []


def test_snapshots_are_inspected_in_order(ctx):
    from hanuman.checks import ec2
    client = ctx.client("ec2")
    volume = client.create_volume(Size=1, AvailabilityZone="us-east-1a")["VolumeId"]
    ids = [client.create_snapshot(VolumeId=volume)["SnapshotId"] for _ in range(20)]
    for snap in ids:
        client.modify_snapshot_attribute(SnapshotId=snap, Attribute="createVolumePermission", OperationType="add",
                                         GroupNames=["all"])
    listed = [s["SnapshotId"] for s in client.describe_snapshots(OwnerIds=["self"])["Snapshots"]]
    findings, scanned = ec2.run_public_snapshots(ctx, {})
    assert [f.resource for f in findings] == [s for s in listed if s in ids] and scanned == len(listed)
