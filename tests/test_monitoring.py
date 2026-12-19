from conftest import settings_for
from hanuman.checks import monitoring


def make_trail(ctx, name, multi_region):
    ctx.client("s3").create_bucket(Bucket=f"{name}-logs")
    ctx.client("cloudtrail").create_trail(Name=name, S3BucketName=f"{name}-logs", IsMultiRegionTrail=multi_region)
    ctx.client("cloudtrail").start_logging(Name=name)


def test_no_trail(ctx):
    monitoring.probe_trails(ctx)
    assert "No CloudTrail" in monitoring.run_cloudtrail(ctx, settings_for(monitoring.run_cloudtrail))[0][0].detail


def test_single_region_trail(ctx):
    make_trail(ctx, "local", multi_region=False)
    assert "single-region" in monitoring.run_cloudtrail(ctx, settings_for(monitoring.run_cloudtrail))[0][0].detail


def test_multi_region_trail(ctx):
    make_trail(ctx, "global", multi_region=True)
    assert monitoring.run_cloudtrail(ctx, settings_for(monitoring.run_cloudtrail))[0] == []


def test_guardduty(ctx):
    monitoring.probe_guardduty(ctx)
    assert len(monitoring.run_guardduty(ctx, settings_for(monitoring.run_guardduty))[0]) == 1
    ctx.client("guardduty").create_detector(Enable=True)
    assert monitoring.run_guardduty(ctx, settings_for(monitoring.run_guardduty))[0] == []
