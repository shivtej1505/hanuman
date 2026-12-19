"""CloudTrail and GuardDuty: is the account watching itself?"""

from botocore.exceptions import ClientError

from hanuman.checks.base import Check, Finding


def probe_trails(ctx):
    ctx.client("cloudtrail").describe_trails()


def run_cloudtrail(ctx, settings):
    trail_client = ctx.client("cloudtrail")
    logging = []
    for trail in trail_client.describe_trails(includeShadowTrails=True).get("trailList", []):
        try:
            is_logging = trail_client.get_trail_status(Name=trail["TrailARN"]).get("IsLogging", False)
        except ClientError:
            # Organization trails can't always be queried from member accounts; they are managed centrally.
            is_logging = bool(trail.get("IsOrganizationTrail"))
        if is_logging:
            logging.append(trail)
    if not logging:
        return [Finding(f"region {ctx.region}", "No CloudTrail trail is logging in this region.")], 1
    if not any(t.get("IsMultiRegionTrail") for t in logging):
        names = ", ".join(t["Name"] for t in logging)
        return [Finding(f"region {ctx.region}", f"Trails logging ({names}) are single-region; no multi-region trail.")], 1
    return [], 1


def probe_guardduty(ctx):
    ctx.client("guardduty").list_detectors()


def run_guardduty(ctx, settings):
    gd = ctx.client("guardduty")
    detector_ids = gd.list_detectors().get("DetectorIds", [])
    if not detector_ids:
        return [Finding(f"region {ctx.region}", "GuardDuty is not enabled.")], 1
    if not any(gd.get_detector(DetectorId=d).get("Status") == "ENABLED" for d in detector_ids):
        return [Finding(f"region {ctx.region}", "GuardDuty detector exists but is suspended.")], 1
    return [], 1


CHECKS = [
    Check(
        id="cloudtrail-enabled",
        title="CloudTrail not enabled or not multi-region",
        service="CloudTrail",
        permission="cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus",
        fix="Create a multi-region trail that logs to an S3 bucket (the bucket needs a CloudTrail bucket policy), "
        "then start logging.",
        fix_cmd="aws cloudtrail create-trail --region {region} --name account-trail --s3-bucket-name <log-bucket> "
        "--is-multi-region-trail\naws cloudtrail start-logging --region {region} --name account-trail",
        unit="region",
        probe=probe_trails,
        run=run_cloudtrail,
    ),
    Check(
        id="guardduty-enabled",
        title="GuardDuty not enabled",
        service="GuardDuty",
        permission="guardduty:ListDetectors, guardduty:GetDetector",
        fix="Enable GuardDuty in this region for threat detection.",
        fix_cmd="aws guardduty create-detector --region {region} --enable",
        unit="region",
        probe=probe_guardduty,
        run=run_guardduty,
    ),
]
