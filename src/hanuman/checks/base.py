from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from botocore.exceptions import ClientError

SEVERITIES = ["Critical", "High", "Medium", "Low"]
# Checks with these units are about the whole account or region, so --match does not apply to them.
ACCOUNT_UNITS = {"account", "region"}

_ACCESS_DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedAccess",
    "AuthorizationError",
}


@dataclass
class Finding:
    resource: str
    detail: str
    fix_cmd: str = ""  # command with this resource's real ids filled in; falls back to Check.fix_cmd
    id: str = ""  # stable id matched by `allow` in the policy; defaults to `resource`
    created: datetime | None = None  # when the resource was created (launched, for EC2 instances)
    tags: dict = field(default_factory=dict)  # resource tags, used for the Owner column and IaC marker

    @property
    def key(self):
        return self.id or self.resource


@dataclass
class Check:
    id: str
    title: str  # may use settings as placeholders, e.g. "older than {max_age_days} days"
    service: str
    permission: str  # shown to the user when the check is skipped
    fix: str  # what to do, in plain words
    fix_cmd: str  # example command; {account_id} and {region} are filled in by the report
    unit: str  # what is scanned, singular: "user", "bucket", "account", ...
    probe: Callable  # probe(ctx): one cheap call, raises ClientError when access is denied
    run: Callable  # run(ctx, settings) -> (list[Finding], number of resources scanned)
    # Filled from default.toml (and hanuman.toml) by config.configure():
    severity: str = ""
    enabled: bool = True
    allow: tuple = ()
    settings: dict = field(default_factory=dict)


@dataclass
class Result:
    check: Check
    status: str  # "passed" | "failed" | "skipped" | "error" | "disabled" | "out-of-scope" | "no-match"
    findings: list
    scanned: int = 0
    message: str = ""
    accepted: list = field(default_factory=list)  # findings matched by the policy's allow list


def tag_dict(tag_list):
    """[{"Key": k, "Value": v}, ...] (EC2/RDS/S3 style) -> {k: v}."""
    return {t["Key"]: t.get("Value", "") for t in tag_list or []}


def is_access_denied(err):
    return isinstance(err, ClientError) and err.response.get("Error", {}).get("Code") in _ACCESS_DENIED_CODES


def error_code(err):
    return err.response.get("Error", {}).get("Code", "") if isinstance(err, ClientError) else ""


def parse_time(value):
    """Parse an ISO-8601 timestamp; returns None for values like 'N/A' or 'no_information'."""
    if not value or value in ("N/A", "not_supported", "no_information"):
        return None
    if isinstance(value, datetime):
        return value
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def days_since(dt, now=None):
    now = now or datetime.now(timezone.utc)
    return (now - dt).days
