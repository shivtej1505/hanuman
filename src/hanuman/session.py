"""AWS profile/region selection and the per-run Context shared by all checks."""

import os
from fnmatch import fnmatchcase

import boto3
from botocore.config import Config

_CLIENT_CONFIG = Config(retries={"mode": "standard", "max_attempts": 5})


class Context:
    """Everything a check needs: a boto3 session, the region, the account id and a per-run cache."""

    def __init__(self, session, region, account_id, profile=None):
        self.session = session
        self.profile = profile
        self.region = region
        self.account_id = account_id
        self.policy = "built-in defaults"
        self.report_settings = {"owner_tags": [], "iac_tags": []}
        self.cache = {}
        self.warnings = []
        self.match = []  # --match glob patterns; empty means every resource is in scope
        self._clients = {}

    def client(self, service, region=None):
        region = region or self.region
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self.session.client(service, region_name=region, config=_CLIENT_CONFIG)
        return self._clients[key]

    def in_scope(self, *names, tags=None):
        """True when no --match filter is set, or a pattern matches one of the names or the Name tag (case ignored)."""
        if not self.match:
            return True
        candidates = [n for n in names if n]
        name_tag = next((t.get("Value") for t in tags or [] if t.get("Key") == "Name"), None)
        if name_tag:
            candidates.append(name_tag)
        return any(fnmatchcase(c.lower(), p.lower()) for c in candidates for p in self.match)

    def warn(self, message):
        self.warnings.append(message)


def choose(prompt, options):
    """Ask the user to pick one option from a numbered list."""
    for i, option in enumerate(options, 1):
        print(f"  {i}) {option}")
    while True:
        answer = input(f"{prompt} [1-{len(options)}]: ").strip()
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return options[int(answer) - 1]
        if answer in options:
            return answer
        print("  Invalid choice, try again.")


def pick_profile():
    """Return the profile name to use, or None for the default credential chain (env vars, instance role)."""
    if os.environ.get("AWS_PROFILE"):
        return os.environ["AWS_PROFILE"]
    profiles = sorted(boto3.Session().available_profiles)
    if not profiles:
        return None
    if len(profiles) == 1:
        return profiles[0]
    print("AWS profiles found:")
    return choose("Pick a profile", profiles)


def pick_region(session):
    """Always ask; the profile's region (if any) is the default, so Enter keeps it."""
    default = session.region_name
    valid = set(session.get_available_regions("ec2"))
    prompt = f"Region to scan [{default}]: " if default else "Region to scan (e.g. us-east-1): "
    while True:
        region = input(prompt).strip() or default
        if region in valid:
            return region
        print(f"  Unknown region '{region or ''}'.")
