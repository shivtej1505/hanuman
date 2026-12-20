"""AWS profile/region selection and the per-run Context shared by all checks."""

import json
import os
from fnmatch import fnmatchcase
from pathlib import Path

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


def state_file():
    """Last used profile and regions: $XDG_STATE_HOME/hanuman/last.json (default ~/.local/state/hanuman/last.json)."""
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return Path(base) / "hanuman" / "last.json"


def load_last():
    """{"profile": ..., "regions": {profile: region}}; {} when missing or unreadable."""
    try:
        data = json.loads(state_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    regions = data.get("regions")
    return {"profile": data.get("profile"), "regions": regions if isinstance(regions, dict) else {}}


def save_last(profile, region):
    """Best effort: remember this run's profile and its region; never fails the run."""
    regions = load_last().get("regions", {})
    regions[profile or ""] = region
    try:
        path = state_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"profile": profile, "regions": regions}, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def choose(prompt, options, default=None):
    """Ask the user to pick one option from a numbered list; Enter picks `default` if it is one of them."""
    for i, option in enumerate(options, 1):
        print(f"  {i}) {option}")
    has_default = default in options
    hint = str(options.index(default) + 1) if has_default else f"1-{len(options)}"
    while True:
        answer = input(f"{prompt} [{hint}]: ").strip()
        if not answer and has_default:
            return default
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
    return choose("Pick a profile", profiles, default=load_last().get("profile"))


def pick_region(session, profile=None):
    """Always ask. Default: the last region used with this profile, else the profile's region; Enter keeps it."""
    valid = set(session.get_available_regions("ec2"))
    last = load_last().get("regions", {}).get(profile or "")
    default = last if last in valid else session.region_name
    prompt = f"Region to scan [{default}]: " if default else "Region to scan (e.g. us-east-1): "
    while True:
        region = input(prompt).strip() or default
        if region in valid:
            return region
        print(f"  Unknown region '{region or ''}'.")
