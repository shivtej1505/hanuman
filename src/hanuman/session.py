"""AWS profile/region selection and the per-run Context shared by all checks."""

import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
from pathlib import Path

import boto3
from botocore.config import Config

WORKERS = 8  # threads for running checks, and for the per-resource calls inside one check
_CLIENT_CONFIG = Config(retries={"mode": "standard", "max_attempts": 10}, max_pool_connections=4 * WORKERS)
_READ_PREFIXES = ("Get", "List", "Describe")
_READ_OPERATIONS = {"GenerateCredentialReport"}  # only builds IAM's credential report


class WriteBlocked(Exception):
    """A check tried to call an AWS operation that is not a read."""


class Cancelled(Exception):
    """The scan was interrupted; stops the per-resource loops."""


def _block_writes(model, **kwargs):
    if not model.name.startswith(_READ_PREFIXES) and model.name not in _READ_OPERATIONS:
        raise WriteBlocked(f"{model.name} is not a read-only AWS call; hanuman blocked it")


class SelectionError(Exception):
    """The profile or region is unknown, or can't be determined without asking."""


class Context:
    """Everything a check needs: a boto3 session, the region, the account id and a per-run cache.

    Checks run in parallel threads and share one Context.
    """

    def __init__(self, session, region, account_id, profile=None, read_only=True):
        self.session = session
        self.profile = profile
        self.region = region
        self.account_id = account_id
        self.policy = "built-in defaults"
        self.report_settings = {"owner_tags": [], "iac_tags": []}
        self.cache = {}
        self.warnings = []
        self.match = []  # --match glob patterns; empty means every resource is in scope
        self.read_only = read_only
        self.cancelled = threading.Event()
        self._clients = {}
        self._lock = threading.Lock()  # creating clients from one boto3 session is not thread-safe
        self._key_locks = {}

    def client(self, service, region=None):
        region = region or self.region
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                client = self.session.client(service, region_name=region, config=_CLIENT_CONFIG)
                if self.read_only:
                    client.meta.events.register("provide-client-params.*.*", _block_writes)
                self._clients[key] = client
            return self._clients[key]

    def cached(self, key, fetch):
        """Value of fetch(), called once per run even when several checks ask for it at the same time."""
        with self._lock:
            key_lock = self._key_locks.setdefault(key, threading.Lock())
        with key_lock:
            if key not in self.cache:
                self.cache[key] = fetch()
            return self.cache[key]

    def map(self, fn, items):
        """[fn(item) for item in items] in parallel, results in the same order. For one-call-per-resource loops."""

        def call(item):
            if self.cancelled.is_set():
                raise Cancelled
            return fn(item)

        pool = ThreadPoolExecutor(WORKERS)
        try:
            return list(pool.map(call, items))
        finally:
            pool.shutdown(cancel_futures=True)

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


def is_interactive():
    """Can we ask questions? Not when run by an agent, in CI or with piped input/output."""
    return all(stream is not None and stream.isatty() for stream in (sys.stdin, sys.stdout))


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


def default_profile():
    """Profile to use when we can't ask: AWS_PROFILE, then the default credential chain, then the only profile."""
    if os.environ.get("AWS_PROFILE"):
        return os.environ["AWS_PROFILE"]
    if os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("AWS_DEFAULT_PROFILE"):
        return None
    profiles = sorted(boto3.Session().available_profiles)
    if len(profiles) > 1:
        raise SelectionError(f"Several AWS profiles found, pass one with --profile: {', '.join(profiles)}")
    return profiles[0] if profiles else None


def check_region(session, region):
    if region not in session.get_available_regions("ec2"):
        raise SelectionError(f"Unknown region '{region}'.")
    return region


def default_region(session):
    """Region to use when we can't ask: from the environment or the profile. Never the last used one, so an
    unattended run can't silently scan the wrong region."""
    region = os.environ.get("AWS_REGION") or session.region_name
    if not region:
        raise SelectionError("No region configured, pass one with --region (e.g. --region us-east-1).")
    return check_region(session, region)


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
