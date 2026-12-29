"""Policy: built-in default.toml, optionally overridden key by key by ./hanuman.toml (or --config)."""

import tomllib
from dataclasses import dataclass, field, replace
from importlib.resources import files
from pathlib import Path

from hanuman.checks.base import SEVERITIES

USER_FILE = "hanuman.toml"
COMMON_KEYS = ("enabled", "severity", "allow")

COPY_HEADER = """\
# hanuman.toml: overrides for scans run from this folder.
#
# Everything below is commented out, so hanuman's built-in defaults apply.
# To change something, uncomment the [checks.<id>] line and the setting, then edit the value.
# Only uncommented lines override the defaults; new checks in future versions are picked up automatically.
# Delete this file to go back to the defaults.

"""


class ConfigError(Exception):
    pass


@dataclass
class Policy:
    checks: dict  # check id -> {enabled, severity, allow, settings...}
    report: dict  # owner_tags, iac_tags
    file: Path | None = None  # override file used, if any
    overrides: dict = field(default_factory=dict)  # what the override file sets: {"checks": {...}, "report": {...}}
    warnings: list = field(default_factory=list)


def default_text():
    return files("hanuman").joinpath("default.toml").read_text(encoding="utf-8")


def load_defaults():
    return tomllib.loads(default_text())["checks"]


def load_default_report():
    return tomllib.loads(default_text())["report"]


def _validate(where, key, value, default):
    if key == "severity":
        ok, expected = value in SEVERITIES, "one of " + ", ".join(f'"{s}"' for s in SEVERITIES)
    elif key == "allow":
        ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
        expected = 'a list of resource ids, e.g. ["my-bucket"]'
    elif key in ("owner_tags", "iac_tags"):
        ok = isinstance(value, list) and all(isinstance(v, str) and v for v in value)
        expected = 'a list of tag keys, e.g. ["owner", "team"]'
    elif key == "ports":
        ok = isinstance(value, list) and all(isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 65535 for v in value)
        expected = "a list of port numbers, e.g. [22, 3389]"
    elif isinstance(default, bool):
        ok, expected = isinstance(value, bool), "true or false"
    elif isinstance(default, int):
        ok = isinstance(value, int) and not isinstance(value, bool) and value > 0
        expected = "a positive whole number"
    else:
        ok, expected = isinstance(value, type(default)), type(default).__name__
    if not ok:
        raise ConfigError(f"{where} {key}: expected {expected}, got {value!r}")


def custom_defaults(check):
    """Policy entry of a custom check: the check object carries what default.toml has for the built-in ones."""
    return {"enabled": check.enabled, "severity": check.severity, "allow": list(check.allow), **check.settings}


def check_entry(where, entry):
    """Validate a custom check's own defaults with the same rules as hanuman.toml."""
    for key, value in entry.items():
        _validate(where, key, value, True if key == "enabled" else value)


def load(path=None, custom_checks=(), ignore_unknown=False):
    """Built-in defaults, overridden key by key by ./hanuman.toml or the file at `path`.

    ignore_unknown: warn about unknown check ids instead of failing (custom checks exist but were not loaded).
    """
    defaults = load_defaults() | {c.id: custom_defaults(c) for c in custom_checks}
    report = load_default_report()
    if path:
        file = Path(path)
        if not file.is_file():
            raise ConfigError(f"Config file not found: {path}")
    else:
        file = Path(USER_FILE)
        if not file.is_file():
            return Policy(defaults, report)
    try:
        user = tomllib.loads(file.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as err:
        raise ConfigError(f"{file}: invalid TOML ({err})") from None

    extra = set(user) - {"checks", "report"}
    if extra:
        raise ConfigError(
            f"{file}: unknown top-level key(s): {', '.join(sorted(extra))}. Only [report] and [checks.<id>] are allowed."
        )
    report_overrides = user.get("report", {})
    if not isinstance(report_overrides, dict):
        raise ConfigError(f"{file}: report must be a section, e.g. [report]")
    report = dict(report)
    for key, value in report_overrides.items():
        if key not in report:
            raise ConfigError(f"{file}: [report] has no setting '{key}' (valid: {', '.join(report)})")
        _validate(f"{file}: [report]", key, value, report[key])
        report[key] = value

    overrides = user.get("checks", {})
    warnings = []
    if ignore_unknown and isinstance(overrides, dict):
        unknown = [check_id for check_id in overrides if check_id not in defaults]
        overrides = {check_id: values for check_id, values in overrides.items() if check_id in defaults}
        warnings = [f"{file}: [checks.{check_id}] ignored, because custom checks were not loaded." for check_id in unknown]
    merged = {check_id: dict(values) for check_id, values in defaults.items()}
    for check_id, values in overrides.items():
        if check_id not in defaults:
            raise ConfigError(f"{file}: unknown check '{check_id}'. Run `hanuman --copy-config` in an empty folder to see all ids.")
        if not isinstance(values, dict):
            raise ConfigError(f"{file}: checks.{check_id} must be a section, e.g. [checks.{check_id}]")
        for key, value in values.items():
            if key not in defaults[check_id]:
                valid = ", ".join(defaults[check_id])
                raise ConfigError(f"{file}: [checks.{check_id}] has no setting '{key}' (valid: {valid})")
            _validate(f"{file}: [checks.{check_id}]", key, value, defaults[check_id][key])
            merged[check_id][key] = value
    return Policy(merged, report, file, {"checks": overrides, "report": report_overrides}, warnings)


def summarize(policy):
    """One line describing what an override file changes, e.g. '1 disabled, 2 accepted, 1 setting changed'."""
    overrides = policy.overrides.get("checks", {})
    disabled = sum(1 for v in overrides.values() if v.get("enabled") is False)
    accepted = sum(len(v.get("allow", [])) for v in overrides.values())
    changed = sum(1 for v in overrides.values() for k in v if k not in ("enabled", "allow"))
    changed += len(policy.overrides.get("report", {}))
    parts = [f"{disabled} disabled"] * bool(disabled) + [f"{accepted} accepted"] * bool(accepted)
    parts += [f"{changed} setting{'s' * (changed != 1)} changed"] * bool(changed)
    return ", ".join(parts) or "no changes"


def configure(checks, config):
    """Apply the policy to check definitions: severity, enabled, allow list, settings and title placeholders."""
    configured = []
    for check in checks:
        entry = config[check.id]
        settings = {k: v for k, v in entry.items() if k not in COMMON_KEYS}
        configured.append(
            replace(
                check,
                title=check.title.format(**settings),
                severity=entry["severity"],
                enabled=entry["enabled"],
                allow=tuple(entry["allow"]),
                settings=settings,
            )
        )
    return configured


def commented_copy():
    """default.toml with every setting commented out, for the user to uncomment and edit."""
    lines = []
    for line in default_text().splitlines():
        lines.append(f"# {line}" if line.strip() and not line.lstrip().startswith("#") else line)
    return COPY_HEADER + "\n".join(lines) + "\n"


def copy_config(dest=USER_FILE):
    path = Path(dest)
    if path.exists():
        raise ConfigError(f"{path} already exists; not overwriting it.")
    path.write_text(commented_copy(), encoding="utf-8")
    return path.resolve()
