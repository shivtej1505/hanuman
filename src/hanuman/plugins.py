"""Custom checks: ./custom_checks.py, or every .py file in ./custom_checks/, loaded only after the user agrees."""

import importlib
import importlib.util
import re
import sys
import types
from dataclasses import replace
from pathlib import Path

from hanuman import config
from hanuman.checks import ALL_CHECKS
from hanuman.checks.base import SEVERITIES, Check

NAME = "custom_checks"


class PluginError(Exception):
    pass


def find(folder="."):
    """Files with custom checks in `folder`. Files starting with "_" are helpers: importable, not picked up."""
    single, package = Path(folder) / f"{NAME}.py", Path(folder) / NAME
    files = sorted(p for p in package.glob("*.py") if not p.name.startswith("_")) if package.is_dir() else []
    if single.is_file() and files:
        raise PluginError(f"Found both {NAME}.py and {NAME}/. Keep only one of them.")
    return [single] if single.is_file() else files


def confirm(files):
    """Custom checks are code that runs with the user's AWS credentials, so always ask first."""
    print("Custom checks found in this folder:")
    for file in files:
        print(f"  - {file}")
    try:
        answer = input("They are Python code and will run with your AWS credentials. Load them? [y/N]: ")
    except EOFError:  # not interactive
        print()
        return False
    return answer.strip().lower() in ("y", "yes")


def _import(file):
    if file.name == f"{NAME}.py":
        name, path, search = NAME, file, None
    else:
        name, path, search = f"{NAME}.{file.stem}", file, None
        if NAME not in sys.modules:
            # Register the package by hand instead of putting the current folder on sys.path, where a stray
            # json.py would replace the standard library's.
            init = file.parent / "__init__.py"
            if init.is_file():
                _execute(NAME, init, [str(file.parent)])
            else:
                package = types.ModuleType(NAME)
                package.__path__ = [str(file.parent)]
                sys.modules[NAME] = package
    return sys.modules.get(name) or _execute(name, path, search)


def _execute(name, path, search):
    spec = importlib.util.spec_from_file_location(name, path, submodule_search_locations=search)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _validate(where, check):
    if not isinstance(check, Check):
        raise PluginError(f"{where}: CHECKS must contain hanuman.checks.base.Check objects, got {type(check).__name__}")
    where = f"{where}: check {check.id!r}"
    if not isinstance(check.id, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", check.id):
        raise PluginError(f"{where}: id may only contain letters, digits, - and _")
    for name in ("title", "service", "permission", "fix", "fix_cmd", "unit"):
        if not isinstance(getattr(check, name), str):
            raise PluginError(f"{where}: {name} must be a string")
    if check.severity not in SEVERITIES:
        raise PluginError(f"{where}: severity must be one of {', '.join(SEVERITIES)}, got {check.severity!r}")
    if not callable(check.probe) or not callable(check.run):
        raise PluginError(f"{where}: probe and run must be functions")
    if not isinstance(check.settings, dict) or set(check.settings) & set(config.COMMON_KEYS):
        raise PluginError(f"{where}: settings must be a dict without the keys {', '.join(config.COMMON_KEYS)}")
    try:
        config.check_entry(where, config.custom_defaults(check))
    except (config.ConfigError, TypeError) as err:
        raise PluginError(str(err)) from None
    for name, values in (("title", check.settings), ("fix_cmd", {"account_id": "", "region": ""})):
        try:
            getattr(check, name).format(**values)
        except (KeyError, IndexError, ValueError, AttributeError) as err:
            raise PluginError(
                f"{where}: {name} has an unknown placeholder ({err!r}); write literal braces as {{{{ and }}}}"
            ) from None


def load(files):
    """Import the files and return their checks, marked as custom. Any problem raises PluginError."""
    for name in [m for m in sys.modules if m == NAME or m.startswith(f"{NAME}.")]:
        del sys.modules[name]
    importlib.invalidate_caches()
    seen = {check.id: "a built-in check" for check in ALL_CHECKS}
    loaded = []
    for file in files:
        try:
            module = _import(file)
        except (Exception, SystemExit) as err:
            raise PluginError(f"{file}: could not be loaded: {type(err).__name__}: {err}") from err
        checks = getattr(module, "CHECKS", None)
        if not isinstance(checks, (list, tuple)):
            raise PluginError(f"{file}: must define a CHECKS list")
        for check in checks:
            _validate(file, check)
            if check.id in seen:
                raise PluginError(f"{file}: check id {check.id!r} is already used by {seen[check.id]}")
            seen[check.id] = str(file)
            loaded.append(replace(check, custom=True))
    return loaded
