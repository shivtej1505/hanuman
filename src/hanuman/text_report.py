"""The default report: what failed, as plain text. Suggested fixes are only in the HTML report."""

import unicodedata

from hanuman import __version__
from hanuman.checks.base import SEVERITIES
from hanuman.report import _plural, age_of, iac_of, owner_of

_ANSI = {"Critical": "1;31", "High": "31", "Medium": "33", "Low": "34", "ok": "32"}
_COUNTS = [  # status -> label in the summary line
    ("failed", "failed"),
    ("passed", "passed"),
    ("error", "error"),
    ("skipped", "skipped"),
    ("no-match", "no match"),
    ("out-of-scope", "not run (--match)"),
    ("disabled", "disabled"),
]


def _clean(text):
    """One line without control or invisible formatting characters: names and tags come from AWS, not from us."""
    return "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in str(text))


def _failed_check(result, ctx, paint):
    check = result.check
    custom = " (custom)" if check.custom else ""
    lines = [
        f"{paint(check.severity.upper(), check.severity)}  {_clean(check.title)} [{check.id}]{custom}: "
        f"{len(result.findings)} of {_plural(result.scanned, _clean(check.unit))}",
    ]
    for f in result.findings:
        owner, iac, age = owner_of(f, ctx), iac_of(f, ctx), age_of(f)[0]
        extras = [x for x in (f"owner: {owner}" if owner else "", iac, f"age: {age}" if age else "") if x]
        lines.append(_clean(f"  - {f.resource}: {f.detail}" + (f" ({'; '.join(extras)})" if extras else "")))
    return lines


def render_text(ctx, results, color=False):
    def paint(text, style):
        return f"\033[{_ANSI[style]}m{text}\033[0m" if color else text

    results = sorted(results, key=lambda r: SEVERITIES.index(r.check.severity))
    failed = [r for r in results if r.status == "failed"]
    not_run = [r for r in results if r.status in ("skipped", "error")]

    lines = [f"hanuman {__version__} | account {ctx.account_id} | {ctx.region} | "
             f"profile {_clean(ctx.profile or '(default credentials)')}"]
    if ctx.policy != "built-in defaults":
        lines.append(f"Policy: {_clean(ctx.policy)}")
    if ctx.match:
        lines.append(f"Filter: {_clean(', '.join(ctx.match))}")
    lines.append("")

    for result in failed:
        lines += [*_failed_check(result, ctx, paint), ""]
    if not failed:
        if any(r.status == "passed" for r in results):
            lines += [paint("No issues found by the checks that ran.", "ok"), ""]
        else:
            lines += ["No check produced a result.", ""]

    counts = [(sum(1 for r in results if r.status == status), label) for status, label in _COUNTS]
    accepted = sum(len(r.accepted) for r in results)
    lines.append("Checks: " + ", ".join(f"{n} {label}" for n, label in counts if n)
                 + (f" ({_plural(accepted, 'finding')} accepted in policy)" if accepted else ""))
    if not_run:
        lines.append("Could not run:")
        lines += [f"  - {_clean(r.check.title)} [{r.check.id}]: {_clean(r.message)}" for r in not_run]
    if ctx.warnings:
        lines.append("Warnings:")
        lines += [f"  - {_clean(w)}" for w in ctx.warnings]
    return "\n".join(lines)
