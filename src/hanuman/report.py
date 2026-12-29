import re
from datetime import datetime, timezone
from html import escape
from importlib.resources import files
from string import Template

from hanuman import __version__
from hanuman.checks.base import SEVERITIES

REPO_URL = "https://github.com/shivtej1505/hanuman"
IDENTITY_MAX_CHARS = 48

SEVERITY_COLORS = {"Critical": "#d64545", "High": "#ef7d3c", "Medium": "#e0a800", "Low": "#5c7cfa"}
OUTCOME_COLORS = {
    "passed": "#2f9e44",
    "failed": "#d64545",
    "no-match": "#9aa2b4",
    "skipped": "#aab1bf",
    "error": "#e0a800",
}
NOT_IN_FILTER_COLOR = "#c4c9d4"
_SVG = "<svg width='18' height='18' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round' aria-hidden='true'>{}</svg>"
VERDICT_ICONS = {
    "good": _SVG.format("<path d='M5 12.5 10 17 19 7'/>"),
    "warn": _SVG.format("<circle cx='12' cy='12' r='9'/><path d='M12 7.5v5.5'/><path d='M12 16.5v.01'/>"),
    "bad": _SVG.format("<path d='M12 3 2 20h20L12 3z'/><path d='M12 10v4'/><path d='M12 17.5v.01'/>"),
    "none": _SVG.format("<circle cx='11' cy='11' r='7'/><path d='m20 20-4-4'/>"),
}
STATUS_LABELS = {
    "failed": "&#10005; Failed",
    "passed": "&#10003; Passed",
    "skipped": "&ndash; Skipped",
    "error": "! Error",
    "disabled": "&ndash; Disabled",
    "out-of-scope": "&ndash; Not run",
    "no-match": "&ndash; No match",
}


def describe_identity(arn):
    """Turn a caller ARN into a short, readable label. Unknown shapes are returned as-is."""
    if re.fullmatch(r"arn:aws[\w-]*:iam::\d+:root", arn):
        return "root user"
    m = re.fullmatch(r"arn:aws[\w-]*:iam::\d+:user/(?:.*/)?([^/]+)", arn)
    if m:
        return f"{m.group(1)} (IAM user)"
    m = re.fullmatch(r"arn:aws[\w-]*:sts::\d+:assumed-role/([^/]+)/(.+)", arn)
    if m:
        role, session = m.groups()
        sso = re.fullmatch(r"AWSReservedSSO_(.+)_[0-9a-f]+", role)
        label = f"{sso.group(1)} (SSO)" if sso else f"{role} (role)"
        return label if session.startswith("botocore-session-") else f"{session} · {label}"
    m = re.fullmatch(r"arn:aws[\w-]*:sts::\d+:federated-user/(.+)", arn)
    if m:
        return f"{m.group(1)} (federated)"
    return arn


def _truncate(text, limit=IDENTITY_MAX_CHARS):
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _plural(n, unit):
    return f"{n} {unit}{'' if n == 1 else 's'}"


def _anchor(check):
    return f"check-{check.id}"


def _swatch(color):
    return f"<span class='sw' style='background:{color}'></span>"


def _severity(sev):
    return f"<span class='sev'>{_swatch(SEVERITY_COLORS[sev])}{escape(sev)}</span>"


def patterns_label(match):
    return ", ".join(f"'{m}'" for m in match)


def _service(check):
    return escape(check.service) + (" &middot; custom" if check.custom else "")


def _verdict(results, match=()):
    """Return (css class, label, headline) for the health verdict."""
    counts = {sev: sum(len(r.findings) for r in results if r.check.severity == sev) for sev in SEVERITIES}
    ran = sum(1 for r in results if r.status in ("passed", "failed"))
    if match and not ran and any(r.status == "no-match" for r in results):
        return "none", "No match", f"No resources matched {patterns_label(match)}"
    if counts["Critical"] or counts["High"]:
        cls, label, sevs, tail = "bad", "Unhealthy", ["Critical", "High"], ("needs attention", "need attention")
    elif counts["Medium"] or counts["Low"]:
        cls, label, sevs, tail = "warn", "Needs attention", ["Medium", "Low"], ("to review", "to review")
    else:
        return "good", "Healthy", f"No issues found in {_plural(ran, 'check')}"
    parts = [f"{counts[s]} {s.lower()}" for s in sevs if counts[s]]
    total = sum(counts[s] for s in sevs)
    return cls, label, f"{' and '.join(parts)} {'issue' if total == 1 else 'issues'} {tail[0] if total == 1 else tail[1]}"


def _outcome(results, filtered=False, not_in_filter=0):
    by_status = {s: sum(1 for r in results if r.status == s) for s in OUTCOME_COLORS}
    ran = by_status["passed"] + by_status["failed"]
    segments = "".join(
        f"<div style='flex:{n};background:{OUTCOME_COLORS[s]}'></div>" for s, n in by_status.items() if n
    )
    labels = {
        "passed": f"{by_status['passed']} passed",
        "failed": f"{by_status['failed']} failed",
        "no-match": f"{by_status['no-match']} no match",
        "skipped": f"{by_status['skipped']} skipped (missing permissions, so this result may be incomplete)",
        "error": f"{by_status['error']} could not run (errors, so this result may be incomplete)",
    }
    legend = "".join(
        f"<li>{_swatch(OUTCOME_COLORS[s])}{labels[s]}</li>" for s, n in by_status.items() if n or s in ("passed", "failed")
    )
    if not_in_filter:
        legend += f"<li>{_swatch(NOT_IN_FILTER_COLOR)}{_plural(not_in_filter, 'account-level check')} not run (--match)</li>"
    aria = ", ".join(f"{n} {s}" for s, n in by_status.items() if n)
    ran_text = "checks had matching resources" if filtered else "checks ran"
    return (
        f"<div class='ran'>{ran} of {len(results)} {ran_text}</div>"
        f"<div class='bar' role='img' aria-label='{aria}'>{segments}</div>"
        f"<ul class='legend'>{legend}</ul>"
    )


def _counts_cell(result):
    if result.status in ("skipped", "error", "disabled", "out-of-scope"):
        return "<span class='muted'>&ndash;</span>"
    if result.status == "no-match":
        return "<span class='muted'>0 matched</span>"
    flagged = len(result.findings)
    flagged_html = f"<a href='#{_anchor(result.check)}'>{flagged}</a>" if flagged else "0"
    accepted = f"<div class='msg'>{len(result.accepted)} accepted</div>" if result.accepted else ""
    return f"{flagged_html} / {escape(_plural(result.scanned, result.check.unit))}{accepted}"


# Rows hidden behind the "Show N more" checkbox: checks that did not look at anything.
QUIET_STATUSES = {"no-match": "no match", "out-of-scope": "not run", "disabled": "disabled"}


def _checks_toggle(results):
    """CSS-only checkbox (see template) that shows the quiet rows; empty when there are none."""
    counts = {s: sum(1 for r in results if r.status == s) for s in QUIET_STATUSES}
    total = sum(counts.values())
    if not total:
        return ""
    parts = ", ".join(f"{n} {QUIET_STATUSES[s]}" for s, n in counts.items() if n)
    checked = " checked" if total == len(results) else ""  # nothing else to show: don't start with an empty table
    return f"<label class='toggle'><input type='checkbox' id='show-quiet'{checked}> Show {total} more ({parts})</label>"


def _checks_table(results):
    rows = []
    for r in results:
        check = r.check
        reason = f"<div class='msg'>{escape(r.message)}</div>" if r.message else ""
        quiet = " class='quiet'" if r.status in QUIET_STATUSES else ""
        rows.append(
            f"<tr{quiet}><td>{_severity(check.severity)}</td>"
            f"<td>{escape(check.title)}{reason}</td>"
            f"<td class='muted'>{_service(check)}</td>"
            f"<td class='status st-{r.status}'>{STATUS_LABELS[r.status]}</td>"
            f"<td class='num'>{_counts_cell(r)}</td></tr>"
        )
    return (
        "<table class='checks'><thead><tr><th>Severity</th><th>Check</th><th>Service</th><th>Status</th>"
        f"<th class='num'>Flagged / Scanned</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def fix_commands(result, ctx):
    """Commands for every finding (real ids where the check knows them), without duplicates."""
    generic = result.check.fix_cmd.format(account_id=ctx.account_id, region=ctx.region) if result.check.fix_cmd else ""
    commands = [f.fix_cmd or generic for f in result.findings]
    return list(dict.fromkeys(c for c in commands if c))


def _copy_button(target_id, label="Copy"):
    return f"<button type='button' class='copy' data-copy='{target_id}'>{label}</button>"


CFN_STACK_TAG = "aws:cloudformation:stack-name"


def owner_of(finding, ctx):
    """Value of the first owner tag (from the policy's owner_tags) the resource has, matched in any case."""
    tags = {k.lower(): v for k, v in finding.tags.items() if v}
    return next((tags[key.lower()] for key in ctx.report_settings["owner_tags"] if key.lower() in tags), "")


def iac_of(finding, ctx):
    """How the resource is managed in code, if its tags say so."""
    if finding.tags.get(CFN_STACK_TAG):
        return f"CloudFormation stack {finding.tags[CFN_STACK_TAG]}"
    tags = {k.lower(): v for k, v in finding.tags.items() if v}
    value = next((tags[key.lower()] for key in ctx.report_settings["iac_tags"] if key.lower() in tags), "")
    return f"managed by {value}" if value else ""


YEAR_DAYS, MONTH_DAYS = 365, 30
YEAR_SLACK, MONTH_SLACK = 5, 2  # within this many days of a whole year / month, show the round value


def humanize_days(days):
    """Approximate age: '27 d', '1 m' (28-32 days), '11 m 4 d', '1 y' (360-370 days), '6 y 1 m 6 d'."""
    if days < 1:
        return "today"
    years = round(days / YEAR_DAYS)
    if years and abs(days - years * YEAR_DAYS) <= YEAR_SLACK:
        return f"{years} y"
    years, rest = divmod(days, YEAR_DAYS)
    months = round(rest / MONTH_DAYS)
    if months and months < 12 and abs(rest - months * MONTH_DAYS) <= MONTH_SLACK:
        months, rest = months, 0
    else:
        months, rest = divmod(rest, MONTH_DAYS)
    return " ".join(f"{n} {unit}" for n, unit in ((years, "y"), (months, "m"), (rest, "d")) if n)


def age_of(finding, now=None):
    """('412 days', '2025-11-02') or ('', '') when the creation date is unknown."""
    if not finding.created:
        return "", ""
    created = finding.created if finding.created.tzinfo else finding.created.replace(tzinfo=timezone.utc)
    days = max(0, ((now or datetime.now(timezone.utc)) - created).days)
    return humanize_days(days), f"{created:%Y-%m-%d}"


def _finding_row(f, ctx, accepted=False):
    iac = iac_of(f, ctx)
    iac_html = f"<div class='msg'>{escape(iac)}</div>" if iac else ""
    age, date = age_of(f)
    age_html = f"<span title='Created {date}'>{age}</span>" if age else "<span class='muted'>&ndash;</span>"
    owner = escape(owner_of(f, ctx)) or "<span class='muted'>&ndash;</span>"
    detail = ("Accepted in policy &middot; " if accepted else "") + escape(f.detail)
    row_class = " class='accepted'" if accepted else ""
    return (
        f"<tr{row_class}><td class='res'>{escape(f.resource)}{iac_html}</td>"
        f"<td>{detail}</td><td>{owner}</td><td class='num'>{age_html}</td></tr>"
    )


def agent_prompt(result, ctx):
    """Prompt for a coding agent: fix in infrastructure-as-code first, CLI only as a confirmed fallback."""
    check = result.check
    lines = [
        f"A read-only AWS security scan (hanuman) found {len(result.findings)} issue(s) for the check "
        f'"{check.title}" (severity {check.severity}) in AWS account {ctx.account_id}, region {ctx.region}.',
        "",
        f"Why it matters / recommended fix: {check.fix}",
        "",
        "Affected resources:",
    ]
    for f in result.findings:
        extras = [x for x in (f"owner: {owner_of(f, ctx)}" if owner_of(f, ctx) else "", iac_of(f, ctx),
                              f"created {age_of(f)[1]}" if f.created else "") if x]
        lines.append(f"- {f.resource}: {f.detail}" + (f" ({'; '.join(extras)})" if extras else ""))
    lines += [
        "",
        "What to do:",
        "1. Find where each resource is defined in this repository (Terraform, CDK, CloudFormation, Pulumi or "
        "similar) and fix it there, so the next deploy does not undo the change.",
        "2. For resources not defined in code, propose the matching AWS CLI command below, explain its impact "
        "(what could break), and ask me before running it.",
        "3. Never run commands that change AWS resources without my explicit confirmation.",
        "4. Summarize what you changed and anything you could not fix.",
    ]
    commands = fix_commands(result, ctx)
    if commands:
        lines += ["", "Reference CLI commands (fallback only):", "```sh", *commands, "```"]
    return "\n".join(lines)


def _finding_card(result, ctx):
    check = result.check
    rows = "".join(_finding_row(f, ctx) for f in result.findings)
    rows += "".join(_finding_row(f, ctx, accepted=True) for f in result.accepted)
    cmd = "\n\n".join(fix_commands(result, ctx))
    cmd_id = f"cmd-{check.id}"
    cmd_html = (
        f"<div class='cmd'>{_copy_button(cmd_id)}<pre><code id='{cmd_id}'>{escape(cmd)}</code></pre></div>" if cmd else ""
    )
    prompt_id = f"prompt-{check.id}"
    prompt_html = (
        f"<textarea id='{prompt_id}' hidden readonly>{escape(agent_prompt(result, ctx))}</textarea>"
        f"{_copy_button(prompt_id, 'Copy fix prompt')}"
    )
    return f"""
<article class="card" id="{_anchor(check)}">
  <header>
    {_severity(check.severity)}
    <h3>{escape(check.title)}</h3>
    <span class="meta">{_service(check)} &middot; {len(result.findings)} of {escape(_plural(result.scanned, check.unit))}</span>
    {prompt_html}
  </header>
  <table><thead><tr><th>Resource</th><th>Issue</th><th>Owner</th><th class='num'>Age</th></tr></thead><tbody>{rows}</tbody></table>
  <div class="fix"><h4>Suggested fix</h4><p>{escape(check.fix)}</p>{cmd_html}</div>
</article>"""


MD_MAX_RESOURCES = 20


def to_markdown(ctx, identity_arn, results, verdict_label, headline):
    """Short summary for pasting into an issue, PR or chat."""
    failed = [r for r in results if r.status == "failed"]
    not_run = [r for r in results if r.status in ("skipped", "error")]
    results = [r for r in results if r.status not in ("disabled", "out-of-scope")]
    ran = sum(1 for r in results if r.status in ("passed", "failed"))
    lines = [
        f"## AWS health report: {verdict_label}",
        "",
        f"Account `{ctx.account_id}` · Region `{ctx.region}` · {datetime.now(timezone.utc):%Y-%m-%d}",
        "",
        *([f"Filter: {', '.join(f'`{m}`' for m in ctx.match)} (account-level checks not run)", ""] if ctx.match else []),
        f"**{headline}.** {ran} of {len(results)} checks ran, {len(failed)} failed.",
    ]
    if failed:
        lines += ["", "| Severity | Check | Flagged |", "|---|---|---|"]
        lines += [
            f"| {r.check.severity} | {r.check.title} | {len(r.findings)} of {_plural(r.scanned, r.check.unit)} |"
            for r in failed
        ]
        for r in failed:
            lines += ["", f"### {r.check.severity}: {r.check.title}", ""]
            lines += [
                f"- `{f.resource}`" + (f" (owner: {owner_of(f, ctx)})" if owner_of(f, ctx) else "") + f": {f.detail}"
                for f in r.findings[:MD_MAX_RESOURCES]
            ]
            if len(r.findings) > MD_MAX_RESOURCES:
                lines.append(f"- ... and {len(r.findings) - MD_MAX_RESOURCES} more")
            lines += ["", f"Fix: {r.check.fix}"]
    if not_run:
        lines += ["", "Not run: " + "; ".join(f"{r.check.title} ({r.message})" for r in not_run)]
    lines += ["", f"_Generated by [hanuman]({REPO_URL})_"]
    return "\n".join(lines)


def render(ctx, identity_arn, results):
    order = {sev: i for i, sev in enumerate(SEVERITIES)}
    # Fixed order: by severity, then the order checks are defined in (sorted() is stable).
    results = sorted(results, key=lambda r: order[r.check.severity])
    failed = [r for r in results if r.status == "failed"]
    # Disabled and out-of-filter checks only appear in the table.
    active = [r for r in results if r.status not in ("disabled", "out-of-scope")]
    not_in_filter = sum(1 for r in results if r.status == "out-of-scope")

    tiles = "".join(
        f"<div class='tile panel'><div class='lbl'>{_swatch(SEVERITY_COLORS[sev])}{sev}</div>"
        f"<div class='n'>{sum(len(r.findings) for r in failed if r.check.severity == sev)}</div></div>"
        for sev in SEVERITIES
    )
    verdict_cls, verdict_label, headline = _verdict(results, ctx.match)
    if verdict_cls == "none":
        no_findings = f"<p class='muted'>Nothing to show: no resources matched {escape(patterns_label(ctx.match))}.</p>"
    else:
        no_findings = "<p class='ok-all'>No issues found by the checks that ran.</p>"
    filter_row = f"<dt>Filter</dt><dd>{escape(', '.join(ctx.match))}</dd>" if ctx.match else ""
    warnings = "".join(f"<li>{escape(w)}</li>" for w in ctx.warnings)

    template = Template(files("hanuman").joinpath("template.html").read_text(encoding="utf-8"))
    return template.substitute(
        account=escape(ctx.account_id),
        region=escape(ctx.region),
        profile=escape(ctx.profile or "(default credentials)"),
        identity_full=escape(identity_arn, quote=True),
        identity=escape(_truncate(describe_identity(identity_arn))),
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        version=__version__,
        repo_url=escape(REPO_URL),
        verdict_cls=verdict_cls,
        verdict_label=verdict_label,
        verdict_icon=VERDICT_ICONS[verdict_cls],
        headline=escape(headline),
        outcome=_outcome(active, bool(ctx.match), not_in_filter),
        filter_row=filter_row,
        policy=escape(ctx.policy),
        tiles=tiles,
        checks_table=_checks_table(results),
        checks_toggle=_checks_toggle(results),
        markdown=escape(to_markdown(ctx, identity_arn, results, verdict_label, headline)),
        copy_markdown=_copy_button("markdown", "Copy as Markdown"),
        findings="".join(_finding_card(r, ctx) for r in failed)
        or no_findings,
        warnings=f"<h2>Warnings</h2><ul class='plain'>{warnings}</ul>" if warnings else "",
    )
