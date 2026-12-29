import argparse
import os
import sys
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from hanuman import __version__, config, plugins
from hanuman.checks import ALL_CHECKS
from hanuman.checks.base import ACCOUNT_UNITS, SEVERITIES, Result, check_output, error_code, is_access_denied
from hanuman.report import render
from hanuman.session import (
    WORKERS,
    Context,
    SelectionError,
    check_region,
    default_profile,
    default_region,
    is_interactive,
    pick_profile,
    pick_region,
    save_last,
)
from hanuman.text_report import render_text


def progress(message="", end="\n"):
    """Status messages for a person watching; stdout is only for the report."""
    if sys.stderr.isatty():
        print(message, end=end, file=sys.stderr, flush=True)


def probe_checks(ctx, checks):
    """Split checks into runnable ones and skipped results (missing permission or other probe error)."""

    def probe(check):
        """None when the check can run, else its skipped/error result."""
        try:
            check.probe(ctx)
        except ClientError as err:
            if is_access_denied(err):
                return Result(check, "skipped", [], message=f"missing permission: {check.permission}")
            return Result(check, "error", [], message=f"{error_code(err)}: {err}")
        except BotoCoreError as err:
            return Result(check, "error", [], message=str(err))
        except Exception as err:
            return Result(check, "error", [], message=f"{type(err).__name__}: {err}")

    outcomes = ctx.map(probe, checks)
    return [c for c, r in zip(checks, outcomes) if r is None], [r for r in outcomes if r]


def run_check(ctx, check):
    try:
        found, scanned = check_output(check.run(ctx, check.settings))
    except (ClientError, BotoCoreError) as err:
        return Result(check, "error", [], message=str(err))
    except Exception as err:  # a bug in one check must not lose the results of the others
        return Result(check, "error", [], message=f"{type(err).__name__}: {err}")
    findings = [f for f in found if f.key not in check.allow]
    accepted = [f for f in found if f.key in check.allow]
    if ctx.match and not scanned:
        return Result(check, "no-match", [], 0)
    return Result(check, "failed" if findings else "passed", findings, scanned, accepted=accepted)


def _outcome_text(result):
    if result.status in ("error", "no-match"):
        return result.status.replace("-", " ")
    note = f" ({len(result.accepted)} accepted)" if result.accepted else ""
    return (f"{len(result.findings)} finding(s)" if result.findings else "ok") + note


def run_checks(ctx, checks):
    """Run the checks in parallel; show progress and return their results in the order given."""
    results = []
    pool = ThreadPoolExecutor(WORKERS)
    try:
        futures = [pool.submit(run_check, ctx, check) for check in checks]
        for i, (check, future) in enumerate(zip(checks, futures), 1):
            progress(f"  [{i:>2}/{len(checks)}] {check.title} ... ", end="")
            results.append(future.result())
            progress(_outcome_text(results[-1]))
    except BaseException:  # Ctrl-C: stop the per-resource loops too, instead of waiting for them
        ctx.cancelled.set()
        raise
    finally:
        pool.shutdown(cancel_futures=True)
    ctx.warnings.sort()  # threads add them in any order
    return results


def open_in_browser(path):
    """Best effort: only when a desktop session is likely, and never fail the run."""
    has_desktop = (sys.platform == "darwin" and not os.environ.get("SSH_CONNECTION")) or (
        sys.platform.startswith("linux") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    )
    if not has_desktop:
        return
    try:
        webbrowser.open(path.as_uri())
    except Exception:
        pass


def use_color():
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def write_html(ctx, identity_arn, results):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = Path(f"hanuman-report-{ctx.account_id}-{ctx.region}-{stamp}.html").resolve()
    path.write_text(render(ctx, identity_arn, results), encoding="utf-8")

    findings = [(r.check.severity, f) for r in results for f in r.findings]
    counts = ", ".join(f"{sum(1 for s, _ in findings if s == sev)} {sev.lower()}" for sev in SEVERITIES)
    print(f"{len(findings)} finding(s): {counts}")
    print(f"Report: {path.as_uri()}")
    open_in_browser(path)


def scan(config_path=None, match=None, output="text", profile=None, region=None):
    interactive = is_interactive()
    try:
        custom_files = plugins.find()
        load_custom = bool(custom_files) and interactive and plugins.confirm(custom_files)
        custom_checks = plugins.load(custom_files) if load_custom else []
    except plugins.PluginError as err:
        print(f"Custom checks error: {err}", file=sys.stderr)
        return 2
    try:
        policy = config.load(config_path, custom_checks, ignore_unknown=bool(custom_files) and not load_custom)
    except config.ConfigError as err:
        print(f"Policy error: {err}", file=sys.stderr)
        return 2
    checks = config.configure(ALL_CHECKS + custom_checks, policy.checks)
    enabled = [c for c in checks if c.enabled]
    disabled = [Result(c, "disabled", [], message="disabled in policy") for c in checks if not c.enabled]
    out_of_scope = []
    if match:
        out_of_scope = [
            Result(c, "out-of-scope", [], message="account-level; --match skips these") for c in enabled if c.unit in ACCOUNT_UNITS
        ]
        enabled = [c for c in enabled if c.unit not in ACCOUNT_UNITS]
        if not enabled:
            print("--match needs at least one resource-level check enabled in the policy.", file=sys.stderr)
            return 2
    policy_label = f"{policy.file} ({config.summarize(policy)})" if policy.file else "built-in defaults"

    try:
        profile = profile or (pick_profile() if interactive else default_profile())
        session = boto3.Session(profile_name=profile)
        if region:
            check_region(session, region)
        else:
            region = pick_region(session, profile) if interactive else default_region(session)
    except SelectionError as err:
        print(err, file=sys.stderr)
        return 2
    try:
        identity = session.client("sts", region_name=region).get_caller_identity()
    except (ClientError, BotoCoreError) as err:
        print(f"\nCould not authenticate with profile '{profile or 'default'}': {err}", file=sys.stderr)
        print("If this is an SSO profile, run: aws sso login --profile <profile>", file=sys.stderr)
        return 1
    if interactive:  # an unattended run must not change the defaults offered to a person
        save_last(profile, region)  # only after authentication works, so a bad choice isn't remembered

    ctx = Context(session, region, identity["Account"], profile)
    ctx.policy = policy_label
    ctx.report_settings = policy.report
    ctx.match = match or []
    progress(f"\nProfile:  {profile or '(default credentials)'}")
    progress(f"Account:  {ctx.account_id}")
    progress(f"Identity: {identity['Arn']}")
    progress(f"Region:   {region}")
    progress(f"Policy:   {policy_label}")
    if custom_checks:
        progress(f"Custom:   {len(custom_checks)} check(s) from {', '.join(str(f) for f in custom_files)}")
    if custom_files and not interactive:
        ctx.warn("Custom checks were not loaded: hanuman asks before loading them, which needs a terminal.")
    for warning in policy.warnings:
        progress(f"Warning:  {warning}")
        ctx.warn(warning)
    if match:
        progress(f"Filter:   {', '.join(match)} ({len(out_of_scope)} account-level checks not run)")
    progress()

    progress("Checking permissions ...")
    runnable, skipped = probe_checks(ctx, enabled)
    if skipped:
        progress(f"{len(skipped)} check(s) will be skipped, continuing with {len(runnable)}:")
        for result in skipped:
            progress(f"  - {result.check.title} ({result.message})")
    if not runnable:
        for result in skipped:
            print(f"{result.check.title}: {result.message}", file=sys.stderr)
        print("\nNo checks can run with these credentials. Try another profile.", file=sys.stderr)
        return 1

    progress("\nRunning checks ...")
    results = run_checks(ctx, runnable) + skipped + disabled + out_of_scope
    if match and not any(r.status in ("passed", "failed") for r in results):
        message = f"No resources matched {', '.join(repr(m) for m in match)}. Check the pattern"
        message += f"; the {len(out_of_scope)} account-level checks were not run." if out_of_scope else "."
        ctx.warn(message)
    progress()

    if output == "html":
        write_html(ctx, identity["Arn"], results)
    else:
        print(render_text(ctx, results, color=use_color()))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="hanuman",
        description="Read-only scan of one AWS account and region for common security issues. "
        "Prints the failed checks; it never changes anything in AWS. "
        "Without a terminal (agents, CI) it asks nothing: pass --profile and --region.",
    )
    parser.add_argument("--version", action="version", version=f"hanuman {__version__}")
    parser.add_argument(
        "--config", metavar="PATH", help=f"policy file to use (default: ./{config.USER_FILE} if it exists)"
    )
    parser.add_argument(
        "--copy-config",
        action="store_true",
        help=f"write ./{config.USER_FILE} with every check and setting (all commented out) for you to edit, then exit",
    )
    parser.add_argument(
        "--match",
        metavar="PATTERN",
        action="append",
        help="only check resources whose name, id or Name tag matches this glob (e.g. 'prod-*'); "
        "case is ignored; repeat for more patterns. Account-level checks are not run",
    )
    parser.add_argument(
        "--output",
        choices=["text", "html"],
        default="text",
        help="text: print the failed checks (default); html: write a report with suggested fixes to the current "
        "directory and open it",
    )
    parser.add_argument("--profile", metavar="NAME", help="AWS profile to use, instead of AWS_PROFILE or being asked")
    parser.add_argument("--region", metavar="REGION", help="AWS region to scan, instead of being asked")
    args = parser.parse_args(argv)
    if args.copy_config:
        try:
            path = config.copy_config()
        except config.ConfigError as err:
            print(err, file=sys.stderr)
            return 1
        print(f"Wrote {path}")
        print("Uncomment and edit the settings you want to change; the rest keep their built-in defaults.")
        return 0
    try:
        code = scan(args.config, args.match, args.output, args.profile, args.region)
        sys.stdout.flush()
        return code
    except BrokenPipeError:  # e.g. `hanuman | head`: the reader has seen enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    except BotoCoreError as err:
        print(f"\nError: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
