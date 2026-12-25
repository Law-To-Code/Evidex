"""Command line: `evidex get-opa`, `doctor`, `demo`, `discover`, `evaluate`, `run`, `diff`, `laws`,
`sarif`, `bundle`, `verify`, `keygen`, `accept`, `plan`, `breach-clock`, `validate`, `benchmark`
and `review-pack`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from evidex import __version__ as __version__
from evidex.cli_handlers_a import _bundle as _bundle
from evidex.cli_handlers_a import _demo as _demo
from evidex.cli_handlers_a import _diff as _diff
from evidex.cli_handlers_a import _discover as _discover
from evidex.cli_handlers_a import _doctor as _doctor
from evidex.cli_handlers_a import _evaluate as _evaluate
from evidex.cli_handlers_a import _explain as _explain
from evidex.cli_handlers_a import _get_opa as _get_opa
from evidex.cli_handlers_a import _names as _names
from evidex.cli_handlers_a import _print_live as _print_live
from evidex.cli_handlers_a import _run as _run
from evidex.cli_handlers_a import _sarif as _sarif
from evidex.cli_handlers_a import _screen as _screen
from evidex.cli_handlers_a import _validate as _validate
from evidex.cli_handlers_a import _verify as _verify
from evidex.cli_handlers_a import _write_sarif as _write_sarif
from evidex.cli_handlers_b import _accept as _accept
from evidex.cli_handlers_b import _benchmark as _benchmark
from evidex.cli_handlers_b import _breach_clock as _breach_clock
from evidex.cli_handlers_b import _crosswalk as _crosswalk
from evidex.cli_handlers_b import _duties as _duties
from evidex.cli_handlers_b import _history as _history
from evidex.cli_handlers_b import _import_findings as _import_findings
from evidex.cli_handlers_b import _keygen as _keygen
from evidex.cli_handlers_b import _laws as _laws
from evidex.cli_handlers_b import _lexproof as _lexproof
from evidex.cli_handlers_b import _packs as _packs
from evidex.cli_handlers_b import _review_pack as _review_pack
from evidex.cli_handlers_b import _signoff as _signoff
from evidex.cli_parser import DESCRIPTION as DESCRIPTION
from evidex.cli_parser import EPILOG as EPILOG
from evidex.cli_parser import _days as _days
from evidex.cli_parser import build_parser


def _load_inventory(path: str | Path) -> dict:
    from evidex.inventory import load_inventory

    return load_inventory(path)


def _load_pack(path: str | Path) -> dict:
    from evidex.packs import load_pack

    return load_pack(path)


def _load_report(path: str | Path) -> dict:
    from evidex.report import load_report

    return load_report(path)


LOADERS = {"inventory": _load_inventory, "pack": _load_pack, "report": _load_report}


def read_explanation_rule(path: str) -> str:
    from evidex.explain import read_explanation

    return read_explanation(path)["rule"]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    commands = {
        "discover": _discover,
        "evaluate": _evaluate,
        "benchmark": _benchmark,
        "doctor": _doctor,
        "demo": _demo,
        "laws": _laws,
        "sarif": _sarif,
        "diff": _diff,
        "bundle": _bundle,
        "verify": _verify,
        "keygen": _keygen,
        "run": _run,
        "accept": _accept,
        "plan": _plan,
        "breach-clock": _breach_clock,
        "import-findings": _import_findings,
        "crosswalk": _crosswalk,
        "history": _history,
        "duties": _duties,
        "signoff": _signoff,
        "screen": _screen,
        "explain": _explain,
        "review-pack": _review_pack,
        "lexproof": _lexproof,
    }
    if args.command == "get-opa":
        return _get_opa(args)  # downloads OPA from GitHub (see also sync-github --apply below)
    if args.command == "plan" and args.plan_command == "sync-github" and args.apply:
        return _plan(args)  # opens connections to the GitHub API alone (see _sync_github)
    if args.command == "lexproof" and args.lexproof_command == "export" and args.online:
        return _lexproof(args)  # opens the network for the pack's source host only (see evidex.lexproof)
    import yaml

    from evidex.offline import no_network

    try:
        with no_network():
            if args.command in commands:
                return commands[args.command](args)
            return _validate(args)
    except yaml.YAMLError as exc:
        # A file that is not YAML at all, caught here so no command shows a traceback for it.
        where = getattr(exc, "problem_mark", None)
        at = f" (line {where.line + 1}, column {where.column + 1})" if where else ""
        print(f"evidex {args.command}: a file given is not valid YAML or JSON{at}", file=sys.stderr)
        return 1


def _plan(args: argparse.Namespace) -> int:
    import datetime as dt
    import json

    from evidex import plan as fp
    from evidex._files import ValidationFailed
    from evidex._records import RecordError
    from evidex.github_issues import SyncError
    from evidex.report import load_report

    on = dt.date.fromisoformat(args.date) if getattr(args, "date", None) else dt.date.today()
    try:
        if args.plan_command == "update":
            report = load_report(args.report)
            path = Path(args.plan)
            plan = (
                fp.load_plan(path) if path.exists() else fp.new_plan(report.get("system", {}).get("name", ""))
            )
            changes = fp.update_plan(plan, report)
            fp.save_plan(plan, path)
            for c in changes:
                print(c)
            n = fp.summary(plan, dt.date.fromisoformat(report["run"]["date"]))
            print(
                f"{path}: {n['open']} open, {n['closed']} closed, {n['overdue']} overdue; "
                f"{n['no_owner']} open item(s) without an owner, {n['no_reviewer']} without a reviewer"
            )
            return 0
        plan = fp.load_plan(args.plan)
        if args.plan_command == "list":
            for i in sorted(
                plan["items"], key=lambda i: (not fp.is_open(i), i.get("due") or "9999", i["rule"])
            ):
                late = " OVERDUE" if fp.overdue(i, on) else ""
                print(
                    f"{i['id']}  {i['state']:<8} {i['rule']:<18} owner {i.get('owner') or '-'}, "
                    f"reviewer {i.get('reviewer') or '-'}, due {i.get('due') or '-'}{late}"
                )
            return 0
        if args.plan_command == "set":
            item = fp.set_fields(
                plan,
                args.item,
                on=dt.date.today().isoformat(),
                owner=args.owner,
                reviewer=args.reviewer,
                due=args.due,
            )
            fp.save_plan(plan, args.plan)
            print(
                f"{args.plan}: {item['id']} owner {item.get('owner')}, "
                f"reviewer {item.get('reviewer')}, due {item.get('due')}"
            )
            return 0
        if args.plan_command == "export":
            if args.format == "csv":
                out = fp.to_csv(plan, on)
            else:
                out = json.dumps(fp.issue_payloads(plan, on), indent=2, ensure_ascii=False) + "\n"
            if args.out:
                Path(args.out).write_text(out, encoding="utf-8")
                print(f"{args.out}: {len(plan['items'])} item(s) written")
            else:
                sys.stdout.write(out)
            return 0
        return _sync_github(args, plan, on)
    except (ValidationFailed, RecordError, SyncError, OSError, ValueError) as exc:
        print(f"plan: {exc}", file=sys.stderr)
        return 1


def _sync_github(args: argparse.Namespace, plan: dict, on) -> int:
    import os

    from evidex import github_issues as gh
    from evidex import plan as fp
    from evidex.offline import no_network, only_to

    repo = gh.check_repo(args.repo)
    payloads = fp.issue_payloads(plan, on, label=args.label)
    token = os.environ.get(args.token_env, "")
    if not args.apply:
        print(
            f"Would keep {len(payloads)} issue(s) in {repo} with the label {args.label}. Nothing was "
            "sent. Add --apply to create and update them (it needs a token in "
            f"${args.token_env} with permission to write issues)."
        )
        for p in payloads:
            print(f"  {p['id']}: {p['state']}: {p['title']}")
        return 0
    if not token:
        print(
            f"plan: sync-github: ${args.token_env} is empty; set it to a token that can write issues",
            file=sys.stderr,
        )
        return 1
    with no_network(), only_to(gh.allowed_hosts()):
        opener = gh.default_opener()
        existing = gh.existing_issues(repo, token, args.label, opener)
        actions = gh.plan_actions(payloads, existing)
        done = gh.apply_actions(actions, repo, token, opener)
    for a in done:
        print(f"  {a['action']}: #{a['number']} {a['id']}")
    print(
        f"{repo}: {len(done)} issue(s) changed, {len(payloads) - len(done)} already up to date or not needed"
    )
    return 0
