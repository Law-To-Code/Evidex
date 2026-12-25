"""Handlers for the first group of commands: discover through verify."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _explain(args: argparse.Namespace) -> int:
    from evidex.explain import problems, read_explanation
    from evidex.packs import load_pack

    try:
        doc = read_explanation(args.file)
        found = problems(doc, load_pack(args.pack))
    except (OSError, ValueError) as exc:
        print(f"explain: {exc}", file=sys.stderr)
        return 1
    if found:
        print(f"{args.file}: refused, {len(found)} problem(s):", file=sys.stderr)
        for line in found:
            print(f"  - {line}", file=sys.stderr)
        return 1
    n = len(doc["claims"])
    print(
        f"{args.file}: every one of the {n} claim(s) is one sentence citing the pack's quotes word for word. "
        "That is all Evidex checks: a lawyer still has to judge whether each sentence is a fair reading."
    )
    return 0


def _screen(args: argparse.Namespace) -> int:
    from evidex.report import load_report
    from evidex.screen import ScreenError, load_questions, load_review_pack, render_screen

    if not args.report and not args.questions and not args.review_pack:
        print("screen: give --report, --questions, --review-pack or more than one", file=sys.stderr)
        return 2
    try:
        report = questions = review_pack = None
        if args.report:
            report = load_report(args.report)
        if args.questions:
            questions = load_questions(args.questions)
        if args.review_pack:
            review_pack = load_review_pack(args.review_pack)
        page = render_screen(report, questions, review_pack)
    except (OSError, ValueError, ScreenError) as exc:
        print(f"screen: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(page, encoding="utf-8")
    print(f"Wrote {args.out}. Open it in a browser; it needs no network and sends nothing.")
    return 0


def _validate(args: argparse.Namespace) -> int:
    from evidex._files import ValidationFailed
    from evidex.cli import LOADERS

    status = 0
    for path in args.files:
        try:
            LOADERS[args.kind](path)
        except ValidationFailed as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            status = 1
        except (OSError, ValueError) as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            status = 1
        else:
            print(f"{path}: valid {args.kind}")
    return status


def _doctor(args: argparse.Namespace) -> int:
    from evidex.setup import doctor_checks

    checks = doctor_checks(args.opa, args.max_source_age)
    for c in checks:
        mark = {True: "ok", False: "missing", None: "optional", "warning": "warning", "note": "note"}[c["ok"]]
        print(f"[{mark:>8}] {c['name']}: {c['detail']}")
        if c["ok"] is not True and c["fix"]:
            print(f"           {c['fix']}")
    if all(c["ok"] is not False for c in checks):
        print("\nAll set. Try `evidex demo` next.")
        return 0
    print("\nFix the items marked missing, then run `evidex doctor` again.")
    return 1


def _get_opa(args: argparse.Namespace) -> int:
    from evidex.setup import OPA_VERSION, SetupError, download_opa, opa_version

    print(f"Downloading OPA {OPA_VERSION} from GitHub...")
    try:
        path = download_opa(Path(args.to) if args.to else None)
    except SetupError as exc:
        print(f"get-opa: {exc}", file=sys.stderr)
        return 1
    version = opa_version(str(path))
    if not version:
        print(f"get-opa: saved {path}, but it does not run on this computer.", file=sys.stderr)
        return 1
    print(f"Saved OPA {version} to {path} and checked its checksum.")
    if args.to:
        print(f"Pass --opa {path} or set EVIDEX_OPA={path} so Evidex can find it.")
    print("Next: run `evidex doctor`.")
    return 0


def _demo(args: argparse.Namespace) -> int:
    from evidex._files import ValidationFailed
    from evidex.demo import run_demo
    from evidex.eval import EvaluationError
    from evidex.setup import SetupError

    try:
        run_demo(args.out, opa=args.opa)
    except (SetupError, EvaluationError, ValidationFailed, OSError, ValueError) as exc:
        print(f"demo: {exc}", file=sys.stderr)
        return 1
    return 0


def _run(args: argparse.Namespace) -> int:
    from evidex.run import EXIT_ERROR, RunError, run

    try:
        result = run(
            args.config,
            run_dir=args.run_dir,
            baseline=args.baseline,
            files_only=args.files_only,
            no_sign=args.no_sign,
            opa=args.opa,
        )
    except RunError as exc:
        print(f"run: {exc}. The run did not finish.", file=sys.stderr)
        return EXIT_ERROR
    return result.status


def _discover(args: argparse.Namespace) -> int:
    import os

    from evidex._files import ValidationFailed, dump_yaml
    from evidex.discover.live import LiveSourceError, live_record, write_live_record
    from evidex.discover.run import discover, make_detector, unmatched_databases
    from evidex.scope import AnswerError, questions_document

    records: list[dict] = []
    try:
        postgres_env = []
        for name in args.postgres_env:
            value = os.environ.get(name)
            if not value:
                raise ValueError(f"--postgres-env {name}: the environment variable {name} is not set")
            postgres_env.append(value)
        if args.site and not 0.2 <= args.site_delay <= 60:
            raise ValueError("--site-delay: give a number of seconds from 0.2 to 60")
        if args.site and not 1 <= args.site_pages <= 200:
            raise ValueError("--site-pages: give a number from 1 to 200")
        detector = make_detector(args.detector, args.spacy_model) if args.sample else None
        inv, open_qs = discover(
            args.name,
            ddl=args.ddl,
            sqlite=args.sqlite,
            models=args.models,
            code=args.code,
            iac=args.iac,
            ui=args.ui,
            answers=args.answers,
            store=args.store,
            sample=args.sample,
            detector=detector,
            version=args.system_version,
            postgres=args.postgres,
            postgres_env=postgres_env,
            records=records,
            sites=args.site,
            site_options={
                "delay": args.site_delay,
                "max_pages": args.site_pages,
                "cafile": args.site_ca,
            },
        )
    except LiveSourceError as exc:
        print(f"discover: {exc}. Nothing was written.", file=sys.stderr)
        return 1
    except (ValidationFailed, AnswerError, OSError, ValueError, RuntimeError) as exc:
        print(f"discover: {exc}", file=sys.stderr)
        return 1
    if records:
        write_live_record(args.live_record, live_record(args.name, records))
    header = (
        "# Draft inventory written by evidex discover: the personal data this system holds,\n"
        "# where it goes and what it is used for. A fact with confirmed_by: null is something the\n"
        "# tool read in a file and nobody has confirmed yet. Treat it as a lead, not a finding.\n"
    )
    Path(args.out).write_text(header + dump_yaml(inv, sort_keys=False, allow_unicode=True), encoding="utf-8")
    Path(args.questions).write_text(
        dump_yaml(questions_document(open_qs), sort_keys=False, allow_unicode=True, width=100),
        encoding="utf-8",
    )
    cats = len(inv["data_categories"])
    print(
        f"{args.out}: found {cats} kind(s) of personal data in {len(inv['stores'])} data store(s), "
        f"from {inv['coverage']['columns_seen']} database column(s)"
    )
    kinds = ("flows", "automated_decisions", "deletion_jobs", "collection_points")
    read = {
        k: [x for x in inv.get(k, []) if (x.get("provenance") or {}).get("source") != "user_answer"]
        for k in kinds
    }
    found = {k: len(v) for k, v in read.items()}
    if any(found.values()):
        open_ = sum(not (x.get("provenance") or {}).get("confirmed_by") for v in read.values() for x in v)
        total = sum(found.values())
        state = (
            "none confirmed yet"
            if open_ == total
            else "all confirmed"
            if not open_
            else f"{open_} not confirmed yet"
        )
        print(
            f"  in the files: {found['flows']} outside service(s), "
            f"{found['automated_decisions']} automated decision(s), "
            f"{found['deletion_jobs']} deletion job(s), "
            f"{found['collection_points']} form(s); {state}"
        )
    for rec in records:
        _print_live(rec, args.live_record)
    read_dbs, infra_dbs = unmatched_databases(inv)
    if read_dbs:
        print(
            f"  note: the database in your SQL or models is called {_names(read_dbs)} here, and your "
            f"Terraform sets up {_names(infra_dbs)}. If they are the same database, run this command "
            f"again with --store {infra_dbs[0]} so the tool treats them as one."
        )
    if open_qs:
        print(
            f"{args.questions}: {len(open_qs)} question(s) only a person can answer. Answer them in a "
            "new file, then run this command again with --answers FILE."
        )
    else:
        print(f"{args.questions}: no open questions. Next: run `evidex evaluate --inventory {args.out}`.")
    return 0


def _print_live(rec: dict, path: str) -> None:
    """One line on what a live reader saw, and a warning when the role could do more than read."""
    if rec.get("kind") == "postgres":
        tables = [t for t in rec["tables"] if t["kind"] != "view"]
        conn = rec["connection"]
        tls = f"encrypted ({conn['tls_version']})" if conn.get("encrypted") else "NOT encrypted"
        print(
            f"  {rec['target']}: read {len(tables)} table(s) as {rec['connected_as']} in a read-only "
            f"transaction; connection {tls}. What it saw: {path}"
        )
        if conn.get("encrypted") and not conn.get("certificate_checked") and "localhost" not in rec["target"]:
            print(
                f"  note: the server's certificate was not checked (sslmode={conn.get('sslmode')}). "
                "Add sslmode=verify-full to the connection string so nobody can pose as the server"
            )
        role = rec["your_role"]
        if role["superuser"] or role["tables_it_could_change"]:
            what = (
                "is a superuser"
                if role["superuser"]
                else (f"may change {len(role['tables_it_could_change'])} table(s)")
            )
            print(
                f"  note: {rec['connected_as']} {what}. Evidex only read, but a role that can only "
                "read is safer: see docs/live-sources.md"
            )
        if rec["sampling"]["not_sampled"]:
            print(f"  note: {len(rec['sampling']['not_sampled'])} column(s) could not be sampled; see {path}")
    elif rec.get("kind") == "site":
        tls = rec.get("tls") or {}
        if not rec["https"]:
            https = "plain HTTP"
        elif tls.get("trusted"):
            https = f"HTTPS ({tls.get('tls_version')}, certificate expires {tls.get('certificate_expires')})"
        else:
            https = f"HTTPS certificate could not be checked ({tls.get('problem', 'unknown')})"
        print(
            f"  {rec['target']}: read {rec['pages_read']} page(s) with {rec['requests_made']} request(s); "
            f"{https}; {len(rec['cookies_before_consent'])} cookie(s) set before any choice; "
            f"content from {len(rec['other_hosts'])} other host(s). What it saw: {path}"
        )
        missing = [k for k, v in (rec.get("security_headers") or {}).items() if not v]
        if missing:
            print(f"  note: security headers missing: {', '.join(missing)}")
        if rec.get("pages_not_read"):
            print(f"  note: {len(rec['pages_not_read'])} page(s) not read; the reasons are in {path}")


def _names(ids: list[str]) -> str:
    return " and ".join(", ".join(ids).rsplit(", ", 1)) if ids else ""


def _evaluate(args: argparse.Namespace) -> int:
    import datetime as dt
    import json

    from evidex._files import ValidationFailed
    from evidex.cli import _packs, read_explanation_rule
    from evidex.eval import EvaluationError, evaluate
    from evidex.inventory import load_inventory
    from evidex.packs import load_pack
    from evidex.packs.currency import summary_line
    from evidex.report.html import render_html

    try:
        on = dt.date.fromisoformat(args.date) if args.date else None
        inv = load_inventory(args.inventory)
        packs = [(load_pack(p), p) for p in _packs(args.pack)]
        report = evaluate(inv, packs, on=on, opa=args.opa, max_source_age=args.max_source_age)
        if args.acceptances:
            from evidex.acceptances import apply_acceptances, load_acceptances
            from evidex.report import validate_report

            apply_acceptances(report, load_acceptances(args.acceptances))
            validate_report(report)
        if args.crosswalk:
            from evidex.crosswalk import apply_crosswalk, load_crosswalk
            from evidex.report import validate_report

            for c in args.crosswalk:
                apply_crosswalk(report, load_crosswalk(c))
            validate_report(report)
        if args.imports:
            from evidex.imports import apply_imports, load_imports
            from evidex.report import validate_report

            apply_imports(report, load_imports(args.imports))
            validate_report(report)
        if args.explanation:
            from evidex.explain import apply_explanations, check_file
            from evidex.report import validate_report

            pack_by_id = {p["pack"]["id"]: p for p, _ in packs}
            checked = []
            for f in args.explanation:
                rid = str(read_explanation_rule(f))
                pack = pack_by_id.get(rid.split("/", 1)[0])
                if pack is None:
                    raise ValueError(f"{f}: explains {rid}, but no rule pack for it was given")
                checked.append(check_file(f, pack))
            apply_explanations(report, checked)
            validate_report(report)
        if args.signoff:
            from evidex.report import validate_report
            from evidex.signoff import load_signoff, status

            report["signoffs"] = [status(load_signoff(f)) for f in args.signoff]
            validate_report(report)
        if args.duties:
            from evidex.duties import apply_duties, load_duties
            from evidex.report import validate_report

            apply_duties(report, load_duties(args.duties))
            validate_report(report)
        if args.retention:
            from evidex.report import validate_report
            from evidex.retention import apply_schedule, load_schedule

            apply_schedule(report, load_schedule(args.retention), inv)
            validate_report(report)
    except (ValidationFailed, EvaluationError, OSError, ValueError) as exc:
        print(f"evaluate: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.html:
        Path(args.html).write_text(render_html(report), encoding="utf-8")
    if args.sarif:
        _write_sarif(report, args.sarif, args.source_root)
    for law, c in report["summary_by_law"].items():
        print(
            f"{law}: {c['failed']} rule(s) failed, {c['needs_review']} need a person to review, "
            f"{c['passed']} passed, {c['not_applicable']} do not apply"
        )
    for p in report["run"]["packs"]:
        if p["currency"]["status"] != "current":
            print(summary_line(p["id"], p["currency"]), file=sys.stderr)
    for d in report.get("periodic_duties") or []:
        print(f"duty: {d['text']}")
    if report.get("retention_schedule"):
        from evidex.retention import summary_lines

        for line in summary_lines(report["retention_schedule"]):
            print(line)
    if report.get("risk_acceptances"):
        from evidex.acceptances import acceptance_warnings

        n = sum(1 for a in report["risk_acceptances"] if a["status"] == "accepted")
        print(f"accepted risks: {n} of {len(report['risk_acceptances'])} record(s) cover their row")
        for line in acceptance_warnings(report):
            print(f"note: {line}", file=sys.stderr)
    print(f"{args.out}: report written" + (f"; {args.html}: open it in a web browser" if args.html else ""))
    if args.sarif:
        print(f"{args.sarif}: SARIF written, for code scanning tools")
    return 0


def _write_sarif(report: dict, out: str, source_root: str | None) -> int:
    import json

    from evidex.report.sarif import to_sarif

    sarif = to_sarif(report, source_root=source_root)
    Path(out).write_text(json.dumps(sarif, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    run = sarif["runs"][0]
    missing = run["properties"]["results_without_location"]
    if missing:
        print(
            f"note: {missing} result(s) rest only on answers or web pages, with no file line; "
            "GitHub code scanning does not show those. The JSON and HTML reports list them.",
            file=sys.stderr,
        )
    if any(r.get("kind") == "review" for r in run["results"]):
        print(
            "note: needs-review rows are written with SARIF level 'none', as the standard requires; "
            "some code scanning tools hide them. The JSON and HTML reports list them.",
            file=sys.stderr,
        )
    return len(run["results"])


def _sarif(args: argparse.Namespace) -> int:
    from evidex._files import ValidationFailed
    from evidex.report import load_report

    try:
        report = load_report(args.report)
    except (ValidationFailed, OSError, ValueError) as exc:
        print(f"sarif: {exc}", file=sys.stderr)
        return 1
    n = _write_sarif(report, args.out, args.source_root)
    print(f"{args.out}: {n} result(s) written as SARIF (failed and needs-review rows only)")
    return 0


def _diff(args: argparse.Namespace) -> int:
    import json

    from evidex._files import ValidationFailed
    from evidex.report import load_report
    from evidex.report.diff import diff_reports, should_fail, to_markdown, to_text

    try:
        old, new = load_report(args.old), load_report(args.new)
    except (ValidationFailed, OSError, ValueError) as exc:
        print(f"diff: {exc}", file=sys.stderr)
        return 2
    d = diff_reports(old, new)
    if args.format == "json":
        text = json.dumps(d, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        text = to_markdown(d)
    else:
        text = to_text(d)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"{args.out}: diff written")
    else:
        sys.stdout.write(text)
    if should_fail(d, args.fail_on):
        print(f"diff: --fail-on {args.fail_on}: condition met", file=sys.stderr)
        return 1
    return 0


def _bundle(args: argparse.Namespace) -> int:
    import yaml

    from evidex._files import ValidationFailed
    from evidex.bundle import BundleError, make_bundle
    from evidex.cli import _packs

    try:
        m = make_bundle(
            args.out,
            report=args.report,
            inventory=args.inventory,
            packs=_packs(args.pack),
            answers=args.answers,
            key=args.key,
            live_records=args.live_record,
            records=[
                (r, f)
                for r in (
                    "acceptances",
                    "plan",
                    "incident",
                    "imports",
                    "crosswalk",
                    "retention",
                    "history",
                    "duties",
                    "signoff",
                )
                for f in getattr(args, r)
            ],
            lexproof=args.lexproof,
        )
    except (BundleError, ValidationFailed, OSError, ValueError, yaml.YAMLError) as exc:
        print(f"bundle: {exc}", file=sys.stderr)
        return 1
    print(
        f"{args.out}: {len(m['files'])} file(s) hashed; {len(m['confirmations'])} fact(s) confirmed by a "
        f"person, {m['facts_not_confirmed']} not yet; " + ("signed" if args.key else "not signed")
    )
    return 0


def _verify(args: argparse.Namespace) -> int:
    from evidex.bundle import BundleError, verify_bundle
    from evidex.lexproof_check import format_verdict_line

    try:
        v = verify_bundle(args.folder, args.public_key)
    except (BundleError, OSError, ValueError) as exc:
        print(f"verify: {exc}", file=sys.stderr)
        return 1
    for p in v.problems:
        print(f"problem: {p}")
    for n in v.notes:
        print(f"note: {n}")
    if v.lexproof is not None:
        print(format_verdict_line(v.lexproof))
    if v.ok:
        print(
            f"{args.folder}: every file matches the manifest"
            + ("; signature checked" if v.signature_checked else "")
        )
        return 0
    print(f"{args.folder}: does NOT match; do not rely on it")
    return 1
