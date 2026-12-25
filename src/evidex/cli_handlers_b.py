"""Handlers for the second group of commands: accept through signoff."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _lexproof(args: argparse.Namespace) -> int:
    from evidex.lexproof import export_command

    try:
        return export_command(args)
    except (OSError, ValueError) as exc:
        print(f"lexproof: {exc}", file=sys.stderr)
        return 1


def _accept(args: argparse.Namespace) -> int:
    import datetime as dt

    from evidex._files import ValidationFailed
    from evidex._records import RecordError
    from evidex.acceptances import add_to_file, new_acceptance
    from evidex.report import load_report

    try:
        report = load_report(args.report)
        entry = new_acceptance(
            report,
            args.rule,
            accepted_by=args.by,
            role=args.role,
            reason=args.reason,
            review_by=dt.date.fromisoformat(args.review_by),
            accepted_on=dt.date.fromisoformat(args.on) if args.on else None,
        )
        add_to_file(args.file, entry)
    except (ValidationFailed, RecordError, OSError, ValueError) as exc:
        print(f"accept: {exc}", file=sys.stderr)
        return 1
    print(
        f"{args.file}: accepted risk {entry['id']} for {entry['rule']} until {entry['review_by']}. "
        "The row stays as it is and is shown as accepted risk; it lapses if its facts change. "
        "Use it with: evidex evaluate ... --acceptances " + args.file
    )
    return 0


def _breach_clock(args: argparse.Namespace) -> int:
    import datetime as dt
    import json

    from evidex._files import ValidationFailed
    from evidex._records import RecordError
    from evidex.breach_clock import breach_clock, load_incident, to_text
    from evidex.packs import load_pack

    try:
        incident = load_incident(args.incident)
        packs = [load_pack(p) for p in _packs(args.pack)]
        as_of = None
        if args.as_of:
            as_of = dt.datetime.fromisoformat(args.as_of.replace("Z", "+00:00"))
        result = breach_clock(incident, packs, as_of)
    except (ValidationFailed, RecordError, OSError, ValueError) as exc:
        print(f"breach-clock: {exc}", file=sys.stderr)
        return 1
    out = (
        json.dumps(result, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else to_text(result)
    )
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"{args.out}: breach clock written")
    else:
        sys.stdout.write(out)
    return 0


def _keygen(args: argparse.Namespace) -> int:
    from evidex.bundle import BundleError, make_keys

    try:
        priv, pub, fingerprint = make_keys(args.out, passphrase=args.passphrase)
    except (BundleError, OSError) as exc:
        print(f"keygen: {exc}", file=sys.stderr)
        return 1
    print(f"{priv}: private key, keep it to yourself" + ("" if args.passphrase else " (no passphrase)"))
    print(f"{pub}: public key, give it to reviewers")
    print(f"key: {fingerprint}")
    return 0


def _laws(args: argparse.Namespace) -> int:
    from evidex._files import ValidationFailed
    from evidex.packs import load_pack
    from evidex.packs.regime import compare_text

    try:
        packs = [load_pack(p) for p in _packs(args.packs or None)]
    except (ValidationFailed, OSError, ValueError) as exc:
        print(f"laws: {exc}", file=sys.stderr)
        return 1
    print(compare_text(packs), end="")
    return 0


def _packs(given: list[str] | None) -> list[str]:
    if given:
        return given
    from evidex.setup import default_pack

    pack = default_pack()
    if pack is None:
        raise ValueError(
            "no rule pack given, and none came with this install. "
            "Pass --pack FILE, for example --pack packs/eu-gdpr.yaml."
        )
    return [str(pack)]


def _benchmark(args: argparse.Namespace) -> int:
    import json

    from evidex._files import ValidationFailed
    from evidex.bench import BenchmarkError, run_benchmark
    from evidex.eval import EvaluationError

    try:
        result = run_benchmark(args.folder, opa=args.opa)
    except (ValidationFailed, EvaluationError, BenchmarkError, OSError, ValueError) as exc:
        print(f"benchmark: {exc}", file=sys.stderr)
        return 1
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")

    def pct(x: float | None) -> str:
        return "n/a" if x is None else f"{x:.0%}"

    name = f"{result['benchmark']} ({result['law']})"
    print(f"{name}: {result['cases']} cases; labels not yet reviewed by a lawyer")
    head = ("rule", "planted", "caught", "recall", "failed", "precision", "unsafe passes")
    print(f"{head[0]:<16} {head[1]:>7} {head[2]:>6} {head[3]:>6} {head[4]:>6} {head[5]:>9} {head[6]:>13}")
    for rule, e in result["rules"].items():
        print(
            f"{rule:<16} {e['planted']:>7} {e['caught']:>6} {pct(e['recall']):>6} {e['failed_rows']:>6} "
            f"{pct(e['precision']):>9} {e['unsafe_passes']:>13}"
        )
    for case in result["case_results"]:
        for rule, m in case["mismatches"].items():
            print(f"  {case['id']}: {rule} expected {m['expected']}, got {m['got']}")
        for p in case["planted"]:
            if not p["caught"]:
                print(f"  {case['id']}: missed {p['rule']} ({p['where']})")
    readers = result.get("readers")
    if readers:
        print(
            f"readers: found {sum(e['found'] for e in readers['expected'])} of {len(readers['expected'])} "
            f"planted violations in their files ({pct(readers['recall'])}), "
            f"{len(readers['false_alarms'])} false alarm(s)"
        )
        for e in readers["expected"]:
            if not e["found"]:
                print(f"  readers missed {e['rule']} ({e['where']})")
        for a in readers["false_alarms"]:
            print(f"  readers: false alarm {a['kind']} {a['id']} ({a['where']})")
        for f in readers.get("unresolved_missed", []):
            print(f"  readers: did not list the untraced outside call in {f}")
    print("all planted violations caught, no false failures" if result["ok"] else "benchmark FAILED")
    return 0 if result["ok"] else 1


def _import_findings(args: argparse.Namespace) -> int:
    import datetime as dt

    from evidex import imports as im
    from evidex._records import RecordError

    try:
        path = Path(args.imports)
        if args.import_command == "add":
            doc = im.load_imports(path) if path.exists() else im.new_file()
            found, warnings = im.read_sarif(args.sarif)
            on = dt.date.fromisoformat(args.on) if args.on else dt.date.today()
            counts = im.merge(doc, found, on)
            im.save(path, doc)
            for w in warnings:
                print(f"note: {w}", file=sys.stderr)
            print(
                f"{path}: {counts['new']} new candidate(s), {counts['seen_again']} seen again, "
                f"{counts['not_in_this_scan']} no longer in this tool's scan. A candidate supports no "
                "rule until a person links it: evidex import-findings link ID --rule ... --by ... --role ..."
            )
            return 0
        doc = im.load_imports(path)
        if args.import_command == "link":
            on = dt.date.fromisoformat(args.on) if args.on else dt.date.today()
            item = im.link(doc, args.id, args.rule, args.by, args.role, on, args.note)
            im.save(path, doc)
            print(
                f"{path}: {item['id']} linked to {item['linked_to']} by {item['linked_by']}. It shows next "
                "to that row and never changes its result."
            )
            return 0
        if args.import_command == "unlink":
            item = im.unlink(doc, args.id)
            im.save(path, doc)
            print(f"{path}: {item['id']} is a candidate again")
            return 0
        for i in sorted(doc["items"], key=lambda i: (i["status"] != "linked", i["tool"], i["id"])):
            where = f" at {i['location']}" if i.get("location") else ""
            gone = "" if i.get("in_last_import") is not False else " (not in the last scan)"
            link = f" -> {i['linked_to']} ({i['linked_by']})" if i["status"] == "linked" else ""
            print(f"{i['id']}  {i['status']:<9} {i['tool']}: {i['tool_rule']}{where}{link}{gone}")
        return 0
    except (RecordError, OSError, ValueError) as exc:
        print(f"import-findings: {exc}", file=sys.stderr)
        return 1


def _crosswalk(args: argparse.Namespace) -> int:
    from evidex import crosswalk as cx

    try:
        cw = cx.load_crosswalk(args.file)
        if args.reverse:
            cw = cx.reverse(cw)
        links = cx.counterparts(cw, args.article) if args.article else cw["links"]
    except ValueError as exc:
        print(f"crosswalk: {exc}", file=sys.stderr)
        return 1
    for link in links:
        print(cx.line(cw, link))
    s = cx.summary(cw)
    print(
        f"{args.file}: {cw['from']['law']} to {cw['to']['law']}, {s['links']} link(s); "
        f"{s['reviewed']} reviewed by a lawyer, {s['not_reviewed']} not yet"
    )
    return 0


def _history(args: argparse.Namespace) -> int:
    from evidex import history as hx
    from evidex._files import ValidationFailed
    from evidex.inventory import load_inventory

    try:
        if args.history_command == "record":
            inv = load_inventory(args.inventory)
            new = hx.record(args.history, inv, recorded_by=args.by)
            counts = {a: sum(e["action"] == a for e in new) for a in hx.ACTIONS}
            print(
                f"{args.history}: {len(new)} entr{'y' if len(new) == 1 else 'ies'} added "
                f"({counts['confirmed']} confirmed, {counts['changed']} changed, "
                f"{counts['withdrawn']} withdrawn)"
            )
            return 0
        entries = hx.read_history(args.history)
        if args.history_command == "show":
            for e in entries:
                if args.fact and e["fact"] != args.fact:
                    continue
                who = f" by {e['confirmed_by']} ({e['confirmed_on']})" if e["confirmed_by"] else ""
                print(f"{e['seq']:>4}  {e['at']}  {e['action']:<9}  {e['fact']}{who}")
            return 0
        problems = hx.unrecorded(entries, load_inventory(args.inventory)) if args.inventory else []
    except (hx.HistoryError, ValidationFailed, OSError, ValueError) as exc:
        print(f"history: {exc}", file=sys.stderr)
        return 1
    for line in problems:
        print(f"history: {line}", file=sys.stderr)
    if problems:
        print(f"history: {len(problems)} confirmation(s) differ from the history", file=sys.stderr)
        return 1
    tail = entries[-1]["hash"] if entries else "none"
    print(
        f"{args.history}: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, chain unbroken; "
        f"last hash {tail}"
    )
    return 0


def _duties(args: argparse.Namespace) -> int:
    import datetime as dt

    from evidex.duties import check_duties, load_duties

    try:
        on = dt.date.fromisoformat(args.on) if args.on else None
        rows = check_duties(load_duties(args.file), on)
    except (OSError, ValueError) as exc:
        print(f"duties: {exc}", file=sys.stderr)
        return 1
    for d in rows:
        print(d["text"])
    counts = {s: sum(d["state"] == s for d in rows) for s in ("on_time", "gapped", "overdue", "unknown")}
    print(
        f"{args.file}: {counts['on_time']} on time, {counts['gapped']} gapped, "
        f"{counts['overdue']} overdue, {counts['unknown']} unknown"
    )
    return 1 if args.fail_on_overdue and counts["overdue"] else 0


def _signoff(args: argparse.Namespace) -> int:
    import datetime as dt

    from evidex import signoff as sx

    try:
        today = dt.date.today()
        if args.signoff_command == "start":
            roles = [r.strip() for r in args.roles.split(",") if r.strip()]
            sx.start(Path(args.out), Path(args.subject), args.kind, args.title, roles, args.by, today)
            path = Path(args.out)
        else:
            path = Path(args.file)
            if args.signoff_command == "decide":
                sx.decide(path, args.step, args.by, args.role, args.decision, today, args.note)
        st = sx.status(sx.load_signoff(path))
    except (OSError, ValueError) as exc:
        print(f"signoff: {exc}", file=sys.stderr)
        return 1
    print(f"{path}: {st['text']} ({st['decided']} of {st['steps']} steps decided)")
    return 0 if args.signoff_command != "check" or st["state"] in ("approved", "in_progress") else 1


def _review_pack(args: argparse.Namespace) -> int:
    import json

    from evidex._files import ValidationFailed
    from evidex.inventory import load_inventory
    from evidex.packs import load_pack
    from evidex.review_pack import build_review_pack

    try:
        if args.git and not args.source_root:
            raise ValueError("--git requires --source-root")
        if args.source_root and not args.git:
            print("review-pack: note: --source-root has no effect without --git", file=sys.stderr)
        inv = load_inventory(args.inventory)
        pack = load_pack(args.pack) if args.pack else None
        data = build_review_pack(inv, pack=pack, source_root=args.source_root, with_git=args.git)
        out = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        if args.out:
            Path(args.out).write_text(out, encoding="utf-8")
            print(
                f"{args.out}: wrote review pack ({len(data['checks'])} check(s), "
                f"{len(data['failure_modes'])} failure mode(s))"
            )
        else:
            sys.stdout.write(out)
        return 0
    except (ValidationFailed, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"review-pack: {exc}", file=sys.stderr)
        return 1
