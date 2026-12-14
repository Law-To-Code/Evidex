"""Command line: `ltc validate`, `ltc discover`, `ltc evaluate` and `ltc benchmark`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from ltc import __version__
from ltc._files import ValidationFailed
from ltc.inventory import load_inventory
from ltc.packs import load_pack
from ltc.report import load_report

LOADERS = {"inventory": load_inventory, "pack": load_pack, "report": load_report}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ltc", description="Data protection compliance evidence tool.")
    parser.add_argument("--version", action="version", version=f"ltc {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    val = sub.add_parser("validate", help="check a file against its schema")
    val.add_argument("kind", choices=sorted(LOADERS))
    val.add_argument("files", nargs="+")
    dis = sub.add_parser("discover", help="build a draft data inventory and list the open questions")
    dis.add_argument("--name", required=True, help="the system's name")
    dis.add_argument("--version", dest="system_version", help="the system's version")
    dis.add_argument(
        "--ddl", action="append", default=[], metavar="FILE", help="SQL file with CREATE TABLE statements"
    )
    dis.add_argument(
        "--sqlite", action="append", default=[], metavar="FILE", help="SQLite database, opened read-only"
    )
    dis.add_argument(
        "--models", action="append", default=[], metavar="PATH", help="Python file or folder with ORM models"
    )
    dis.add_argument(
        "--code",
        action="append",
        default=[],
        metavar="PATH",
        help="Python source to read for calls, decisions and deletion jobs",
    )
    dis.add_argument(
        "--iac",
        action="append",
        default=[],
        metavar="PATH",
        help="Terraform files to read for buckets and databases",
    )
    dis.add_argument(
        "--ui",
        action="append",
        default=[],
        metavar="PATH",
        help="HTML or server-side templates to read for forms",
    )
    dis.add_argument(
        "--answers", action="append", default=[], metavar="FILE", help="answers to earlier questions"
    )
    dis.add_argument(
        "--store", help="put every source in one store with this id (one database seen several ways)"
    )
    dis.add_argument(
        "--sample",
        type=int,
        default=0,
        metavar="N",
        help="read up to N values per text column of a SQLite database; values are never saved",
    )
    dis.add_argument("--detector", choices=["patterns", "presidio"], default="patterns")
    dis.add_argument("--spacy-model", help="spaCy model for Presidio, e.g. en_core_web_sm")
    dis.add_argument("-o", "--out", default="inventory.yaml")
    dis.add_argument("--questions", default="questions.yaml", help="where to write the open questions")
    ev = sub.add_parser("evaluate", help="run rule packs over an inventory and write the report")
    ev.add_argument("--inventory", required=True, metavar="FILE")
    ev.add_argument(
        "--pack", action="append", required=True, metavar="FILE", help="rule pack; repeat for more"
    )
    ev.add_argument("--date", help="run date, YYYY-MM-DD (default today); picks the law in force then")
    ev.add_argument("--opa", help="path to the opa binary (default: LTC_OPA, then PATH)")
    ev.add_argument("-o", "--out", default="report.json")
    ev.add_argument("--html", metavar="FILE", help="also write an HTML view")
    bm = sub.add_parser("benchmark", help="run a benchmark folder with planted violations and score the tool")
    bm.add_argument("folder", help="folder with cases.yaml, e.g. benchmark/hireflow")
    bm.add_argument("--opa", help="path to the opa binary (default: LTC_OPA, then PATH)")
    bm.add_argument("-o", "--out", help="write the full results as JSON")
    args = parser.parse_args(argv)

    if args.command == "discover":
        return _discover(args)
    if args.command == "evaluate":
        return _evaluate(args)
    if args.command == "benchmark":
        return _benchmark(args)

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


def _discover(args: argparse.Namespace) -> int:
    from ltc.discover.run import discover, make_detector
    from ltc.scope import AnswerError, questions_document

    try:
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
        )
    except (ValidationFailed, AnswerError, OSError, ValueError, RuntimeError) as exc:
        print(f"discover: {exc}", file=sys.stderr)
        return 1
    header = (
        "# Draft data inventory written by ltc discover.\n"
        "# Facts marked confirmed_by: null are leads, not findings.\n"
    )
    Path(args.out).write_text(
        header + yaml.safe_dump(inv, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    Path(args.questions).write_text(
        yaml.safe_dump(questions_document(open_qs), sort_keys=False, allow_unicode=True, width=100),
        encoding="utf-8",
    )
    cats = len(inv["data_categories"])
    print(
        f"{args.out}: {cats} data categories in {len(inv['stores'])} store(s), "
        f"{inv['coverage']['columns_seen']} columns seen"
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
            f"  readers found {found['flows']} outside service(s), "
            f"{found['automated_decisions']} decision(s), {found['deletion_jobs']} deletion job(s), "
            f"{found['collection_points']} form(s); {state}"
        )
    print(f"{args.questions}: {len(open_qs)} open question(s)")
    return 0


def _evaluate(args: argparse.Namespace) -> int:
    import datetime as dt
    import json

    from ltc.eval import EvaluationError, evaluate
    from ltc.report.html import render_html

    try:
        on = dt.date.fromisoformat(args.date) if args.date else None
        inv = load_inventory(args.inventory)
        packs = [(load_pack(p), p) for p in args.pack]
        report = evaluate(inv, packs, on=on, opa=args.opa)
    except (ValidationFailed, EvaluationError, OSError, ValueError) as exc:
        print(f"evaluate: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.html:
        Path(args.html).write_text(render_html(report), encoding="utf-8")
    for law, c in report["summary_by_law"].items():
        print(
            f"{law}: {c['failed']} failed, {c['needs_review']} need review, "
            f"{c['passed']} passed, {c['not_applicable']} not applicable"
        )
    print(f"{args.out}: report written" + (f"; {args.html}: HTML view" if args.html else ""))
    return 0


def _benchmark(args: argparse.Namespace) -> int:
    import json

    from ltc.bench import BenchmarkError, run_benchmark
    from ltc.eval import EvaluationError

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
