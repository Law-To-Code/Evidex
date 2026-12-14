"""Command line: `ltc validate {inventory,pack,report} FILE` and `ltc discover`."""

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
    args = parser.parse_args(argv)

    if args.command == "discover":
        return _discover(args)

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
    print(f"{args.questions}: {len(open_qs)} open question(s)")
    return 0
