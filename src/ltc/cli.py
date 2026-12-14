"""Command line: `ltc validate {inventory,pack,report} FILE`."""

from __future__ import annotations

import argparse
import sys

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
    args = parser.parse_args(argv)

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
