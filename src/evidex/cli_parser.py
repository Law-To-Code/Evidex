"""The root command line parser and helpers shared by the command option groups."""

from __future__ import annotations

import argparse

from evidex import __version__

DESCRIPTION = """\
Evidex checks a software system against data protection law (the EU GDPR for now) and writes a
report of evidence for a person to review. It does not give legal advice.

New here? Run these three commands:
  evidex get-opa    download OPA, the program that runs the rules
  evidex doctor     check that everything is installed
  evidex demo       run the tool on HireFlow, a made-up recruitment app
"""

EPILOG = "Run `evidex COMMAND --help` to see the options for one command. Guide: docs/index.md"


def _days(value: str) -> int:
    try:
        days = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"give a whole number of days, not {value!r}") from None
    if days < 1:
        raise argparse.ArgumentTypeError("give at least 1 day")
    return days


def build_parser() -> argparse.ArgumentParser:
    """Every command and option. Also read by the test that keeps docs/screen-parity.yaml complete."""
    from evidex.cli_options_a import add_options_a
    from evidex.cli_options_b import add_options_b

    parser = argparse.ArgumentParser(
        prog="evidex",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"evidex {__version__}")
    sub = parser.add_subparsers(title="commands", dest="command", required=True, metavar="COMMAND")
    add_options_a(sub)
    add_options_b(sub)
    return parser
