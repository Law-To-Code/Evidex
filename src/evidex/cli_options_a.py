"""Command options added to the parser: get-opa through plan."""

from __future__ import annotations

import argparse


def add_options_a(sub: argparse._SubParsersAction) -> None:
    """Add the get-opa, doctor, demo, discover, evaluate, accept and plan commands."""
    from evidex.cli_parser import _days

    gop = sub.add_parser("get-opa", help="download OPA, the program that runs the rules")
    gop.add_argument("--to", metavar="FILE", help="where to save it (default: ~/.evidex/bin/opa)")
    doc = sub.add_parser("doctor", help="check that Python, the rule pack and OPA are ready")
    doc.add_argument("--opa", help="path to the opa program, if it is somewhere else")
    doc.add_argument(
        "--max-source-age",
        type=_days,
        metavar="DAYS",
        help="warn when the pack's law text was read more than DAYS ago (default: the pack's own, or 180)",
    )
    dem = sub.add_parser("demo", help="run every step on HireFlow, a made-up recruitment app")
    dem.add_argument(
        "-o", "--out", default="evidex-demo", help="folder for the demo's files (default: evidex-demo)"
    )
    dem.add_argument("--opa", help="path to the opa program, if it is somewhere else")

    dis = sub.add_parser(
        "discover",
        help="step 1: read a system's files and list the questions for a person",
        description=(
            "Read a system's files and write a draft list of the personal data it holds, where it "
            "goes and what it is used for (the inventory). Also write the questions that only a "
            "person can answer. Give at least one source."
        ),
    )
    dis.add_argument("--name", required=True, help="the system's name")
    dis.add_argument("--version", dest="system_version", help="the system's version")
    dis.add_argument(
        "--ddl", action="append", default=[], metavar="FILE", help="SQL file that creates the tables"
    )
    dis.add_argument(
        "--sqlite", action="append", default=[], metavar="FILE", help="SQLite database (opened read-only)"
    )
    dis.add_argument(
        "--models",
        action="append",
        default=[],
        metavar="PATH",
        help="Python file or folder with database models (SQLAlchemy or Django)",
    )
    dis.add_argument(
        "--code",
        action="append",
        default=[],
        metavar="PATH",
        help="Python code, to find outside services, automated decisions and deletion jobs",
    )
    dis.add_argument(
        "--iac",
        action="append",
        default=[],
        metavar="PATH",
        help="Terraform files, to find storage and databases and their settings",
    )
    dis.add_argument(
        "--ui",
        action="append",
        default=[],
        metavar="PATH",
        help="HTML pages or templates, to find forms and privacy notice links",
    )
    dis.add_argument(
        "--postgres",
        action="append",
        default=[],
        metavar="CONN",
        help=(
            "a running PostgreSQL database you run, read read-only, e.g. "
            "'host=db port=5432 dbname=app user=evidex_readonly' (no password: use PGPASSWORD or ~/.pgpass)"
        ),
    )
    dis.add_argument(
        "--postgres-env",
        action="append",
        default=[],
        metavar="NAME",
        help="like --postgres, but read the connection string from the environment variable NAME",
    )
    dis.add_argument(
        "--site",
        action="append",
        default=[],
        metavar="URL",
        help=(
            "a running website you run, e.g. https://www.example.com: reads the pages a visitor can "
            "reach by links (GET only, no sign-in, no form sent, stays on that host)"
        ),
    )
    dis.add_argument(
        "--site-delay",
        type=float,
        default=1.0,
        metavar="SECONDS",
        help="with --site: seconds to wait between requests (default 1, at least 0.2)",
    )
    dis.add_argument(
        "--site-pages",
        type=int,
        default=20,
        metavar="N",
        help="with --site: the most pages to read (default 20, at most 200)",
    )
    dis.add_argument(
        "--site-ca",
        metavar="FILE",
        help="with --site: a certificate authority file to trust, for a test site with its own certificate",
    )
    dis.add_argument(
        "--live-record",
        default="live-record.json",
        metavar="FILE",
        help="with a live source: where to write what it saw, for `evidex bundle`",
    )
    dis.add_argument(
        "--answers", action="append", default=[], metavar="FILE", help="a file with answers to the questions"
    )
    dis.add_argument(
        "--store", help="treat every source as one data store with this name (one database seen several ways)"
    )
    dis.add_argument(
        "--sample",
        type=int,
        default=0,
        metavar="N",
        help=(
            "look at up to N values in each text column of a SQLite or PostgreSQL database; "
            "values are never saved"
        ),
    )
    dis.add_argument(
        "--detector",
        choices=["patterns", "presidio"],
        default="patterns",
        help="how --sample spots personal data (presidio needs the optional extra)",
    )
    dis.add_argument(
        "--spacy-model",
        help="spaCy language model for Presidio, installed beforehand (default: en_core_web_sm, small)",
    )
    dis.add_argument("-o", "--out", default="inventory.yaml", help="where to write the inventory")
    dis.add_argument("--questions", default="questions.yaml", help="where to write the open questions")

    ev = sub.add_parser(
        "evaluate",
        help="step 2: check an inventory against the GDPR rules and write the report",
        description="Check an inventory against a rule pack and write the report.",
    )
    ev.add_argument("--inventory", required=True, metavar="FILE", help="the inventory from `evidex discover`")
    ev.add_argument(
        "--pack",
        action="append",
        metavar="FILE",
        help="rule pack to use; repeat for more (default: the GDPR pack in this repository)",
    )
    ev.add_argument("--date", help="check the law in force on this date, YYYY-MM-DD (default: today)")
    ev.add_argument("--opa", help="path to the opa program, if it is somewhere else")
    ev.add_argument(
        "--max-source-age",
        type=_days,
        metavar="DAYS",
        help="warn when a pack's law text was read more than DAYS ago (default: the pack's own, or 180)",
    )
    ev.add_argument("-o", "--out", default="report.json", help="where to write the report (JSON)")
    ev.add_argument("--html", metavar="FILE", help="also write the report as a web page")
    ev.add_argument(
        "--sarif", metavar="FILE", help="also write failed and needs-review rows as SARIF, for code scanning"
    )
    ev.add_argument(
        "--source-root", metavar="DIR", help="with --sarif: write file paths relative to this folder"
    )
    ev.add_argument(
        "--acceptances",
        action="append",
        default=[],
        metavar="FILE",
        help="accepted-risk records (see `evidex accept`); the rows stay failed or needs review",
    )
    ev.add_argument(
        "--crosswalk",
        action="append",
        default=[],
        metavar="FILE",
        help="a crosswalk to another law (see `evidex crosswalk`); shows each row's counterparts",
    )
    ev.add_argument(
        "--imports",
        metavar="FILE",
        help="findings from other tools that a person linked to a rule (see `evidex import-findings`)",
    )
    ev.add_argument(
        "--explanation",
        action="append",
        default=[],
        metavar="FILE",
        help="an explanation to show under its rule, refused unless every sentence cites the pack's "
        "quotes word for word (see `evidex explain`); repeat",
    )
    ev.add_argument(
        "--signoff",
        action="append",
        default=[],
        metavar="FILE",
        help="a sign-off record for a rule pack or impact assessment (see `evidex signoff`); repeat",
    )
    ev.add_argument(
        "--duties",
        metavar="FILE",
        help="a log of periodic duties (see `evidex duties`), checked on the report's date",
    )
    ev.add_argument(
        "--retention",
        metavar="FILE",
        help="a confirmed retention schedule to compare with each store's expiry and locks",
    )

    acc = sub.add_parser(
        "accept",
        help="record a person's decision to accept a failed or needs-review row for now",
        description=(
            "Write an accepted-risk record for one row of a report: who accepts it, their role, why, "
            "and when they will look again (at most a year). The row keeps its result and is shown as "
            "accepted risk. The record lapses by itself when the row's facts change."
        ),
    )
    acc.add_argument("--report", required=True, metavar="FILE", help="the report with the row")
    acc.add_argument("--rule", required=True, help="the rule id of the row, e.g. eu-gdpr/A22")
    acc.add_argument("--by", required=True, metavar="NAME", help="the person who accepts the risk")
    acc.add_argument("--role", required=True, help="their role, e.g. 'Data protection officer'")
    acc.add_argument("--reason", required=True, help="why the risk is accepted for now, in a sentence")
    acc.add_argument("--review-by", required=True, metavar="DATE", help="when to decide again, YYYY-MM-DD")
    acc.add_argument("--on", metavar="DATE", help="the date of the decision (default: today)")
    acc.add_argument(
        "-f",
        "--file",
        default="acceptances.yaml",
        help="the acceptances file to add to (default: acceptances.yaml)",
    )

    pl = sub.add_parser(
        "plan",
        help="keep the fix plan: one item per failed or needs-review rule, closed only by a later run",
        description=(
            "Keep a fix plan from run to run. Each item has a stable id, an owner, a reviewer (a "
            "different person) and a due date. An item closes only when a later report shows its "
            "rule passing. Export it as CSV or keep one GitHub issue per item."
        ),
    )
    psub = pl.add_subparsers(dest="plan_command", required=True, metavar="ACTION")
    pu = psub.add_parser("update", help="bring the plan up to date with a newer report")
    pu.add_argument("--report", required=True, metavar="FILE", help="the newest JSON report")
    pu.add_argument("--plan", default="fix-plan.yaml", metavar="FILE", help="(default: fix-plan.yaml)")
    plist = psub.add_parser("list", help="show the items, open ones first")
    plist.add_argument("--plan", default="fix-plan.yaml", metavar="FILE")
    plist.add_argument("--date", help="count overdue items as on this date (default: today)")
    pset = psub.add_parser("set", help="set the owner, reviewer or due date of one item")
    pset.add_argument("item", help="the item id (f-...) or its rule id")
    pset.add_argument("--plan", default="fix-plan.yaml", metavar="FILE")
    pset.add_argument("--owner")
    pset.add_argument("--reviewer", help="must be a different person from the owner")
    pset.add_argument("--due", metavar="DATE", help="YYYY-MM-DD")
    pex = psub.add_parser("export", help="write the plan as CSV, or as GitHub issue payloads (JSON)")
    pex.add_argument("--plan", default="fix-plan.yaml", metavar="FILE")
    pex.add_argument("--format", choices=["csv", "github"], default="csv")
    pex.add_argument("--date", help="count overdue items as on this date (default: today)")
    pex.add_argument("-o", "--out", metavar="FILE", help="write to FILE instead of the screen")
    psy = psub.add_parser(
        "sync-github",
        help="keep one GitHub issue per item; shows what it would do unless you add --apply",
    )
    psy.add_argument("--plan", default="fix-plan.yaml", metavar="FILE")
    psy.add_argument("--repo", required=True, help="owner/name of the GitHub repository")
    psy.add_argument(
        "--label", default="evidex-plan", help="the label that marks the issues (default: evidex-plan)"
    )
    psy.add_argument(
        "--token-env",
        default="GITHUB_TOKEN",
        help="the environment variable with the token (default: GITHUB_TOKEN)",
    )
    psy.add_argument("--date", help="count overdue items as on this date (default: today)")
    psy.add_argument("--apply", action="store_true", help="really create and update the issues")
