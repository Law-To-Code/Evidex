"""Command line: `evidex get-opa`, `doctor`, `demo`, `discover`, `evaluate`, `run`, `diff`, `laws`,
`sarif`, `bundle`, `verify`, `keygen`, `accept`, `plan`, `breach-clock`, `validate` and `benchmark`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from evidex import __version__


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


DESCRIPTION = """\
Evidex checks a software system against data protection law (the EU GDPR for now) and writes a
report of evidence for a person to review. It does not give legal advice.

New here? Run these three commands:
  evidex get-opa    download OPA, the program that runs the rules
  evidex doctor     check that everything is installed
  evidex demo       run the tool on HireFlow, a made-up recruitment app
"""

EPILOG = "Run `evidex COMMAND --help` to see the options for one command. Guide: docs/index.md"


def build_parser() -> argparse.ArgumentParser:
    """Every command and option. Also read by the test that keeps docs/screen-parity.yaml complete."""
    parser = argparse.ArgumentParser(
        prog="evidex",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"evidex {__version__}")
    sub = parser.add_subparsers(title="commands", dest="command", required=True, metavar="COMMAND")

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

    imp = sub.add_parser(
        "import-findings",
        help="carry other tools' findings (SARIF) as evidence; a person links each one to a rule",
        description=(
            "Import findings from security tools in SARIF form. Each one starts as a candidate. It "
            "supports a rule only after a person links it, with their name and role, and it never "
            "changes a result: it shows next to the rule's row."
        ),
    )
    isub = imp.add_subparsers(dest="import_command", required=True, metavar="ACTION")
    iadd = isub.add_parser("add", help="add the findings of one SARIF file as candidates")
    iadd.add_argument("sarif", help="a SARIF 2.1 file from another tool")
    iadd.add_argument("--imports", default="imports.yaml", metavar="FILE", help="(default: imports.yaml)")
    iadd.add_argument("--on", metavar="DATE", help="the date of the scan (default: today)")
    ilink = isub.add_parser("link", help="link one imported finding to a rule, with your name and role")
    ilink.add_argument("id", help="the imported finding's id (imp-...)")
    ilink.add_argument("--rule", required=True, help="the rule id, e.g. eu-gdpr/A32")
    ilink.add_argument("--by", required=True, metavar="NAME", help="the person who makes the link")
    ilink.add_argument("--role", required=True, help="their role, e.g. 'Security lead'")
    ilink.add_argument("--note", help="why this finding bears on the rule, in a sentence")
    ilink.add_argument("--on", metavar="DATE", help="the date of the link (default: today)")
    ilink.add_argument("--imports", default="imports.yaml", metavar="FILE")
    iun = isub.add_parser("unlink", help="make a linked finding a candidate again")
    iun.add_argument("id")
    iun.add_argument("--imports", default="imports.yaml", metavar="FILE")
    ils = isub.add_parser("list", help="show the imported findings, linked ones first")
    ils.add_argument("--imports", default="imports.yaml", metavar="FILE")

    cw = sub.add_parser(
        "crosswalk",
        help="check a crosswalk between two laws, and show the links of an article",
        description=(
            "Check a crosswalk file: one list of relationships, a reviewer and date per link, and "
            "every article it names must exist in its law. Show the links of one article, either way "
            "round: read in reverse, subset becomes superset and stricter becomes less_strict."
        ),
    )
    cw.add_argument("file", help="the crosswalk file (see docs/crosswalks.md)")
    cw.add_argument("--article", help="show only the links of this article, e.g. 13 or 5(1)(e)")
    cw.add_argument("--reverse", action="store_true", help="read the crosswalk from the other law")

    du = sub.add_parser(
        "duties",
        help="check a log of periodic duties: on time, gapped, overdue or unknown",
        description=(
            "Read a dated log of acts the company repeats (impact assessment reviews, records reviews, "
            "training, deletion runs) and check each against how often it is due. Acts with no person "
            "named, or dated after the check, are left out and counted. It never says compliant."
        ),
    )
    du.add_argument("file", help="the duties file (see docs/periodic-duties.md)")
    du.add_argument("--on", metavar="YYYY-MM-DD", help="check as of this day (default: today)")
    du.add_argument("--fail-on-overdue", action="store_true", help="exit 1 if any duty is overdue")

    ex = sub.add_parser(
        "explain",
        help="check an explanation of a rule: every sentence must cite the law's text as the pack quotes it",
        description=(
            "Check an explanation file, written by a person or an AI model. It is refused unless "
            "each claim is one sentence and cites words found, word for word, in the rule pack's "
            "quote of the law. Evidex itself calls no AI. Exit 1 if the file is refused."
        ),
    )
    ex.add_argument("file", help="the explanation file (see docs/explanations.md)")
    ex.add_argument("--pack", required=True, help="the rule pack whose quotes the explanation cites")

    so = sub.add_parser(
        "signoff",
        help="an ordered sign-off of a rule pack or impact assessment, by different people",
        description=(
            "Start a sign-off flow for a file, decide its steps in order, and check it. Each step needs "
            "its role and a different person, and not the person who started it; one rejection rejects "
            "the flow; a skipped step is not an approval; the approval covers only the file's version."
        ),
    )
    ssub = so.add_subparsers(dest="signoff_command", required=True)
    sst = ssub.add_parser("start", help="start a flow for a file")
    sst.add_argument("--subject", required=True, metavar="FILE", help="the pack or assessment to sign off")
    sst.add_argument("--kind", required=True, choices=("rule_pack", "impact_assessment", "other"))
    sst.add_argument("--title", required=True)
    sst.add_argument("--roles", required=True, help="the roles of the steps in order, e.g. lawyer,dpo")
    sst.add_argument("--by", required=True, metavar="NAME", help="who starts the flow")
    sst.add_argument("-o", "--out", required=True, metavar="FILE", help="the new sign-off record")
    sde = ssub.add_parser("decide", help="decide the next step")
    sde.add_argument("file")
    sde.add_argument("--step", required=True)
    sde.add_argument("--by", required=True, metavar="NAME")
    sde.add_argument("--role", required=True)
    group = sde.add_mutually_exclusive_group(required=True)
    group.add_argument("--approve", action="store_const", const="approved", dest="decision")
    group.add_argument("--reject", action="store_const", const="rejected", dest="decision")
    group.add_argument("--skip", action="store_const", const="skipped", dest="decision")
    sde.add_argument("--note")
    sch = ssub.add_parser("check", help="check a record and show its state")
    sch.add_argument("file")

    hi = sub.add_parser(
        "history",
        help="keep an append-only, hash-chained history of who confirmed each fact",
        description=(
            "Each confirmation in an inventory, and each later change or withdrawal, is appended with "
            "who confirmed it, when, and the hash of the entry before it. `verify` checks every link, so "
            "an entry changed or removed later shows. The history holds hashes of values, not values."
        ),
    )
    hsub = hi.add_subparsers(dest="history_command", required=True)
    hrec = hsub.add_parser("record", help="append the confirmations that are new, changed or withdrawn")
    hrec.add_argument("--inventory", required=True, metavar="FILE", help="the inventory with answers applied")
    hrec.add_argument("--history", default="confirmations.jsonl", metavar="FILE")
    hrec.add_argument("--by", metavar="NAME", help="who is recording these entries")
    hver = hsub.add_parser("verify", help="check the chain, and that it holds an inventory's confirmations")
    hver.add_argument("history", metavar="FILE")
    hver.add_argument("--inventory", metavar="FILE", help="also check this inventory against the history")
    hshow = hsub.add_parser("show", help="list the entries, or those for one fact")
    hshow.add_argument("history", metavar="FILE")
    hshow.add_argument("--fact", help="only this fact, e.g. stores/s3_cvs/confirmed")

    bc = sub.add_parser(
        "breach-clock",
        help="count the hours of a breach against each law's notice deadline (a measurement, not advice)",
        description=(
            "Read an incident file (events with their times) and count the hours against the breach "
            "notice deadline each rule pack records, such as 72 hours under GDPR Art 33(1). Reports one "
            "of four states: computed, events unresolved, events in reverse order, source incomplete."
        ),
    )
    bc.add_argument("incident", help="the incident file (see docs/breach-clock.md)")
    bc.add_argument("--pack", action="append", metavar="FILE", help="rule pack (default: the GDPR pack)")
    bc.add_argument("--as-of", metavar="TIME", help="count up to this time, with its zone (default: now)")
    bc.add_argument("--format", choices=["text", "json"], default="text")
    bc.add_argument("-o", "--out", metavar="FILE", help="write to FILE instead of the screen")

    rn = sub.add_parser(
        "run",
        help="do the whole check in one go from a settings file, for a schedule or CI job",
        description=(
            "Do the whole check from a settings file (see docs/automatic-runs.md): read the sources, "
            "add the saved answers, check the rules, write the reports and SARIF, make the evidence "
            "bundle (signed when a key is set) and compare with the last run. It never guesses: what "
            "a person has not answered or confirmed is listed in answers-needed.yaml.\n\n"
            "Exit status: 0 done, nothing needs a person; 1 the run could not finish; 2 a person needs "
            "to answer or confirm something; 3 the result got worse than the last run (fail_on in the "
            "settings). When both 2 and 3 apply, the status is 3."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rn.add_argument(
        "-c",
        "--config",
        default="evidex.yaml",
        metavar="FILE",
        help="the run settings (default: evidex.yaml)",
    )
    rn.add_argument(
        "--run-dir",
        metavar="DIR",
        help="write this run to DIR (new or empty) instead of a dated folder under the settings' output",
    )
    rn.add_argument(
        "--baseline",
        metavar="FILE",
        help="the earlier report to compare with (default: the settings' baseline, else the newest run)",
    )
    rn.add_argument(
        "--files-only",
        action="store_true",
        help="read only the files, not the running databases or websites (e.g. for pull requests)",
    )
    rn.add_argument(
        "--no-sign", action="store_true", help="make the bundle without a signature, even if a key is set"
    )
    rn.add_argument("--opa", help="path to the opa program, if it is somewhere else")

    laws = sub.add_parser(
        "laws",
        help="show facts about each law side by side (regulator, breach deadlines, rights, fines)",
        description="Show the facts each rule pack records about its law as a whole, one fact at a time.",
    )
    laws.add_argument("packs", nargs="*", metavar="PACK", help="rule packs (default: the GDPR pack)")
    dif = sub.add_parser(
        "diff",
        help="show what changed between two reports, e.g. last month's run and today's",
        description=(
            "Compare two reports from `evidex evaluate`, old first, then new: rules that now fail, "
            "rules that no longer fail, rows that moved to or from review, changed evidence, and "
            "changes in what each run could not see. Says so when the runs used different texts "
            "of a law or different versions of the tool.\n\n"
            "Exit status: 0 when the --fail-on condition is not met (or no --fail-on was given), "
            "1 when it is, 2 when a report could not be read."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    dif.add_argument("old", help="the earlier report (JSON)")
    dif.add_argument("new", help="the later report (JSON)")
    dif.add_argument(
        "--format",
        choices=["text", "markdown", "json"],
        default="text",
        help="text (default), markdown for a pull request or CI job summary, or json",
    )
    dif.add_argument("-o", "--out", metavar="FILE", help="write the diff to FILE instead of the screen")
    dif.add_argument(
        "--fail-on",
        choices=["new-failures", "worse", "any-change"],
        help=(
            "for CI, exit with status 1 when: a rule newly fails (new-failures); a rule newly fails or "
            "newly needs review (worse); or anything changed (any-change)"
        ),
    )
    sar = sub.add_parser(
        "sarif",
        help="turn a report into SARIF, so findings show up in code scanning tools",
        description="Write the failed and needs-review rows of a report as a SARIF 2.1.0 file.",
    )
    sar.add_argument("report", help="the report from `evidex evaluate` (JSON)")
    sar.add_argument("-o", "--out", default="evidex.sarif", help="where to write the SARIF file")
    sar.add_argument("--source-root", metavar="DIR", help="write file paths relative to this folder")
    bun = sub.add_parser(
        "bundle",
        help="put the report and the files it rests on in one folder, with hashes and an optional signature",
        description=(
            "Copy the report, inventory, answer files and rule packs into a new folder and write "
            "manifest.json with each file's SHA-256 hash and who confirmed each fact. With --key, sign it."
        ),
    )
    bun.add_argument("--report", required=True, metavar="FILE", help="the report from `evidex evaluate`")
    bun.add_argument("--inventory", required=True, metavar="FILE", help="the inventory behind the report")
    bun.add_argument(
        "--answers",
        action="append",
        default=[],
        metavar="FILE",
        help="an answer file it used; repeat",
    )
    bun.add_argument(
        "--pack", action="append", metavar="FILE", help="rule pack the report used (default: the GDPR pack)"
    )
    bun.add_argument(
        "--live-record",
        action="append",
        default=[],
        metavar="FILE",
        help="what a live source showed (from `evidex discover`); needed when the inventory read one",
    )
    for role, what in (
        ("acceptances", "accepted-risk records the report used"),
        ("plan", "the fix plan"),
        ("incident", "an incident file"),
        ("imports", "the imported findings file the report used"),
        ("crosswalk", "a crosswalk the report used"),
        ("retention", "the retention schedule the report used"),
        ("history", "the confirmation history (see `evidex history`)"),
        ("duties", "the periodic duties log the report used"),
        ("signoff", "a sign-off record the report used"),
    ):
        bun.add_argument(f"--{role}", action="append", default=[], metavar="FILE", help=f"{what}; repeat")
    bun.add_argument("--key", metavar="FILE", help="sign with this Ed25519 private key (see `evidex keygen`)")
    bun.add_argument("-o", "--out", required=True, metavar="DIR", help="a new folder for the bundle")
    ver = sub.add_parser(
        "verify",
        help="check that a bundle has not changed since it was made",
        description="Hash every file again, look for added or removed files, and check the signature.",
    )
    ver.add_argument("folder", help="the bundle folder")
    ver.add_argument("--public-key", metavar="FILE", help="the signer's public key, from a source you trust")
    key = sub.add_parser("keygen", help="make an Ed25519 key pair for signing bundles")
    key.add_argument("-o", "--out", default="evidex-key", metavar="FILE", help="private key file (adds .pub)")
    key.add_argument(
        "--passphrase",
        action="store_true",
        help="protect the private key with a passphrase (typed, or from EVIDEX_KEY_PASSPHRASE)",
    )
    val = sub.add_parser("validate", help="check that a file has the right shape")
    val.add_argument("kind", choices=sorted(LOADERS), help="what kind of file it is")
    val.add_argument("files", nargs="+")
    bm = sub.add_parser("benchmark", help="for developers: score the tool on an app with planted problems")
    bm.add_argument("folder", help="folder with cases.yaml, e.g. benchmark/hireflow")
    bm.add_argument("--opa", help="path to the opa program, if it is somewhere else")
    bm.add_argument("-o", "--out", help="write the full results as JSON")

    scr = sub.add_parser(
        "screen",
        help="write one offline page to read a report and answer the open questions, with no terminal",
        description=(
            "Write a single HTML file that works offline: it shows the report and a form for the "
            "questions from `evidex discover`. The form saves an answers file in your browser; "
            "nothing is sent anywhere. Give that file to `evidex discover --answers`."
        ),
    )
    scr.add_argument("--report", help="the report from `evidex evaluate` (JSON)")
    scr.add_argument("--questions", help="the questions file from `evidex discover --questions`")
    scr.add_argument("-o", "--out", default="evidex-screen.html", help="where to write the page")
    return parser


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
    }
    if args.command == "get-opa":
        return _get_opa(args)  # the only command that uses the network on its own, to download OPA
    if args.command == "plan" and args.plan_command == "sync-github" and args.apply:
        return _plan(args)  # opens connections to the GitHub API alone (see _sync_github)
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


def read_explanation_rule(path: str) -> str:
    from evidex.explain import read_explanation

    return read_explanation(path)["rule"]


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
    from evidex.screen import ScreenError, load_questions, render_screen

    if not args.report and not args.questions:
        print("screen: give --report, --questions or both", file=sys.stderr)
        return 2
    try:
        report = questions = None
        if args.report:
            report = load_report(args.report)
        if args.questions:
            questions = load_questions(args.questions)
        page = render_screen(report, questions)
    except (OSError, ValueError, ScreenError) as exc:
        print(f"screen: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(page, encoding="utf-8")
    print(f"Wrote {args.out}. Open it in a browser; it needs no network and sends nothing.")
    return 0


def _validate(args: argparse.Namespace) -> int:
    from evidex._files import ValidationFailed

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

    try:
        v = verify_bundle(args.folder, args.public_key)
    except (BundleError, OSError, ValueError) as exc:
        print(f"verify: {exc}", file=sys.stderr)
        return 1
    for p in v.problems:
        print(f"problem: {p}")
    for n in v.notes:
        print(f"note: {n}")
    if v.ok:
        print(
            f"{args.folder}: every file matches the manifest"
            + ("; signature checked" if v.signature_checked else "")
        )
        return 0
    print(f"{args.folder}: does NOT match; do not rely on it")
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


def _days(value: str) -> int:
    try:
        days = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"give a whole number of days, not {value!r}") from None
    if days < 1:
        raise argparse.ArgumentTypeError("give at least 1 day")
    return days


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
