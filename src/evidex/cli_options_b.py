"""Command options added to the parser: import-findings through screen."""

from __future__ import annotations

import argparse


def add_options_b(sub: argparse._SubParsersAction) -> None:
    """Add the remaining commands to the parser."""
    from evidex.cli import LOADERS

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
    bun.add_argument(
        "--lexproof",
        metavar="DIR",
        help=(
            "a Lexproof release directory to include as lexproof/ "
            "(default: one found beside the report or pack)"
        ),
    )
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
    scr.add_argument("--review-pack", help="the offline review pack from `evidex review-pack` (JSON)")
    scr.add_argument("-o", "--out", default="evidex-screen.html", help="where to write the page")

    rp = sub.add_parser(
        "review-pack",
        help="write an offline JSON pack for an external privacy-review agent (no AI calls)",
        description=(
            "Build a JSON review pack with inventory structure (never sampled values), coverage "
            "gaps, core checks, law-neutral failure modes, optional pack quotes, optional local "
            "git blame metadata, prompt templates, and the SARIF 2.1 import contract. Evidex "
            "calls no AI and never sends anything over the network."
        ),
    )
    rp.add_argument(
        "--inventory", required=True, metavar="FILE", help="inventory.yaml from `evidex discover`"
    )
    rp.add_argument(
        "--pack", metavar="FILE", help="rule pack YAML to filter checks and include verbatim quotes"
    )
    rp.add_argument("--source-root", metavar="DIR", help="local repo root for optional --git blame lookups")
    rp.add_argument(
        "--git", action="store_true", help="include local git blame metadata for file:line locators"
    )
    rp.add_argument("-o", "--out", metavar="FILE", help="write JSON here (prints to stdout if omitted)")

    lp = sub.add_parser(
        "lexproof",
        help="work with Lexproof provenance records for a rule pack",
        description="Write Lexproof citation and release records (evidence for a person to review).",
    )
    lps = lp.add_subparsers(title="commands", dest="lexproof_command", required=True, metavar="COMMAND")
    lpe = lps.add_parser(
        "export",
        help="write a Lexproof release directory (citations, release) from a rule pack and its source text",
        description=(
            "Match each quote in the rule pack against the source text after lp-norm-v1 "
            "normalisation and write citations.json, release.json, reviews.json and keys.json. "
            "Quotes not found are skipped with a warning. Nothing is signed or reviewed."
        ),
    )
    lpe.add_argument("--pack", metavar="FILE", help="rule pack (default: the GDPR pack)")
    lpe.add_argument(
        "--source-file",
        metavar="FILE",
        help="raw source bytes to read offline (instead of fetching)",
    )
    lpe.add_argument(
        "--online",
        action="store_true",
        help="fetch the pack's EUR-Lex source URL (opens the network for that host only)",
    )
    lpe.add_argument(
        "--extract",
        choices=("auto", "html", "text"),
        default="auto",
        help="how to extract text from the source (default: auto)",
    )
    lpe.add_argument(
        "--version",
        dest="release_version",
        default="0.1.0",
        metavar="VERSION",
        help="release version to write (default: 0.1.0)",
    )
    lpe.add_argument(
        "--out",
        default="lexproof-eu-gdpr",
        metavar="DIR",
        help="output directory (default: lexproof-eu-gdpr)",
    )
