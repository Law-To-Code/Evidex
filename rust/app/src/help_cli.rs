//! Pure-Rust help text and usage output mirroring `src/evidex/cli_parser.py`.

use std::io::{self, Write};
use std::process::ExitCode;

pub const ROOT_HELP: &str = r#"usage: evidex [-h] [--version] COMMAND ...

Evidex checks a software system against data protection law (the EU GDPR for now) and writes a
report of evidence for a person to review. It does not give legal advice.

New here? Run these three commands:
  evidex get-opa    download OPA, the program that runs the rules
  evidex doctor     check that everything is installed
  evidex demo       run the tool on HireFlow, a made-up recruitment app

options:
  -h, --help  show this help message and exit
  --version   show program's version number and exit

commands:
  COMMAND
    get-opa          download OPA, the program that runs the rules
    doctor           check that everything is ready
    demo             run every step on HireFlow, a made-up recruitment app
    discover         step 1: read a system's files and list the questions for a person
    evaluate         step 2: check an inventory against the GDPR rules and write the report
    accept           record a person's decision to accept a failed or needs-review row for now
    plan             track who is fixing each failed or needs-review row
    import-findings  import findings from other security/privacy tools as candidates
    crosswalk        show links between articles of two laws
    duties           check periodic duties such as DPIA or ROPA reviews
    explain          check an explanation of a rule: every sentence must cite the law's text as the pack quotes it
    signoff          an ordered sign-off of a rule pack or impact assessment, by different people
    history          keep an append-only, hash-chained history of who confirmed each fact
    breach-clock     count the hours of a breach against each law's notice deadline (a measurement, not advice)
    run              do the whole check in one go from a settings file, for a schedule or CI job
    laws             show facts about each law side by side (regulator, breach deadlines, rights, fines)
    diff             show what changed between two reports, e.g. last month's run and today's
    sarif            turn a report into SARIF, so findings show up in code scanning tools
    bundle           put the report and the files it rests on in one folder, with hashes and an optional signature
    verify           check that a bundle has not changed since it was made
    keygen           make an Ed25519 key pair for signing bundles
    validate         check that a file has the right shape
    benchmark        for developers: score the tool on an app with planted problems
    screen           write one offline page to read a report and answer the open questions, with no terminal
    review-pack      write an offline JSON pack for an external privacy-review agent (no AI calls)
    distill          propose shadow-mode candidate rules from history and verify promotion gates
    lexproof         work with Lexproof provenance records for a rule pack

Run `evidex COMMAND --help` to see the options for one command. Guide: docs/index.md
"#;

fn write_all(w: &mut impl Write, text: &str) -> ExitCode {
    match w.write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

pub fn print_root_help(out: &mut impl Write) -> ExitCode {
    write_all(out, ROOT_HELP)
}

pub fn print_subcommand_help(cmd: &str, out: &mut impl Write) -> ExitCode {
    let text = match cmd {
        "get-opa" => {
            "usage: evidex get-opa [-h] [--to FILE]\n\ndownload OPA, the program that runs the rules\n"
        }
        "doctor" => {
            "usage: evidex doctor [-h] [--opa OPA] [--max-source-age DAYS]\n\ncheck that the rule pack and OPA are ready\n"
        }
        "demo" => {
            "usage: evidex demo [-h] [-o OUT] [--opa OPA]\n\nrun every step on HireFlow, a made-up recruitment app\n"
        }
        "discover" => {
            "usage: evidex discover [-h] --name NAME [--version VERSION] [--ddl FILE] [--sqlite FILE] [--models PATH] [--code PATH] [--iac PATH] [--ui PATH] [--postgres CONN] [--postgres-env NAME] [--site URL] [--site-delay SECONDS] [--site-pages N] [--site-ca FILE] [--live-record FILE] [--answers FILE] [--store STORE] [--sample N] [--detector {patterns,presidio}] [--spacy-model MODEL] [-o OUT] [--questions QUESTIONS] [--briefs FILE] [--lineage FILE] [--five-op-ir FILE] [--pack FILE] [--trace FILE]\n\nstep 1: read a system's files and list the questions for a person\n"
        }
        "evaluate" => {
            "usage: evidex evaluate [-h] --inventory FILE [--pack FILE] [--date DATE] [--opa OPA] [--max-source-age DAYS] [-o OUT] [--html FILE] [--sarif FILE] [--source-root DIR] [--acceptances FILE] [--crosswalk FILE] [--imports FILE] [--explanation FILE] [--signoff FILE] [--duties FILE] [--retention FILE]\n\nstep 2: check an inventory against the GDPR rules and write the report\n"
        }
        "accept" => {
            "usage: evidex accept [-h] --report FILE --rule RULE --by NAME --role ROLE --reason REASON --review-by DATE [--on DATE] [-f FILE]\n\nrecord a person's decision to accept a failed or needs-review row for now\n"
        }
        "plan" => {
            "usage: evidex plan [-h] {update,list,set,export,sync-github} ...\n\ntrack who is fixing each failed or needs-review row\n"
        }
        "import-findings" => {
            "usage: evidex import-findings [-h] {add,link,unlink,list} ...\n\nimport findings from other tools as candidates\n"
        }
        "crosswalk" => {
            "usage: evidex crosswalk [-h] [--article ARTICLE] [--reverse] file\n\nshow links between articles of two laws\n"
        }
        "duties" => {
            "usage: evidex duties [-h] [--on DATE] [--fail-on-overdue] file\n\ncheck periodic duties\n"
        }
        "explain" => {
            "usage: evidex explain [-h] --pack PACK file\n\ncheck an explanation of a rule: every sentence must cite the law's text as the pack quotes it\n"
        }
        "signoff" => {
            "usage: evidex signoff [-h] {start,decide,check} ...\n\nan ordered sign-off of a rule pack or impact assessment, by different people\n"
        }
        "history" => {
            "usage: evidex history [-h] {record,verify,show} ...\n\nkeep an append-only, hash-chained history of who confirmed each fact\n"
        }
        "breach-clock" => {
            "usage: evidex breach-clock [-h] [--pack FILE] [--as-of TIME] [--format {text,json}] [-o FILE] incident\n\ncount the hours of a breach against each law's notice deadline (a measurement, not advice)\n"
        }
        "run" => {
            "usage: evidex run [-h] [-c FILE] [--run-dir DIR] [--baseline FILE] [--files-only] [--no-sign] [--opa OPA]\n\ndo the whole check in one go from a settings file, for a schedule or CI job\n"
        }
        "laws" => "usage: evidex laws [-h] [PACK ...]\n\nshow facts about each law side by side\n",
        "diff" => {
            "usage: evidex diff [-h] [--format {text,markdown,json}] [-o FILE] [--fail-on {new-failures,worse,any-change}] old new\n\nshow what changed between two reports\n"
        }
        "sarif" => {
            "usage: evidex sarif [-h] [-o OUT] [--source-root DIR] [--lineage FILE] report\n\nturn a report into SARIF, so findings show up in code scanning tools\n"
        }
        "bundle" => {
            "usage: evidex bundle [-h] --report FILE --inventory FILE [--answers FILE] [--pack FILE] [--live-record FILE] [--acceptances FILE] [--plan FILE] [--incident FILE] [--duties FILE] [--history FILE] [--imports FILE] [--signoff FILE] [--crosswalk FILE] [--retention FILE] [--key FILE] [--lexproof DIR] [--bundle-seq N] [--pack-currency-digest] -o DIR\n\nput the report and the files it rests on in one folder, with hashes and an optional signature\n"
        }
        "verify" => {
            "usage: evidex verify [-h] [--public-key FILE] [--max-age-days N] [--expect-history-tip HASH] [--require-lexproof] [--check-output-leaks] folder\n\ncheck that a bundle has not changed since it was made\n"
        }
        "keygen" => {
            "usage: evidex keygen [-h] [-o FILE] [--passphrase]\n\nmake an Ed25519 key pair for signing bundles\n"
        }
        "validate" => {
            "usage: evidex validate [-h] [--check-output-leaks] KIND FILE [FILE ...]\n\ncheck that a file has the right shape\n"
        }
        "benchmark" => {
            "usage: evidex benchmark [-h] [--opa OPA] [-o OUT] [--metrics {v1,v2}] folder\n\nfor developers: score the tool on an app with planted problems\n"
        }
        "screen" => {
            "usage: evidex screen [-h] [--report REPORT] [--questions QUESTIONS] [--review-pack REVIEW_PACK] [--imports IMPORTS] [-o OUT]\n\nwrite one offline page to read a report and answer the open questions, with no terminal\n"
        }
        "review-pack" => {
            "usage: evidex review-pack [-h] --inventory FILE [--pack FILE] [--source-root DIR] [--git] [--diff RANGE | --diff-file PATCH] [--recheck] [-o FILE]\n\nwrite an offline JSON pack for an external privacy-review agent (no AI calls)\n"
        }
        "distill" => {
            "usage: evidex distill [-h] {propose,check-promote,holdout-report} ...\n\npropose shadow-mode candidate rules from history and verify promotion gates\n"
        }
        "lexproof" => {
            "usage: evidex lexproof [-h] {export} ...\n\nwork with Lexproof provenance records for a rule pack\n"
        }
        _ => return write_all(out, ROOT_HELP),
    };
    write_all(out, text)
}

pub fn print_nested_help(cmd: &str, sub: &str, out: &mut impl Write) -> Option<ExitCode> {
    let text = match (cmd, sub) {
        ("plan", "update") => {
            "usage: evidex plan update [-h] --report FILE [--plan FILE]\n\nadd new findings and mark resolved rows in a fix plan\n"
        }
        ("plan", "list") => {
            "usage: evidex plan list [-h] [--plan FILE] [--date DATE]\n\nshow open items in a fix plan\n"
        }
        ("plan", "set") => {
            "usage: evidex plan set [-h] [--plan FILE] [--owner NAME] [--reviewer NAME] [--due DATE] item\n\nset owner, reviewer, or due date on one fix-plan item\n"
        }
        ("plan", "export") => {
            "usage: evidex plan export [-h] [--plan FILE] [--format {csv,github}] [--date DATE] [-o FILE]\n\nexport a fix plan as CSV or GitHub issue JSON\n"
        }
        ("plan", "sync-github") => {
            "usage: evidex plan sync-github [-h] [--plan FILE] --repo OWNER/REPO [--label LABEL] [--token-env VAR] [--date DATE] [--apply]\n\npreview or apply GitHub issue updates for a fix plan\n"
        }
        ("signoff", "start") => {
            "usage: evidex signoff start [-h] --subject FILE --kind {rule_pack,dpia} --title TITLE --roles ROLES --by NAME -o FILE\n\nstart an ordered sign-off record\n"
        }
        ("signoff", "decide") => {
            "usage: evidex signoff decide [-h] --step STEP --by NAME --role ROLE (--approve | --reject) [--note NOTE] file\n\nrecord one sign-off decision\n"
        }
        ("signoff", "check") => {
            "usage: evidex signoff check [-h] file\n\ncheck whether a sign-off record is complete and matches its file\n"
        }
        ("history", "record") => {
            "usage: evidex history record [-h] --inventory FILE [--history FILE] [--by NAME]\n\nappend confirmed facts from an inventory to a hash-chained history file\n"
        }
        ("history", "verify") => {
            "usage: evidex history verify [-h] [--inventory FILE] history\n\nverify a hash-chained confirmation history file\n"
        }
        ("history", "show") => {
            "usage: evidex history show [-h] [--fact FACT] history\n\nshow entries in a confirmation history file\n"
        }
        ("import-findings", "add") => {
            "usage: evidex import-findings add [-h] [--imports FILE] [--on DATE] sarif\n\nimport candidate findings from a SARIF file\n"
        }
        ("import-findings", "link") => {
            "usage: evidex import-findings link [-h] --rule RULE --by NAME --role ROLE [--note NOTE] [--on DATE] [--imports FILE] id\n\nlink an imported finding to a rule\n"
        }
        ("import-findings", "unlink") => {
            "usage: evidex import-findings unlink [-h] [--imports FILE] id\n\nremove a link between an imported finding and a rule\n"
        }
        ("import-findings", "list") => {
            "usage: evidex import-findings list [-h] [--imports FILE]\n\nlist imported findings and their links\n"
        }
        ("distill", "propose") => {
            "usage: evidex distill propose [-h] --history FILE [--inventory FILE] [--answers FILE] [--holdout FILE] [--holdout-cases FILE] [--benchmark FILE] [--allow-empty-holdout] [--pack FILE] [--min-support N] [-o OUT]\n\npropose shadow-mode candidate rules from confirmed history (excludes holdout cases)\n"
        }
        ("distill", "check-promote") => {
            "usage: evidex distill check-promote [-h] --candidate FILE --signoff FILE --history FILE [--holdout-report FILE] [--holdout-cases FILE] [--baseline-rules FILE] [--allow-protection-reduction]\n\nverify holdout recall, semantic precedence, history provenance, and distinct-person signoff\n"
        }
        ("distill", "holdout-report") => {
            "usage: evidex distill holdout-report [-h] --candidate FILE --holdout-cases FILE [-o OUT]\n\nrun a shadow-mode candidate against holdout cases and write a review report\n"
        }
        ("lexproof", "export") => {
            "usage: evidex lexproof export [-h] [--pack FILE] [--source-file FILE] [--online] [--extract {auto,html,text}] [--version VERSION] [--out DIR]\n\nwrite a Lexproof release directory (citations, release) from a rule pack and its source text\n"
        }
        _ => return None,
    };
    Some(write_all(out, text))
}
