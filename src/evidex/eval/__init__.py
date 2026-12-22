"""Evaluator: runs a pack's rules over an inventory and writes the JSON report.

The law-neutral checks are computed in Python (`evidex.eval.facts`). Each pack's legal logic
lives in its own Rego file and runs in Open Policy Agent. The results are then combined in
one fixed order, here and not in the Rego, so no pack can change it:

1. not_applicable if the rule does not apply to these facts;
2. failed if the rule's failure holds and every check it rests on is confirmed by a person;
   a failure on unconfirmed facts becomes needs_review;
3. needs_review if any judgement or unknown fact is reported, or a needed check returned
   unclear or not_run;
4. passed only if the rule has a passed_if, the Rego says it passes, and nothing above fired.

A rule that reaches none of these goes to needs_review: the tool never passes by default.
"""

from __future__ import annotations

import atexit
import contextlib
import copy
import datetime as dt
import json
import os
import shutil
import subprocess  # nosec B404 - runs only the OPA program, with a list of arguments, never a shell
import tempfile
from functools import cache
from pathlib import Path
from typing import Any

from evidex import __version__
from evidex._canon import legacy_sha256_of, sha256_of
from evidex.core import (
    blind_spots_for,
    check_question,
    checks_a_failure_touches,
    country_label,
    country_names,
    describe_check,
    notice_items,
)
from evidex.eval.facts import NOT_RUN, UNCLEAR, build_facts, run_checks
from evidex.packs import is_signed_off, rego_path
from evidex.packs.currency import other_versions, pack_currency
from evidex.packs.law_status import DRAFT_REASON, is_draft, law_status
from evidex.packs.regime import regime_summary
from evidex.renames import pack_renames
from evidex.report import READING_RULES, validate_report
from evidex.report.ids import add_ids


class EvaluationError(RuntimeError):
    pass


class OpaMissing(EvaluationError):
    pass


def _opa_on_path() -> str | None:
    """`opa` from PATH, but never from the current folder unless PATH lists it.

    On Windows, a program lookup also tries the current folder first, so an `opa.exe`
    inside a project you are checking could run instead of the real OPA.
    """
    found = shutil.which("opa")
    if not found:
        return None
    folder = Path(found).resolve().parent
    on_path = {Path(p).resolve() for p in os.environ.get("PATH", "").split(os.pathsep) if p}
    if folder == Path.cwd().resolve() and folder not in on_path:
        return None
    return found


def find_opa(explicit: str | None = None) -> str:
    """The OPA binary: --opa, then EVIDEX_OPA, then `opa` on PATH, then the copy `evidex get-opa` saved."""
    from evidex.setup import opa_install_path

    saved = opa_install_path()
    for candidate in (explicit, os.environ.get("EVIDEX_OPA"), _opa_on_path(), str(saved)):
        if candidate and Path(candidate).is_file():
            return str(candidate)
    if explicit:
        raise OpaMissing(f"There is no OPA program at {explicit}. Check the path you gave with --opa.")
    raise OpaMissing(
        "OPA (Open Policy Agent), the program that runs the rules, was not found. "
        "Run `evidex get-opa` to download it. Or install OPA 1.x yourself and put it on PATH, "
        "pass --opa PATH, or set EVIDEX_OPA."
    )


# OPA built-in functions a rule pack may not use: they reach the network or read the
# environment (where secrets such as API keys often live). Rules only need the inventory.
BLOCKED_BUILTINS = frozenset({"http.send", "net.lookup_ip_addr", "opa.runtime"})


@cache
def _capabilities(opa: str) -> str:
    """A capabilities file for this OPA without the blocked built-ins. Written once per run."""
    proc = subprocess.run(  # nosec B603 - fixed arguments, no shell
        [opa, "capabilities", "--current"], capture_output=True, text=True, check=False, timeout=60
    )
    if proc.returncode != 0:
        raise EvaluationError(f"OPA could not list its capabilities: {proc.stderr.strip()}")
    caps = json.loads(proc.stdout)
    caps["builtins"] = [b for b in caps["builtins"] if b["name"] not in BLOCKED_BUILTINS]
    fd, path = tempfile.mkstemp(prefix="evidex-opa-capabilities-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(caps, f)
    atexit.register(_remove_quietly, path)  # leave nothing behind in the temp folder
    return path


def _remove_quietly(path: str) -> None:
    with contextlib.suppress(OSError):
        os.remove(path)


def run_rego(
    rego: Path, package: str, data: dict[str, Any], opa: str, *, timeout: float | None = 60
) -> dict[str, Any]:
    query = f"data.{package}.result"
    args = [opa, "eval", "--format", "json", "--stdin-input", "--capabilities", _capabilities(opa)]
    try:
        proc = subprocess.run(  # nosec B603 - list of arguments, no shell; the input goes through stdin
            [*args, "--data", str(rego.resolve()), query],
            input=json.dumps(data),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise EvaluationError(f"OPA timed out after {timeout}s on {rego}") from exc
    if proc.returncode != 0:
        raise EvaluationError(f"OPA failed on {rego}: {proc.stderr.strip() or proc.stdout.strip()}")
    out = json.loads(proc.stdout)
    try:
        return out["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError) as exc:
        raise EvaluationError(f"{rego} gave no value for {query}") from exc


def package_name(pack_id: str) -> str:
    return "evidex.packs." + pack_id.replace("-", "_")


def inventory_hash(inv: dict[str, Any]) -> str:
    return sha256_of(inv)


def inventory_hash_matches(inv: dict[str, Any], recorded: str) -> bool:
    """Does the inventory give the recorded hash? Hashes from before `canonical_bytes` still count."""
    return recorded in (sha256_of(inv), legacy_sha256_of(inv))


def _in_force(pack: dict[str, Any], on: dt.date) -> bool:
    start, end = pack["pack"].get("effective_from"), pack["pack"].get("effective_to")
    as_date = lambda v: v if isinstance(v, dt.date) else dt.date.fromisoformat(str(v))  # noqa: E731
    return (start is None or as_date(start) <= on) and (end is None or on <= as_date(end))


def display_names(inv: dict[str, Any]) -> dict[str, str]:
    """Readable names for ids and codes, used only in the messages a rule writes."""
    names = {code: country_label(code) for code in country_names()}
    names.update({i.id: i.text for i in notice_items().values()})
    for cat in inv.get("data_categories", []):
        names.setdefault(cat["id"], cat["id"].replace("_", " "))
    return names


def evaluate_pack(
    inv: dict[str, Any], pack: dict[str, Any], pack_path: str | Path, opa: str
) -> tuple[dict[str, Any], list[dict[str, Any]], set[str]]:
    """Return the scope decision, one finding per rule, and the checks this run could not do."""
    rego = rego_path(pack, pack_path)
    if rego is None or not rego.is_file():
        raise EvaluationError(f"pack {pack['pack']['id']} has no Rego file (pack.rego)")
    classes = {k: v["categories"] for k, v in (pack.get("category_classes") or {}).items()}
    facts = build_facts(inv)
    checks = run_checks(facts, classes)
    rego_input = {
        "facts": facts,
        "checks": checks,
        "rules": {r["id"]: {"parameters": r.get("parameters") or {}} for r in pack["rules"]},
        "classes": classes,
        "names": display_names(inv),
    }
    out = run_rego(rego, package_name(pack["pack"]["id"]), rego_input, opa)
    decisions = out.get("rules", {})
    scope = {"pack": pack["pack"]["id"], **out["scope"]}
    signed = is_signed_off(pack)
    shaky, draft = shaky_checks(inv), is_draft(pack)
    findings, not_run = [], set()
    for rule in pack["rules"]:
        if rule["id"] not in decisions:
            raise EvaluationError(f"{rego} gives no decision for rule {rule['id']}")
        finding = combine(
            rule, decisions[rule["id"]], checks, pack["pack"]["id"], signed, shaky=shaky, draft=draft
        )
        if scope["applies"] == "no":
            finding = {
                **_base(rule, pack["pack"]["id"], signed),
                "result": "not_applicable",
                "evidence": [],
                "not_applicable_reason": "The law does not apply: " + scope["reason"],
            }
        elif scope["applies"] == "needs_review":
            note = "Whether this law applies at all is still open; see the scope decision."
            finding["coverage_note"] = " ".join(x for x in (note, finding.get("coverage_note")) if x)
        not_run |= {c for c in rule["checks"] if checks[c]["outcome"] == NOT_RUN}
        findings.append(finding)
    return scope, findings, not_run


def _base(rule: dict[str, Any], law: str, signed: bool) -> dict[str, Any]:
    return {
        "rule_id": rule["id"],
        "law": law,
        "article": rule["citation"]["article"],
        "core_obligation": rule["core_obligation"],
        "citation_status": rule["citation"]["verified"],
        "pack_signed_off": signed,
    }


def _evidence(
    check_ids: list[str], checks: dict[str, dict], about: list[str] | None = None
) -> list[dict[str, Any]]:
    """The evidence behind the given checks, once per file line and fact.

    `about` (from the rule's decision) keeps only the facts a failure is about, so a row does
    not list, say, a recipient in the EEA under a transfer failure.
    """
    seen: dict[tuple, dict[str, Any]] = {}
    out = []
    for cid in check_ids:
        for e in checks[cid]["evidence"]:
            if about and e.get("fact_id") not in about:
                continue
            note = f" ({e['note']})" if e.get("note") else ""
            line = describe_check(cid, checks[cid]["outcome"])
            if note:
                line = line[:-1] + note + "."
            key = (e["locator"], e.get("fact_id"))
            if key in seen:  # one row per file line and fact, listing every check it backs
                if line not in seen[key]["excerpt"]:
                    seen[key]["excerpt"] += " " + line
                continue
            entry = {k: v for k, v in e.items() if k != "note" and v is not None}
            entry["excerpt"] = line
            seen[key] = entry
            out.append(entry)
    if about and not out:
        return _evidence(check_ids, checks)
    return out


def combine(
    rule: dict[str, Any],
    decision: dict[str, Any],
    checks: dict[str, dict],
    law: str,
    signed: bool,
    *,
    shaky: dict[str, list[str]] | None = None,
    draft: bool = False,
) -> dict[str, Any]:
    """Apply the fixed order to one rule's Rego decision, then two limits no pack can lift.

    `shaky` maps a check to the readers that failed to read something it rests on: a row that
    would pass on such a check goes to review, because the pass could rest on what was missed.
    With `draft`, the pack is built on a draft law: nothing passes, and the row says so.
    """
    finding = _combine(rule, decision, checks, law, signed)
    if rule.get("cards"):
        finding["cards"] = copy.deepcopy(rule["cards"])
    if finding["result"] == "not_applicable":
        return finding
    finding["not_assessed"] = list(rule.get("does_not_assess") or [])
    readers = sorted({r for c in rule["checks"] for r in (shaky or {}).get(c, [])})
    if finding["result"] == "passed" and readers:
        finding = _to_review(
            finding,
            rule,
            "This would pass, but a reader could not read part of the system ("
            + ", ".join(readers)
            + "), so the pass could rest on what it missed. The read failures are listed in the report.",
        )
    if draft:
        if finding["result"] == "passed":
            finding = _to_review(finding, rule, DRAFT_REASON)
        elif finding["result"] == "failed":
            finding["gap"] = "Against the draft text: " + finding["gap"]
        else:
            finding["review_reasons"] = [*finding.get("review_reasons", []), DRAFT_REASON]
        finding["against_draft"] = True
    return finding


def _to_review(finding: dict[str, Any], rule: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        **finding,
        "result": "needs_review",
        "gap": None,
        "review_question": rule["evaluate"].get("review_question")
        or "What does a lawyer conclude on these facts?",
        "review_reasons": [reason],
    }


def shaky_checks(inv: dict[str, Any]) -> dict[str, list[str]]:
    """For each check, the readers whose failed reads it rests on (see blind_spots.yaml)."""
    out: dict[str, set[str]] = {}
    for failure in (inv.get("coverage") or {}).get("read_failures") or []:
        for check in checks_a_failure_touches(failure["reader"]):
            out.setdefault(check, set()).add(failure["reader"])
    return {c: sorted(r) for c, r in out.items()}


def _combine(
    rule: dict[str, Any], decision: dict[str, Any], checks: dict[str, dict], law: str, signed: bool
) -> dict[str, Any]:
    """Apply the fixed order to one rule's Rego decision."""
    evaluate = rule["evaluate"]
    base = _base(rule, law, signed)
    rule_checks = rule["checks"]
    not_run = [c for c in rule_checks if checks[c]["outcome"] == NOT_RUN]
    unclear = [c for c in rule_checks if checks[c]["outcome"] == UNCLEAR]
    base["checks"] = [{"id": c, "outcome": checks[c]["outcome"]} for c in rule_checks]
    base["coverage_note"] = (
        "This version cannot check yet: " + " ".join(check_question(c) for c in not_run) if not_run else None
    )

    if not decision["applies"]:
        return {
            **base,
            "result": "not_applicable",
            "evidence": [],
            "not_applicable_reason": decision["not_applicable_reason"],
        }

    gaps = list(decision["gaps"])
    review = list(decision["review"])
    failed_on = decision["failed_on"]
    if failed_on:
        unconfirmed = [c for c in failed_on if not checks[c]["confirmed"]]
        if not unconfirmed:
            return {
                **base,
                "result": "failed",
                "evidence": _evidence(failed_on, checks, decision.get("about")),
                "gap": " ".join(gaps) or evaluate.get("gap") or "The rule's failure condition holds.",
                "review_question": None,
                # Judgements that remain once the failure is fixed, so the lawyer sees them now.
                "review_reasons": review,
            }
        review.insert(
            0,
            "This would be a failure, but it rests on findings nobody has confirmed yet: "
            + " ".join(check_question(c) for c in unconfirmed),
        )

    passed_on = decision["passed_on"]
    if "passed_if" in evaluate and passed_on and not review and not unclear and not not_run:
        return {
            **base,
            "result": "passed",
            "evidence": _evidence(passed_on, checks),
            "gap": None,
            "review_question": None,
        }

    if not review:
        open_checks = unclear + not_run
        review = (
            ["The tool could not answer these questions: " + " ".join(check_question(c) for c in open_checks)]
            if open_checks
            else []
        )
    return {
        **base,
        "result": "needs_review",
        "evidence": _evidence(rule_checks, checks),
        "gap": " ".join(gaps) or None,
        "review_question": evaluate.get("review_question") or "What does a lawyer conclude on these facts?",
        "review_reasons": review,
    }


def evaluate(
    inv: dict[str, Any],
    packs: list[tuple[dict[str, Any], str | Path]],
    *,
    on: dt.date | None = None,
    opa: str | None = None,
    max_source_age: int | None = None,
) -> dict[str, Any]:
    """Run every pack over the inventory and return a report that validates against its schema.

    Each pack in run.packs carries a currency block: whether the pack may be out of date on
    the run date (max_source_age, in days, overrides the pack's own review period).
    """
    on = on or dt.date.today()
    binary = find_opa(opa)
    scopes, findings, not_run = [], [], set()
    for pack, path in packs:
        if not _in_force(pack, on):
            raise EvaluationError(f"pack {pack['pack']['id']} is not in force on {on.isoformat()}")
        scope, rows, missed = evaluate_pack(inv, pack, path, binary)
        scopes.append(scope)
        findings.extend(add_ids(r) for r in rows)
        not_run |= missed
    coverage = inv.get("coverage") or {}
    summary: dict[str, dict[str, int]] = {}
    for f in findings:
        counts = summary.setdefault(
            f["law"], {"passed": 0, "failed": 0, "needs_review": 0, "not_applicable": 0}
        )
        counts[f["result"]] += 1
    report = {
        "reading_rules": list(READING_RULES),
        "run": {
            "tool_version": __version__,
            "packs": [
                {
                    "id": p["pack"]["id"],
                    "version_of_text": p["pack"]["version_of_text"],
                    "sign_off_status": "signed_off" if is_signed_off(p) else "not_signed_off",
                    "currency": pack_currency(
                        p, on, max_age_days=max_source_age, other_versions=other_versions(path)
                    ),
                    "law_status": law_status(p, on),
                }
                for p, path in packs
            ],
            "inventory_hash": inventory_hash(inv),
            "date": on.isoformat(),
        },
        "system": {k: str(v) for k, v in (inv.get("system") or {}).items()},
        "scope_decisions": scopes,
        "findings": findings,
        "coverage": {
            "not_seen": list(coverage.get("not_seen", [])),
            "open_questions": list(coverage.get("open_questions", [])),
            "checks_not_run": sorted(not_run),
            "blind_spots": blind_spots_for(list(coverage.get("collectors_run", []))),
            "scans": copy.deepcopy(coverage.get("scans", [])),
            "read_failures": copy.deepcopy(coverage.get("read_failures", [])),
        },
        "summary_by_law": summary,
    }
    if inv.get("web_checks"):
        report["web_checks"] = copy.deepcopy(inv["web_checks"])
    laws = {p["pack"]["id"]: regime_summary(p) for p, _ in packs if regime_summary(p)}
    if laws:
        report["laws"] = laws
    renames = [r for p, _ in packs for r in pack_renames(p)]
    if renames:
        report["renamed_rules"] = renames
    validate_report(report)
    return report
