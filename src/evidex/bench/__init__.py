"""Benchmark: run the tool over a made-up system with violations planted on purpose.

A benchmark folder holds the made-up system's files and a `cases.yaml`. Each case starts
from the base answers, replaces the answers it names, runs discovery and evaluation, and is
scored against its labels:

- recall per rule: planted violations the tool caught, out of all planted;
- precision per rule: failed rows that match a planted violation, out of all failed rows;
- unsafe passes: a rule that passed where the label says it should not;
- mismatches: any rule whose result differs from the label.

Cases marked `readers: true` also run the code, infrastructure and template readers over the
system's files, so their answers leave out what the readers find. The readers are scored on
their own as well: each planted violation in `reader_expected` must be found in the file that
holds it, and no finding that points at a violation may come from any other file.

The labels are written by people and say nothing about the law on their own: a lawyer must
review them, as for the rules.
"""

from __future__ import annotations

import copy
import datetime as dt
from pathlib import Path
from typing import Any

from evidex._files import load_document
from evidex.discover.findings import UNRESOLVED_CALL
from evidex.discover.run import discover
from evidex.eval import evaluate
from evidex.inventory import validate_inventory
from evidex.packs import load_pack
from evidex.scope import apply_answers, questions

RESULTS = ("passed", "failed", "needs_review", "not_applicable")


class BenchmarkError(ValueError):
    pass


def load_benchmark(folder: str | Path) -> dict[str, Any]:
    folder = Path(folder)
    bench = load_document(folder / "cases.yaml")
    for key in ("benchmark", "law", "pack", "run_date", "system", "sources", "base_answers", "cases"):
        if key not in bench:
            raise BenchmarkError(f"cases.yaml: missing {key!r}")
    seen: set[str] = set()
    for case in bench["cases"]:
        cid = case.get("id")
        if not cid or cid in seen:
            raise BenchmarkError(f"cases.yaml: case ids must be present and unique, got {cid!r}")
        seen.add(cid)
        bad = {r for r in case.get("expected", {}).values() if r not in RESULTS}
        if bad or not case.get("expected"):
            raise BenchmarkError(f"case {cid}: expected must give a result for every rule")
        for p in case.get("planted", []):
            if p.get("result") not in ("failed", "needs_review") or not p.get("gap_contains"):
                raise BenchmarkError(f"case {cid}: each planted violation needs result and gap_contains")
            if case["expected"].get(p["rule"]) != p["result"]:
                raise BenchmarkError(f"case {cid}: planted {p['rule']} disagrees with expected")
    bench["_folder"] = folder
    return bench


def case_answers(bench: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(bench["base_answers"])
    if case.get("drop_all_answers"):
        doc["answers"] = {}
    for qid in case.get("drop_answers") or []:
        doc["answers"].pop(qid, None)
    doc["answers"].update(copy.deepcopy(case.get("answers") or {}))
    return doc


def _discover(bench: dict[str, Any], readers: bool) -> dict[str, Any]:
    folder: Path = bench["_folder"]
    src = bench["sources"]

    def paths(key: str) -> list[str]:
        return [str(folder / p) for p in src.get(key, [])]

    inv, _ = discover(
        bench["system"]["name"],
        ddl=paths("ddl"),
        sqlite=paths("sqlite"),
        models=paths("models"),
        code=paths("code") if readers else [],
        iac=paths("iac") if readers else [],
        ui=paths("ui") if readers else [],
        store=src.get("store"),
        scanned_on=dt.date.fromisoformat(str(bench["run_date"])).isoformat(),
        version=str(bench["system"].get("version") or ""),
    )
    return inv


def run_case(bench: dict[str, Any], case: dict[str, Any], pack: dict[str, Any], opa: str | None) -> dict:
    folder: Path = bench["_folder"]
    on = dt.date.fromisoformat(str(bench["run_date"]))
    inv = _discover(bench, bool(case.get("readers")))
    answers = case_answers(bench, case)
    if answers["answers"]:
        inv = apply_answers(inv, answers, f"cases.yaml#{case['id']}")
    inv["coverage"]["open_questions"] = [q.id for q in questions(inv)]
    validate_inventory(inv)
    return evaluate(inv, [(pack, folder / bench["pack"])], on=on, opa=opa)


def score_case(case: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    rows = {f["rule_id"]: f for f in report["findings"]}
    planted = []
    for p in case.get("planted", []):
        row = rows.get(p["rule"])
        caught = bool(row and row["result"] == p["result"] and p["gap_contains"] in (row.get("gap") or ""))
        planted.append({**p, "caught": caught, "got": row["result"] if row else None})
    mismatches = {
        rule: {"expected": want, "got": rows[rule]["result"] if rule in rows else None}
        for rule, want in case["expected"].items()
        if rule not in rows or rows[rule]["result"] != want
    }
    return {
        "id": case["id"],
        "results": {r: f["result"] for r, f in rows.items()},
        "planted": planted,
        "mismatches": mismatches,
    }


def summarise(bench: dict[str, Any], scored: list[dict[str, Any]]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    cases = {c["id"]: c for c in bench["cases"]}

    def entry(rule: str) -> dict[str, Any]:
        return rules.setdefault(
            rule,
            {
                "planted": 0,
                "caught": 0,
                "failed_rows": 0,
                "true_failed_rows": 0,
                "unsafe_passes": 0,
                "mismatches": 0,
            },
        )

    for s in scored:
        case = cases[s["id"]]
        planted_failed = {p["rule"] for p in case.get("planted", []) if p["result"] == "failed"}
        for p in s["planted"]:
            e = entry(p["rule"])
            e["planted"] += 1
            e["caught"] += int(p["caught"])
        for rule, result in s["results"].items():
            e = entry(rule)
            if result == "failed":
                e["failed_rows"] += 1
                e["true_failed_rows"] += int(rule in planted_failed)
            if result == "passed" and case["expected"].get(rule) != "passed":
                e["unsafe_passes"] += 1
        for rule in s["mismatches"]:
            entry(rule)["mismatches"] += 1
    for e in rules.values():
        e["recall"] = e["caught"] / e["planted"] if e["planted"] else None
        e["precision"] = e["true_failed_rows"] / e["failed_rows"] if e["failed_rows"] else None
    ok = all(
        (e["recall"] in (None, 1.0))
        and (e["precision"] in (None, 1.0))
        and not e["unsafe_passes"]
        and not e["mismatches"]
        for e in rules.values()
    )
    return {
        "benchmark": bench["benchmark"],
        "law": bench["law"],
        "cases": len(scored),
        "rules": dict(sorted(rules.items())),
        "ok": ok,
        "case_results": scored,
        "labels_reviewed": False,
    }


# What a reader finding says, for the fields that point at a violation.
_ALARMS = {
    "stores": lambda x: x.get("public") is True or x.get("encryption_at_rest") is False,
    "automated_decisions": lambda x: x.get("human_review_step") is False,
    "collection_points": lambda x: x.get("notice_link_seen") is False,
}
_KINDS = {
    "store": "stores",
    "flow": "flows",
    "decision": "automated_decisions",
    "deletion_job": "deletion_jobs",
    "form": "collection_points",
}


def _file(item: dict[str, Any], folder: Path) -> str:
    """The planted file a finding points at, relative to the benchmark folder."""
    notes = list((item.get("found_fields") or {}).values())
    where = (
        notes[0]
        if notes and item.get("provenance", {}).get("source") != "iac"
        else item["provenance"]["locator"]
    )
    path = where.split(":", 1)[0]
    try:
        return Path(path).resolve().relative_to(folder.resolve()).as_posix()
    except ValueError:
        return path


def score_readers(bench: dict[str, Any]) -> dict[str, Any] | None:
    """Score what the readers find in the system's files before anyone answers a question."""
    expected = bench.get("reader_expected")
    if not expected:
        return None
    folder: Path = bench["_folder"]
    inv = _discover(bench, True)
    found = []
    for e in expected:
        items = [x for x in inv.get(_KINDS[e["kind"]], []) if x["id"] == e["id"]]
        item = items[0] if items else None
        ok = bool(item) and _file(item, folder) == e["where"]
        if ok and "field" in e:
            ok = item.get(e["field"]) == e["value"]
        found.append({**e, "found": ok})
    planted_files = {e["where"] for e in expected}
    false_alarms = [
        {"kind": key, "id": x["id"], "where": _file(x, folder)}
        for key, alarm in _ALARMS.items()
        for x in inv.get(key, [])
        if alarm(x) and _file(x, folder) not in planted_files
    ]
    recall = sum(f["found"] for f in found) / len(found)
    listed = {
        _file({"provenance": {"locator": line.split(": ", 1)[1]}}, folder)
        for line in inv["coverage"].get("not_seen", [])
        if line.startswith(UNRESOLVED_CALL + ": ")
    }
    missed = [f for f in bench.get("reader_unresolved", []) if f not in listed]
    return {"expected": found, "recall": recall, "false_alarms": false_alarms, "unresolved_missed": missed}


def run_benchmark(folder: str | Path, opa: str | None = None) -> dict[str, Any]:
    bench = load_benchmark(folder)
    pack = load_pack(bench["_folder"] / bench["pack"])
    scored = [score_case(c, run_case(bench, c, pack, opa)) for c in bench["cases"]]
    out = summarise(bench, scored)
    readers = score_readers(bench)
    if readers is not None:
        out["readers"] = readers
        out["ok"] = (
            out["ok"]
            and readers["recall"] == 1.0
            and not readers["false_alarms"]
            and not readers["unresolved_missed"]
        )
    return out
