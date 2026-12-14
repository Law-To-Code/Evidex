"""Benchmark: run the tool over a made-up system with violations planted on purpose.

A benchmark folder holds the made-up system's files and a `cases.yaml`. Each case starts
from the base answers, replaces the answers it names, runs discovery and evaluation, and is
scored against its labels:

- recall per rule: planted violations the tool caught, out of all planted;
- precision per rule: failed rows that match a planted violation, out of all failed rows;
- unsafe passes: a rule that passed where the label says it should not;
- mismatches: any rule whose result differs from the label.

The labels are written by people and say nothing about the law on their own: a lawyer must
review them, as for the rules.
"""

from __future__ import annotations

import copy
import datetime as dt
from pathlib import Path
from typing import Any

from ltc._files import load_document
from ltc.discover.run import discover
from ltc.eval import evaluate
from ltc.inventory import validate_inventory
from ltc.packs import load_pack
from ltc.scope import apply_answers, questions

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
    doc["answers"].update(copy.deepcopy(case.get("answers") or {}))
    return doc


def run_case(bench: dict[str, Any], case: dict[str, Any], pack: dict[str, Any], opa: str | None) -> dict:
    folder: Path = bench["_folder"]
    src = bench["sources"]
    on = dt.date.fromisoformat(str(bench["run_date"]))
    inv, _ = discover(
        bench["system"]["name"],
        ddl=[str(folder / p) for p in src.get("ddl", [])],
        sqlite=[str(folder / p) for p in src.get("sqlite", [])],
        models=[str(folder / p) for p in src.get("models", [])],
        store=src.get("store"),
        scanned_on=on.isoformat(),
        version=str(bench["system"].get("version") or ""),
    )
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


def run_benchmark(folder: str | Path, opa: str | None = None) -> dict[str, Any]:
    bench = load_benchmark(folder)
    pack = load_pack(bench["_folder"] / bench["pack"])
    scored = [score_case(c, run_case(bench, c, pack, opa)) for c in bench["cases"]]
    return summarise(bench, scored)
