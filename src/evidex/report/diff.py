"""Compare two reports: what changed between two runs of Evidex.

The diff reads two JSON reports (old, then new) and lists, rule by rule, what changed: rules
that now fail, rules that no longer fail, rows that moved to or from review, and changes in
the evidence, the gap or the question for a lawyer. It also compares what each run could
not see (blind spots, checks not run, open questions) and says plainly when the two reports
are hard to compare: a different text of the law, a different version of the tool, or a
different system.

A rule that is in the old report and missing from the new one is listed as gone, never as
fixed: nobody checked it, so its result is unknown.
"""

from __future__ import annotations

from typing import Any

from evidex.core import ANSWERS, check_question

DIFF_VERSION = 1

# Worse is a move up this scale. Passed and not applicable are both "nothing to do".
_RANK = {"passed": 0, "not_applicable": 0, "needs_review": 1, "failed": 2}
_WORDS = {
    "passed": "passed",
    "failed": "failed",
    "needs_review": "needs review",
    "not_applicable": "does not apply",
    None: "not in the report",
}
FAIL_ON = ("new-failures", "worse", "any-change")


def _run_side(report: dict[str, Any]) -> dict[str, Any]:
    run = report["run"]
    return {
        "date": run["date"],
        "tool_version": run["tool_version"],
        "inventory_hash": run["inventory_hash"],
        "system": dict(report.get("system") or {}),
        "packs": {
            p["id"]: {
                "version_of_text": p["version_of_text"],
                "sign_off_status": p["sign_off_status"],
                "currency_status": (p.get("currency") or {}).get("status"),
            }
            for p in run["packs"]
        },
    }


def _evidence_key(e: dict[str, Any]) -> str:
    return e["locator"] if not e.get("fact_id") else f"{e['fact_id']} ({e['locator']})"


def _finding_details(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """What changed inside a row, in plain words. Empty when nothing a reader would notice did."""
    out: list[str] = []
    for key, label in (
        ("gap", "What is wrong or missing"),
        ("review_question", "Question for a lawyer"),
        ("not_applicable_reason", "Why it does not apply"),
    ):
        a, b = old.get(key), new.get(key)
        if a != b:
            if a and b:
                out.append(f"{label} changed: was {a!r}, now {b!r}")
            elif b:
                out.append(f"{label}: {b!r}")
            else:
                out.append(f"{label} no longer given (was {a!r})")
    if old.get("article") != new.get("article"):
        out.append(f"Article changed: was {old.get('article')}, now {new.get('article')}")
    if old.get("citation_status") != new.get("citation_status"):
        out.append(f"Quote check changed: was {old.get('citation_status')}, now {new.get('citation_status')}")
    if old.get("pack_signed_off") != new.get("pack_signed_off"):
        state = "signed off by a lawyer" if new.get("pack_signed_off") else "not signed off"
        out.append(f"Rule is now {state}")
    acc_a = (old.get("accepted_risk") or {}).get("status")
    acc_b = (new.get("accepted_risk") or {}).get("status")
    if acc_a != acc_b:
        word = {None: "none", "lapsed": "lapsed (facts changed)"}
        out.append(f"Accepted risk: was {word.get(acc_a, acc_a)}, now {word.get(acc_b, acc_b)}")
    old_ev = {_evidence_key(e): e for e in old.get("evidence", [])}
    new_ev = {_evidence_key(e): e for e in new.get("evidence", [])}
    for k in sorted(new_ev.keys() - old_ev.keys()):
        out.append(f"New evidence: {k}")
    for k in sorted(old_ev.keys() - new_ev.keys()):
        out.append(f"Evidence no longer used: {k}")
    for k in sorted(old_ev.keys() & new_ev.keys()):
        a, b = old_ev[k].get("confirmed_by"), new_ev[k].get("confirmed_by")
        if a != b:
            if b and not a:
                out.append(f"Now confirmed by {b}: {k}")
            elif a and not b:
                out.append(f"No longer confirmed by a person (was {a}): {k}")
            else:
                out.append(f"Confirmed by {b} (was {a}): {k}")
        elif old_ev[k].get("excerpt") != new_ev[k].get("excerpt"):
            out.append(f"Evidence text changed: {k}")
    old_checks = {c["id"]: c["outcome"] for c in old.get("checks", [])}
    new_checks = {c["id"]: c["outcome"] for c in new.get("checks", [])}
    for cid in sorted(old_checks.keys() | new_checks.keys()):
        a, b = old_checks.get(cid), new_checks.get(cid)
        if a != b:
            was = ANSWERS.get(a, a) if a else "not asked"
            now = ANSWERS.get(b, b) if b else "not asked"
            out.append(f"{check_question(cid)} Was: {was}. Now: {now}.")
    return out


def _direction(old: str | None, new: str | None) -> str:
    if new is None:
        return "unknown"
    before = _RANK[old] if old else 0
    after = _RANK[new]
    return "worse" if after > before else "better" if after < before else "same"


def _change_kind(old: str | None, new: str | None) -> str:
    if old is None:
        return "new_failure" if new == "failed" else "new_review" if new == "needs_review" else "new_rule"
    if new is None:
        return "gone"
    if old == new:
        return "details_changed"
    if new == "failed":
        return "new_failure"
    if old == "failed":
        return "no_longer_failed"
    if new == "needs_review":
        return "new_review"
    if old == "needs_review":
        return "review_settled"
    return "result_changed"


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """The differences between two valid reports, as a plain dictionary (see FAIL_ON for CI)."""
    a, b = _run_side(old), _run_side(new)
    notes: list[str] = []

    packs: list[dict[str, Any]] = []
    for pid in sorted(a["packs"].keys() | b["packs"].keys()):
        pa, pb = a["packs"].get(pid), b["packs"].get(pid)
        entry: dict[str, Any] = {"id": pid, "old": pa, "new": pb, "changes": []}
        if pa is None:
            entry["changes"].append("law checked only in the new run")
        elif pb is None:
            entry["changes"].append("law not checked in the new run")
            notes.append(
                f"{pid} was not checked in the new run, so its rules are listed as gone, not as fixed."
            )
        else:
            if pa["version_of_text"] != pb["version_of_text"]:
                entry["changes"].append("different text of the law")
                notes.append(
                    f"The two runs used different texts of {pid}: old {pa['version_of_text']!r}, new "
                    f"{pb['version_of_text']!r}. A row may have changed because the law or its rules "
                    "changed, not the system."
                )
            if pa["sign_off_status"] != pb["sign_off_status"]:
                entry["changes"].append(f"sign-off: {pa['sign_off_status']} -> {pb['sign_off_status']}")
            if pa["currency_status"] != pb["currency_status"]:
                entry["changes"].append(
                    f"pack up to date: {pa['currency_status'] or 'not recorded'} -> "
                    f"{pb['currency_status'] or 'not recorded'}"
                )
        packs.append(entry)

    if a["tool_version"] != b["tool_version"]:
        notes.append(
            f"The runs used different versions of Evidex ({a['tool_version']} and {b['tool_version']}). "
            "Some changes may come from the tool, not the system."
        )
    name_a, name_b = a["system"].get("name"), b["system"].get("name")
    if name_a != name_b:
        notes.append(f"These reports are about different systems: {name_a!r} and {name_b!r}.")
    if a["date"] > b["date"]:
        notes.append(
            f"The old report ({a['date']}) is dated after the new one ({b['date']}). "
            "Check that the files are in the right order: old first, then new."
        )

    scope = []
    old_scope = {s["pack"]: s for s in old["scope_decisions"]}
    new_scope = {s["pack"]: s for s in new["scope_decisions"]}
    for pid in sorted(old_scope.keys() & new_scope.keys()):
        if old_scope[pid]["applies"] != new_scope[pid]["applies"]:
            scope.append(
                {
                    "pack": pid,
                    "old": old_scope[pid]["applies"],
                    "new": new_scope[pid]["applies"],
                    "reason": new_scope[pid].get("reason"),
                }
            )

    old_rows = {f["rule_id"]: f for f in old["findings"]}
    new_rows = {f["rule_id"]: f for f in new["findings"]}
    for r in new.get("renamed_rules") or []:
        old_id, new_id = r["from"], r["to"]
        if old_id in old_rows and old_id not in new_rows and new_id in new_rows and new_id not in old_rows:
            old_rows[new_id] = old_rows.pop(old_id)
            notes.append(
                f"Rule {old_id} was renamed to {new_id} on {r['date']}; "
                "the two rows are compared as one rule."
            )
    changes: list[dict[str, Any]] = []
    unchanged = 0
    for rid in sorted(old_rows.keys() | new_rows.keys()):
        fo, fn = old_rows.get(rid), new_rows.get(rid)
        ro, rn = (fo or {}).get("result"), (fn or {}).get("result")
        details = _finding_details(fo, fn) if fo and fn else []
        if fo and fn and ro == rn and not details:
            unchanged += 1
            continue
        row = fn or fo
        item: dict[str, Any] = {
            "rule_id": rid,
            "law": row["law"],
            "article": row["article"],
            "core_obligation": row["core_obligation"],
            "change": _change_kind(ro, rn),
            "direction": _direction(ro, rn),
            "old_result": ro,
            "new_result": rn,
            "details": details,
        }
        if fn and fn.get("gap"):
            item["gap"] = fn["gap"]
        if fo and fo.get("gap") and ro == "failed" and rn != "failed":
            item["old_gap"] = fo["gap"]
        if fn and fn.get("review_question") and rn == "needs_review":
            item["review_question"] = fn["review_question"]
        if rn is None:
            pack_still_run = rid.split("/", 1)[0] in b["packs"]
            item["why_gone"] = (
                "the rule is no longer in the rule pack" if pack_still_run else "the law was not checked"
            )
        changes.append(item)

    if changes and a["inventory_hash"] == b["inventory_hash"]:
        notes.append(
            "The inventory is the same in both runs, so every change comes from the rule pack, "
            "the tool or the run date, not from the system."
        )

    coverage = _coverage_diff(old["coverage"], new["coverage"])
    summary = {
        law: {"old": old["summary_by_law"].get(law), "new": new["summary_by_law"].get(law)}
        for law in sorted(old["summary_by_law"].keys() | new["summary_by_law"].keys())
    }
    counts = {
        k: sum(1 for c in changes if c["change"] == k)
        for k in (
            "new_failure",
            "no_longer_failed",
            "new_review",
            "review_settled",
            "result_changed",
            "details_changed",
            "new_rule",
            "gone",
        )
    }
    return {
        "diff_version": DIFF_VERSION,
        "old": {k: a[k] for k in ("date", "tool_version", "inventory_hash", "system")},
        "new": {k: b[k] for k in ("date", "tool_version", "inventory_hash", "system")},
        "same_inventory": a["inventory_hash"] == b["inventory_hash"],
        "notes": notes,
        "packs": packs,
        "scope_changes": scope,
        "findings": changes,
        "unchanged_rules": unchanged,
        "counts": counts,
        "worse": sum(1 for c in changes if c["direction"] == "worse"),
        "coverage": coverage,
        "summary_by_law": summary,
    }


def _coverage_diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("not_seen", "checks_not_run", "open_questions"):
        a, b = set(old.get(key) or []), set(new.get(key) or [])
        if a != b:
            out[key] = {"added": sorted(b - a), "removed": sorted(a - b)}

    def spots(cov: dict[str, Any]) -> dict[str, tuple[str, set[str]]]:
        return {s["reader"]: (s["name"], set(s["cannot_see"])) for s in cov.get("blind_spots") or []}

    sa, sb = spots(old), spots(new)
    readers = []
    for reader in sorted(sa.keys() | sb.keys()):
        if reader not in sa:
            readers.append(
                {"reader": reader, "name": sb[reader][0], "change": "reader ran only in the new run"}
            )
        elif reader not in sb:
            readers.append(
                {"reader": reader, "name": sa[reader][0], "change": "reader did not run in the new run"}
            )
        elif sa[reader][1] != sb[reader][1]:
            readers.append(
                {
                    "reader": reader,
                    "name": sb[reader][0],
                    "change": "what it cannot see changed",
                    "added": sorted(sb[reader][1] - sa[reader][1]),
                    "removed": sorted(sa[reader][1] - sb[reader][1]),
                }
            )
    if readers:
        out["blind_spots"] = readers
    return out


def has_changes(diff: dict[str, Any]) -> bool:
    return bool(
        diff["findings"]
        or diff["scope_changes"]
        or diff["coverage"]
        or any(p["changes"] for p in diff["packs"])
    )


def should_fail(diff: dict[str, Any], fail_on: str | None) -> bool:
    """For CI: does the diff meet the --fail-on condition?"""
    if fail_on is None:
        return False
    if fail_on == "new-failures":
        return diff["counts"]["new_failure"] > 0
    if fail_on == "worse":
        return diff["worse"] > 0
    if fail_on == "any-change":
        return has_changes(diff)
    raise ValueError(f"unknown --fail-on value {fail_on!r}; use one of {', '.join(FAIL_ON)}")


# ------------------------------------------------------------------ text views

_SECTIONS = (
    ("new_failure", "Now failing"),
    ("new_review", "Now need a person to review"),
    ("no_longer_failed", "No longer failing"),
    ("review_settled", "No longer need review"),
    ("result_changed", "Result changed"),
    ("new_rule", "New rules"),
    ("gone", "Gone from the new report (result unknown, not fixed)"),
    ("details_changed", "Same result, different details"),
)


def _row_line(c: dict[str, Any]) -> str:
    move = f"{_WORDS[c['old_result']]} -> {_WORDS[c['new_result']]}"
    if c["change"] == "details_changed":
        move = _WORDS[c["new_result"]]
    return f"{c['rule_id']} (Art {c['article']}): {move}"


def _row_extra(c: dict[str, Any]) -> list[str]:
    lines = []
    said = " ".join(c["details"])
    if c["change"] in ("new_failure", "result_changed") and c.get("gap") and c["gap"] not in said:
        lines.append(f"What is wrong: {c['gap']}")
    if c.get("old_gap"):
        lines.append(f"Was wrong: {c['old_gap']}")
    if c["change"] == "new_review" and c.get("review_question") and c["review_question"] not in said:
        lines.append(f"Question for a lawyer: {c['review_question']}")
    if c.get("why_gone"):
        lines.append(f"Why: {c['why_gone']}")
    lines.extend(d for d in c["details"] if not (c.get("old_gap") and d.endswith(f"(was {c['old_gap']!r})")))
    return lines


def _headline(diff: dict[str, Any]) -> str:
    n = diff["counts"]
    if not has_changes(diff):
        return "No changes between the two reports."
    parts = [
        f"{n['new_failure']} rule(s) now fail",
        f"{n['no_longer_failed']} no longer fail",
        f"{n['new_review']} now need review",
    ]
    rest = sum(v for k, v in n.items() if k not in ("new_failure", "no_longer_failed", "new_review"))
    if rest:
        parts.append(f"{rest} other change(s)")
    return ", ".join(parts) + "."


def to_text(diff: dict[str, Any]) -> str:
    o, n = diff["old"], diff["new"]
    lines = [
        f"Comparing {o['system'].get('name', 'system')} on {o['date']} (old) with "
        f"{n['system'].get('name', 'system')} on {n['date']} (new).",
        _headline(diff),
    ]
    lines.append(
        "Inventory: the same in both runs."
        if diff["same_inventory"]
        else "Inventory: changed between the runs."
    )
    for note in diff["notes"]:
        lines.append(f"note: {note}")
    for p in diff["packs"]:
        if p["changes"]:
            lines.append(f"Law {p['id']}: {'; '.join(p['changes'])}")
    for s in diff["scope_changes"]:
        lines.append(f"Law {s['pack']} applies: {s['old']} -> {s['new']} ({s['reason']})")
    for kind, title in _SECTIONS:
        rows = [c for c in diff["findings"] if c["change"] == kind]
        if not rows:
            continue
        lines.append("")
        lines.append(f"{title}:")
        for c in rows:
            lines.append(f"  {_row_line(c)}")
            lines.extend(f"      {x}" for x in _row_extra(c))
    cov = diff["coverage"]
    if cov:
        lines.append("")
        lines.append("What the runs could not see:")
        labels = {
            "not_seen": "not looked at",
            "checks_not_run": "check not run",
            "open_questions": "open question",
        }
        for key, label in labels.items():
            for x in (cov.get(key) or {}).get("added", []):
                lines.append(f"  + {label}: {x}")
            for x in (cov.get(key) or {}).get("removed", []):
                lines.append(f"  - {label}: {x}")
        for r in cov.get("blind_spots", []):
            lines.append(f"  {r['name']}: {r['change']}")
            lines.extend(f"    + cannot see: {x}" for x in r.get("added", []))
            lines.extend(f"    - cannot see: {x}" for x in r.get("removed", []))
    lines.append("")
    lines.append("Counts by law (failed / needs review / passed / does not apply):")
    for law, s in diff["summary_by_law"].items():
        lines.append(f"  {law}: {_counts(s['old'])} -> {_counts(s['new'])}")
    lines.append(f"Rules with no change: {diff['unchanged_rules']}.")
    return "\n".join(lines) + "\n"


def _counts(c: dict[str, int] | None) -> str:
    if not c:
        return "not checked"
    return f"{c['failed']} / {c['needs_review']} / {c['passed']} / {c['not_applicable']}"


def _code_md(text: Any) -> str:
    """Wrap text in a CommonMark code span that cannot be broken by embedded backticks."""
    s = str(text).replace("\r", " ").replace("\n", " ")
    if not s:
        return ""
    longest = 0
    run = 0
    for ch in s:
        if ch == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    fence = "`" * (longest + 1)
    pad = " " if s.startswith(("`", " ")) or s.endswith(("`", " ")) else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _md(text: Any) -> str:
    """Make a value safe to put in Markdown: no HTML, no table breaks, no links."""
    s = str(text)
    for ch in ("\\", "`", "*", "_", "[", "]", "<", ">", "|", "#"):
        s = s.replace(ch, "\\" + ch)
    return s.replace("\r", " ").replace("\n", " ")


def to_markdown(diff: dict[str, Any]) -> str:
    """For a pull request comment or a CI job summary."""
    o, n = diff["old"], diff["new"]
    lines = [
        "## Evidex: what changed",
        "",
        f"{_md(o['system'].get('name', 'system'))} on {_md(o['date'])} (old) compared with "
        f"{_md(n['system'].get('name', 'system'))} on {_md(n['date'])} (new). **{_md(_headline(diff))}**",
        "",
        "Inventory: " + ("the same in both runs." if diff["same_inventory"] else "changed between the runs."),
    ]
    for note in diff["notes"]:
        lines.append(f"> **Note:** {_md(note)}")
    for p in diff["packs"]:
        if p["changes"]:
            lines.append(f"- Law {_code_md(p['id'])}: {_md('; '.join(p['changes']))}")
    for s in diff["scope_changes"]:
        lines.append(f"- Law {_code_md(s['pack'])} applies: {_md(s['old'])} → {_md(s['new'])}")
    for kind, title in _SECTIONS:
        rows = [c for c in diff["findings"] if c["change"] == kind]
        if not rows:
            continue
        lines += ["", f"### {title}", ""]
        for c in rows:
            lines.append(f"- {_md(_row_line(c))}")
            lines.extend(f"  - {_md(x)}" for x in _row_extra(c))
    if diff["coverage"]:
        lines += ["", "### What the runs could not see", ""]
        for key, cov in diff["coverage"].items():
            if key == "blind_spots":
                for r in cov:
                    lines.append(f"- {_md(r['name'])}: {_md(r['change'])}")
                continue
            for x in cov["added"]:
                lines.append(f"- added ({_md(key)}): {_md(x)}")
            for x in cov["removed"]:
                lines.append(f"- removed ({_md(key)}): {_md(x)}")
    lines += ["", "| Law | Old | New |", "|---|---|---|"]
    for law, s in diff["summary_by_law"].items():
        lines.append(f"| {_md(law)} | {_counts(s['old'])} | {_counts(s['new'])} |")
    lines += ["", "Counts are failed / needs review / passed / does not apply. This is evidence for a person "
              "to review, not legal advice."]  # fmt: skip
    return "\n".join(lines) + "\n"


# Public names for `evidex run`, which writes the same headline and escapes text the same way.
headline = _headline
md_escape = _md
