"""Write answers into the inventory as confirmed facts."""

from __future__ import annotations

import copy
from typing import Any

from evidex.core import notice_items
from evidex.scope.models import AnswerError
from evidex.scope.questions import (
    _unconfirmed,
    finding_statements,
    findings_to_confirm,
    guess_statements,
)


def _prov(qid: str, answers_path: str, by: str) -> dict[str, Any]:
    return {
        "source": "user_answer",
        "locator": f"{answers_path}#{qid}",
        "collector": "questionnaire",
        "confidence": "high",
        "confirmed_by": by,
    }


def _none(value: Any) -> bool:
    return value in (None, "none", "None", [], {})


def apply_answers(
    inv: dict[str, Any],
    answers_doc: dict[str, Any],
    answers_path: str,
    *,
    listed_only: bool = False,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Return a copy of the inventory with the answers written in as confirmed facts.

    `confirm_findings` and `confirm_categories` take two forms. The short form (`none`, or
    `{reject: [...]}`) confirms every item not rejected, including items the person never saw
    because a reader found them after the answer was written. The listed form
    (`{confirm: [...], reject: [...]}`) names each statement it confirms or rejects, as
    `finding_statements` and `guess_statements` word them, and leaves every other item open.
    With `listed_only` (used by `evidex run`), the short form confirms nothing and a note says
    why. Listed statements that match nothing are noted in `notes`, not treated as errors.
    """
    by = str(answers_doc.get("answered_by") or "").strip()
    on = str(answers_doc.get("answered_on") or "").strip()
    if not by or not on:
        raise AnswerError("the answers file needs answered_by and answered_on")
    who = f"{by} ({on})"
    inv = copy.deepcopy(inv)
    org = inv.setdefault("organisation", {})
    answered = set(inv.setdefault("coverage", {}).get("answered", []))
    stores = {s["id"]: s for s in inv.get("stores", [])}

    for qid, value in (answers_doc.get("answers") or {}).items():
        prov = _prov(qid, answers_path, who)
        cats = {c["id"]: c for c in inv.get("data_categories", [])}
        if qid == "org.establishments":
            org["establishments"] = [
                {"country": e["country"], **({"role": e["role"]} if e.get("role") else {})} for e in value
            ]
        elif qid == "org.role":
            org["role"] = value
        elif qid == "org.offers_to":
            org["offers_to"] = [] if _none(value) else list(value)
        elif qid == "org.headcount_band":
            org["headcount_band"] = str(value)
        elif qid == "org.dpo_appointed":
            if isinstance(value, dict):
                org["dpo_appointed"] = bool(value.get("appointed"))
                if value.get("contact"):
                    org["dpo_contact"] = str(value["contact"])
            else:
                org["dpo_appointed"] = bool(value)
        elif qid == "data_subjects":
            inv["data_subjects"] = list(value)
        elif qid == "purposes":
            inv["purposes"] = list(value)
        elif qid == "retention":
            for cid, period in (value or {}).items():
                cat = cats.get(cid)
                if cat is None:
                    raise AnswerError(f"retention: no data category {cid!r} in the inventory")
                period = period if isinstance(period, dict) else {"period": str(period)}
                cat["retention"] = {
                    **{k: str(v) for k, v in period.items()},
                    "provenance": _prov(f"retention.{cid}", answers_path, who),
                }
        elif qid.startswith("store."):
            store = stores.get(qid.split(".", 1)[1])
            if store is None:
                raise AnswerError(f"{qid}: no such store in the inventory")
            found = store.get("found_fields") or {}
            for key in (
                "type",
                "region",
                "country",
                "encryption_at_rest",
                "ttl_days",
                "public",
                "holds_personal_data",
            ):
                if key in value:
                    store[key] = value[key]
                    found.pop(key, None)  # the person's answer replaces what a reader found
            kinds = list(value.get("data_categories") or [])
            unknown = [c for c in kinds if c not in cats]
            if unknown:
                raise AnswerError(f"{qid}: no data category {unknown} in the inventory")
            for cid in kinds:
                if store["id"] not in cats[cid].setdefault("stores", []):
                    cats[cid]["stores"].append(store["id"])
            if kinds and "holds_personal_data" not in value:
                store["holds_personal_data"] = True
            if found:
                store["found_fields"] = found  # reader facts still wait for confirm_findings
            else:
                store.pop("found_fields", None)
                store["confirmed"] = prov
        elif qid == "other_stores":
            for item in [] if _none(value) else value:
                sid = str(item.get("id") or "")
                if not sid or sid in stores:
                    raise AnswerError(f"other_stores: each store needs a new id, got {sid!r}")
                kinds = list(item.get("data_categories") or [])
                unknown = [c for c in kinds if c not in cats]
                if unknown:
                    raise AnswerError(f"other_stores/{sid}: no data category {unknown} in the inventory")
                keys = ("region", "country", "encryption_at_rest", "ttl_days", "public")
                store = {
                    "id": sid,
                    "type": str(item.get("type") or "other"),
                    **{k: item[k] for k in keys if k in item},
                }
                store.update(provenance=prov, confirmed=prov)
                inv.setdefault("stores", []).append(store)
                stores[sid] = store
                for cid in kinds:
                    cats[cid].setdefault("stores", []).append(sid)
        elif qid == "recipients":
            flows = inv.setdefault("flows", [])
            for item in [] if _none(value) else value:
                flows.append({"from": "app", **item, "provenance": prov})
        elif qid.startswith("flow."):
            flow = next((f for f in inv.get("flows", []) if f["id"] == qid.split(".", 1)[1]), None)
            if flow is None:
                raise AnswerError(f"{qid}: no such flow in the inventory")
            unknown = [c for c in value.get("data_categories") or [] if c not in cats]
            if unknown:
                raise AnswerError(f"{qid}: no data category {unknown} in the inventory")
            for key in (
                "vendor",
                "destination_country",
                "mechanism",
                "derogation_claimed",
                "data_categories",
            ):
                if key in value:
                    flow[key] = value[key]
        elif qid.startswith("decision."):
            dec = next(
                (d for d in inv.get("automated_decisions", []) if d["id"] == qid.split(".", 1)[1]), None
            )
            if dec is None:
                raise AnswerError(f"{qid}: no such decision in the inventory")
            for key in (
                "significant_effect",
                "contest_channel",
                "exception_claimed",
                "human_review_step",
                "inputs",
                "output",
            ):
                if key in value:
                    dec[key] = value[key]
        elif qid == "confirm_findings":
            if _listed(value):
                statements = finding_statements(inv)
                confirm, reject = _pick(value, statements, f"{answers_path}#{qid}", notes)
                _confirm_findings(inv, reject, who, prov, only=confirm)
            elif listed_only:
                _note_short_form(notes, answers_path, qid)
                continue
            else:
                reject = set() if _none(value) else set((value or {}).get("reject", []))
                _confirm_findings(inv, reject, who, prov)
            stores = {st["id"]: st for st in inv.get("stores", [])}
        elif qid == "automated_decisions":
            decisions = inv.setdefault("automated_decisions", [])
            for item in [] if _none(value) else value:
                decisions.append({**item, "provenance": prov})
        elif qid == "notice":
            if not _none(value):
                unknown = set(value.get("items_present") or []) - set(notice_items())
                if unknown:
                    raise AnswerError(f"notice: unknown items {sorted(unknown)}")
                doc = {"kind": "notice", "path_or_url": str(value.get("path_or_url") or "not given")}
                for key in ("shown_before_submit", "already_informed"):
                    if key in value:
                        doc[key] = value[key]
                if "items_present" in value:
                    doc["items_present"] = list(value["items_present"] or [])
                inv.setdefault("documents", []).append({**doc, "provenance": prov})
        elif qid == "confirm_categories":
            if _listed(value):
                statements = guess_statements(inv)
                confirm, reject = _pick(value, statements, f"{answers_path}#{qid}", notes)
                _confirm(inv, reject, who, only=confirm)
            elif listed_only:
                _note_short_form(notes, answers_path, qid)
                continue
            else:
                reject = set() if _none(value) else set((value or {}).get("reject", []))
                _confirm(inv, reject, who)
        else:
            raise AnswerError(f"{qid}: unknown question id")
        org.setdefault("answered", {"by": by, "on": on})
        answered.add(qid)

    if not org:
        inv.pop("organisation")
    inv["coverage"]["answered"] = sorted(answered)
    return inv


def apply_answers_carefully(
    inv: dict[str, Any], answers_doc: Any, answers_path: str, notes: list[str]
) -> dict[str, Any]:
    """Apply the answers one question at a time, for runs nobody watches (`evidex run`).

    An answer that no longer fits the system (a flow that is gone, a data kind no longer found)
    or that is not shaped as its question asks is left out and noted, instead of stopping the
    run; its question stays open, so a person is asked again. Confirmations count only in the
    listed form, see `apply_answers`.
    """
    from evidex.inventory import validate_inventory

    if not isinstance(answers_doc, dict):
        raise AnswerError("the answers file must be a mapping with answered_by, answered_on and answers")
    if (
        not str(answers_doc.get("answered_by") or "").strip()
        or not str(answers_doc.get("answered_on") or "").strip()
    ):
        raise AnswerError("the answers file needs answered_by and answered_on")
    answers = answers_doc.get("answers") or {}
    if not isinstance(answers, dict):
        raise AnswerError("answers must be a mapping of question ids to answers")
    for qid, value in answers.items():
        one = {**answers_doc, "answers": {qid: value}}
        try:
            got = apply_answers(inv, one, answers_path, listed_only=True, notes=notes)
            validate_inventory(got)
        except (AnswerError, TypeError, AttributeError, KeyError, ValueError) as exc:
            why = (
                str(exc)
                if isinstance(exc, AnswerError)
                else "the answer is not shaped like the question's example"
            )
            notes.append(f"{answers_path}#{qid}: not used: {why}")
            continue
        inv = got
    return inv


def _listed(value: Any) -> bool:
    return isinstance(value, dict) and "confirm" in value


def _pick(
    value: dict[str, Any], statements: dict[str, str], where: str, notes: list[str] | None
) -> tuple[set[str], set[str]]:
    """The keys a listed answer confirms and rejects. Statements that match nothing found now
    (the item is gone, or what was found changed) are noted and left out."""
    picked: dict[str, set[str]] = {}
    for part in ("confirm", "reject"):
        given = value.get(part) or []
        if not isinstance(given, list):
            raise AnswerError(f"{where}: {part} must be a list of statements")
        picked[part] = {statements[str(x)] for x in given if str(x) in statements}
        stale = [str(x) for x in given if str(x) not in statements]
        if stale and notes is not None:
            notes.extend(
                f"{where}: not used, because the tool no longer finds exactly this "
                f"(it is gone, or what was found changed): {x}"
                for x in stale
            )
    both = picked["confirm"] & picked["reject"]
    if both:
        raise AnswerError(f"{where}: confirmed and rejected at once: {sorted(both)}")
    return picked["confirm"], picked["reject"]


def _note_short_form(notes: list[str] | None, answers_path: str, qid: str) -> None:
    if notes is not None:
        notes.append(
            f"{answers_path}#{qid}: not used, because it is in the short form (none, or reject "
            "only), which would also confirm anything found after it was written. List what you "
            f"confirm instead: {qid}: {{confirm: [...], reject: [...]}} (answers-needed.yaml "
            "lists the statements)"
        )


def _confirm_findings(
    inv: dict[str, Any], reject: set[str], who: str, prov: dict[str, Any], only: set[str] | None = None
) -> None:
    """Remove the reader findings a person rejected and mark the rest as confirmed by them
    (with `only`, just the findings it names)."""
    known = {line.split(": ", 1)[0] for line in findings_to_confirm(inv)}
    unknown = reject - known
    if unknown:
        raise AnswerError(f"confirm_findings: unknown items {sorted(unknown)}")
    kept_stores = []
    for st in inv.get("stores", []):
        if f"store:{st['id']}" in reject:
            answered = st.get("holds_personal_data") is not None or (st.get("confirmed") or {}).get(
                "confirmed_by"
            )
            if (st.get("provenance") or {}).get("source") == "iac" and not answered:
                for cat in inv.get("data_categories", []):
                    cat["stores"] = [x for x in cat.get("stores", []) if x != st["id"]]
                continue  # the store came only from the reader: a person ruled it out
            for key in st.pop("found_fields", {}):
                st.pop(key, None)  # a person ruled the reader out, so the fact is unknown again
        elif (
            st.get("found_fields")
            and not (st.get("confirmed") or {}).get("confirmed_by")
            and (only is None or f"store:{st['id']}" in only)
        ):
            st["confirmed"] = prov
        kept_stores.append(st)
    inv["stores"] = kept_stores
    for key, prefix in (
        ("flows", "flow"),
        ("automated_decisions", "decision"),
        ("deletion_jobs", "job"),
        ("collection_points", "form"),
    ):
        items = []
        for item in inv.get(key, []):
            if f"{prefix}:{item['id']}" in reject and _unconfirmed(item):
                continue
            if _unconfirmed(item) and (only is None or f"{prefix}:{item['id']}" in only):
                item["provenance"] = {**item["provenance"], "confirmed_by": who}
            items.append(item)
        if key in inv:
            inv[key] = items


def _confirm(inv: dict[str, Any], reject: set[str], who: str, only: set[str] | None = None) -> None:
    """Drop the evidence a person rejected and mark the rest as confirmed by them (with `only`,
    just the evidence whose locators it names)."""
    known = {e["locator"] for c in inv.get("data_categories", []) for e in c.get("evidence", [])}
    unknown = reject - known
    if unknown:
        raise AnswerError(f"confirm_categories: unknown locators {sorted(unknown)}")
    kept = []
    for cat in inv.get("data_categories", []):
        evidence = [
            {**e, "confirmed_by": e.get("confirmed_by") or who} if only is None or e["locator"] in only else e
            for e in cat.get("evidence", [])
            if e["locator"] not in reject  # a person ruled it out; a collector never can
        ]
        if evidence:
            kept.append({**cat, "evidence": evidence})
    inv["data_categories"] = kept
