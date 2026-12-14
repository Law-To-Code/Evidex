"""Scoping and short questions: what the tool cannot see in code or schema.

`questions(inventory)` lists what is still unknown, worded without naming any law. Each
question has an id, the core obligation types it feeds, and an example answer. The user
answers in a YAML file; `apply_answers` writes each answer into the inventory as a fact with
source `user_answer`, the name of whoever answered and the date, so a rule can rely on it.

A question goes away once it is answered. Unanswered questions are kept in
`coverage.open_questions`, and a rule that needs one of them goes to review.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from ltc.core import data_categories, notice_items


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    feeds: tuple[str, ...]  # core obligation types this answer is needed for
    example: Any
    note: str = ""
    about: tuple[str, ...] = field(default_factory=tuple)  # locators the question is about


def _hint(cat_id: str) -> str:
    cat = data_categories().get(cat_id)
    return cat.question_hint if cat else cat_id.replace("_", " ")


def questions(inv: dict[str, Any]) -> list[Question]:
    """Return the questions still open for this inventory, in a fixed order."""
    org = inv.get("organisation") or {}
    out: list[Question] = []

    def ask(q: Question) -> None:
        if q.id not in set(inv.get("coverage", {}).get("answered", [])):
            out.append(q)

    if not org.get("establishments"):
        ask(Question(
            "org.establishments",
            "In which countries does the company have an office or legal entity, and is each the head office, a branch or a subsidiary?",
            ("lawful_basis", "cross_border_transfer"),
            [{"country": "VN", "role": "head_office"}],
            "Use two-letter country codes.",
        ))  # fmt: skip
    if not org.get("role"):
        ask(Question(
            "org.role",
            "For this system, does the company decide why and how the data is used (controller), act on a client's instructions (processor), or both?",
            ("lawful_basis", "processor_contract", "records_of_processing"),
            "controller",
        ))  # fmt: skip
    if "offers_to" not in org:
        ask(Question(
            "org.offers_to",
            "Which countries does the company aim this service at on purpose, for example with job ads, a language version or local currency?",
            ("lawful_basis",),
            ["VN", "TH", "DE"],
            "List none if it aims at no country outside its own.",
        ))  # fmt: skip
    if not org.get("headcount_band"):
        ask(
            Question(
                "org.headcount_band",
                "How many people does the company employ?",
                ("records_of_processing", "dpo"),
                "50-249",
            )
        )
    if "dpo_appointed" not in org:
        ask(Question(
            "org.dpo_appointed",
            "Has the company named a data protection officer, and if so, how can people reach them?",
            ("dpo", "notice"),
            {"appointed": True, "contact": "dpo@example.com"},
        ))  # fmt: skip
    if not inv.get("data_subjects"):
        ask(Question(
            "data_subjects",
            "Whose data does the system hold, in which countries do they live, and could any of them be under 18?",
            ("children_data", "lawful_basis", "cross_border_transfer"),
            [{"id": "candidate", "category": "job applicants", "countries": ["VN", "TH", "DE"], "is_child_possible": False}],
        ))  # fmt: skip
    if not inv.get("purposes"):
        found = ", ".join(c["id"] for c in inv.get("data_categories", [])) or "none found yet"
        ask(Question(
            "purposes",
            "What does the company use the data for, which data does each purpose use, and on what ground does it rely for each?",
            ("lawful_basis", "consent", "notice", "records_of_processing"),
            [{"id": "recruitment", "description": "assessing applications", "lawful_basis_claimed": "consent", "data_categories": ["name", "cv_document"]}],
            f"Data categories found: {found}.",
        ))  # fmt: skip
    no_period = [c["id"] for c in inv.get("data_categories", []) if not c.get("retention")]
    if no_period:
        out.append(Question(
            "retention",
            "How long does the company keep each kind of data below, and what deletes it when that time is up?",
            ("retention", "data_subject_rights", "notice"),
            {cid: {"period": "6 months after the application is closed", "deleted_by": "nightly cleanup job"} for cid in no_period[:2]},
            "Kinds of data without a period yet: " + "; ".join(f"{cid} ({_hint(cid)})" for cid in no_period) + ".",
        ))  # fmt: skip
    for store in inv.get("stores", []):
        if (
            store.get("region") is None
            or store.get("encryption_at_rest") is None
            or store.get("public") is None
        ):
            ask(Question(
                f"store.{store['id']}",
                f"Where is the {store['id']} database hosted (provider, region and country), is it encrypted at rest, and can anyone read it without signing in?",
                ("security", "cross_border_transfer"),
                {"type": "postgres", "region": "eu-central-1", "country": "DE", "encryption_at_rest": True, "public": False},
            ))  # fmt: skip
    ask(Question(
        "other_stores",
        "Where else does the system keep personal data that a database schema does not show, such as file buckets for CVs, backups or spreadsheets? For each: where is it hosted, is it encrypted at rest, can anyone read it without signing in, and which kinds of data are in it?",
        ("security", "cross_border_transfer", "retention"),
        [{"id": "cv_bucket", "type": "object_store", "region": "eu-central-1", "country": "DE", "encryption_at_rest": True, "public": False, "data_categories": ["cv_document"]}],
        "List none if there is nowhere else. Use data kinds already found: " + (", ".join(c["id"] for c in inv.get("data_categories", [])) or "none found yet") + ".",
    ))  # fmt: skip
    if not inv.get("flows"):
        ask(Question(
            "recipients",
            "Which outside companies or services receive data from the system (for example CV parsing, background checks, e-mail, analytics), in which country, and under what transfer arrangement?",
            ("cross_border_transfer", "processor_contract", "notice"),
            [{"id": "cv_parser", "to": "CV-parsing SaaS", "data_categories": ["cv_document"], "destination_country": "US", "mechanism": "standard contractual clauses", "derogation_claimed": None}],
            "List none if no outside service receives personal data. Leave mechanism and derogation_claimed empty if there is no arrangement.",
        ))  # fmt: skip
    if not inv.get("automated_decisions"):
        ask(Question(
            "automated_decisions",
            "Does the system make any decision about a person with no human involved, such as rejecting an application below a score? If so, what goes in and can a person review it?",
            ("automated_decision_making",),
            [{"id": "auto_reject", "component": "screening service", "inputs": ["assessment_result"], "output": "application rejected", "human_review_step": False, "contest_channel": False, "significant_effect": True, "exception_claimed": None}],
            "List none if every decision about a person is made or checked by a person. "
            "contest_channel: can the person give their view and challenge the decision? "
            "significant_effect: does the decision have a legal effect on the person, or affect them as seriously (for example losing a job chance)? "
            "exception_claimed: contract, authorised_by_law, explicit_consent, or empty.",
        ))  # fmt: skip
    if not any(d.get("kind") == "notice" for d in inv.get("documents", [])):
        ask(Question(
            "notice",
            "Where do people read the privacy notice for this system (a link or a file), do they see it before they submit their data, and which of the items below does it contain?",
            ("notice",),
            {"path_or_url": "https://example.com/privacy", "shown_before_submit": True, "items_present": ["controller_identity", "purposes_and_legal_basis"], "already_informed": False},
            "Items: " + "; ".join(f"{i.id} ({i.text})" for i in notice_items().values()) + ". "
            "Answer none if there is no notice. Set already_informed only if people have all this information before the system collects anything.",
        ))  # fmt: skip
    guesses = [
        f"{e['locator']}: {_hint(cat['id'])}"
        for cat in inv.get("data_categories", [])
        for e in cat.get("evidence", [])
        if not e.get("confirmed_by") and e.get("confidence") != "high"
    ]
    if guesses:
        out.append(Question(
            "confirm_categories",
            "These guesses come from column names only. Which of them are wrong?",
            ("sensitive_data",),
            {"reject": [guesses[0].split(": ")[0]]},
            "Answer none if all are right. Every guess you do not reject is stored as confirmed.",
            tuple(guesses),
        ))  # fmt: skip
    return out


def questions_document(qs: list[Question]) -> dict[str, Any]:
    """A YAML-ready list of questions and an answers template."""
    return {
        "note": (
            "Answer in a separate file with answered_by, answered_on and answers: {question id: answer}. "
            "Answers are stored as facts confirmed by the person named in answered_by."
        ),
        "questions": [
            {
                "id": q.id,
                "question": q.text,
                "needed_for": list(q.feeds),
                **({"note": q.note} if q.note else {}),
                **({"about": list(q.about)} if q.about else {}),
                "example_answer": q.example,
            }
            for q in qs
        ],
    }


class AnswerError(ValueError):
    pass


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


def apply_answers(inv: dict[str, Any], answers_doc: dict[str, Any], answers_path: str) -> dict[str, Any]:
    """Return a copy of the inventory with the answers written in as confirmed facts."""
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
            for key in ("type", "region", "country", "encryption_at_rest", "ttl_days", "public"):
                if key in value:
                    store[key] = value[key]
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


def _confirm(inv: dict[str, Any], reject: set[str], who: str) -> None:
    """Drop the evidence a person rejected and mark the rest as confirmed by them."""
    known = {e["locator"] for c in inv.get("data_categories", []) for e in c.get("evidence", [])}
    unknown = reject - known
    if unknown:
        raise AnswerError(f"confirm_categories: unknown locators {sorted(unknown)}")
    kept = []
    for cat in inv.get("data_categories", []):
        evidence = [
            {**e, "confirmed_by": e.get("confirmed_by") or who}
            for e in cat.get("evidence", [])
            if e["locator"] not in reject  # a person ruled it out; a collector never can
        ]
        if evidence:
            kept.append({**cat, "evidence": evidence})
    inv["data_categories"] = kept
