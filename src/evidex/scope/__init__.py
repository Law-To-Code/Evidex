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
import re
from dataclasses import dataclass, field
from typing import Any

from evidex.core import data_categories, notice_items
from evidex.discover.findings import UNRESOLVED_CALL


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
            [{"country": "DE", "role": "head_office"}],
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
            ["DE", "FR"],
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
            [{"id": "candidate", "category": "job applicants", "countries": ["DE", "FR"], "is_child_possible": False}],
        ))  # fmt: skip
    if not inv.get("purposes"):
        found = ", ".join(c["id"] for c in inv.get("data_categories", [])) or "none found yet"
        ask(Question(
            "purposes",
            "What does the company use the data for, which data does each purpose use, and what legal reason does it rely on for each, such as consent or a contract?",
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
            "Kinds of data without a period yet: " + "; ".join(f"{cid} ({_hint(cid)})" for cid in no_period) + "."
            + "".join(
                f" Found in code: {j['id']} deletes {', '.join(j.get('data_categories') or j['deletes'])}"
                + (f" after {j['after_days']} days" if j.get("after_days") is not None else "") + "."
                for j in inv.get("deletion_jobs", [])
            ),
        ))  # fmt: skip
    linked = {sid for c in inv.get("data_categories", []) for sid in c.get("stores", [])}
    for store in inv.get("stores", []):
        found = store.get("found_fields") or {}
        unknown_content = store.get("holds_personal_data", True) is None and store["id"] not in linked
        if (
            store.get("region") is None
            or store.get("encryption_at_rest") is None
            or store.get("public") is None
            or (found and store.get("country") is None)
            or unknown_content
        ):
            seen = "; ".join(f"{k}: {v}" for k, v in found.items())
            kind = "database" if "database" in store.get("type", "") else "store"
            ask(Question(
                f"store.{store['id']}",
                f"Where is the {store['id']} {kind} hosted (provider, region and country), is it stored encrypted, and can anyone read it without signing in?"
                + (" Which kinds of data are kept in it?" if unknown_content else ""),
                ("security", "cross_border_transfer"),
                {"type": "postgres", "region": "eu-central-1", "country": "DE", "encryption_at_rest": True, "public": False}
                | ({"data_categories": ["cv_document"]} if unknown_content else {}),
                (f"The infrastructure code shows {seen}. Answer only what is missing or wrong; confirm the rest under confirm_findings." if found else ""),
            ))  # fmt: skip
    ask(Question(
        "other_stores",
        "Where else does the system keep personal data that a database schema does not show, such as file buckets for CVs, backups or spreadsheets? For each: where is it hosted, is it stored encrypted, can anyone read it without signing in, and which kinds of data are in it?",
        ("security", "cross_border_transfer", "retention"),
        [{"id": "cv_bucket", "type": "object_store", "region": "eu-central-1", "country": "DE", "encryption_at_rest": True, "public": False, "data_categories": ["cv_document"]}],
        "List none if there is nowhere else. Use data kinds already found: " + (", ".join(c["id"] for c in inv.get("data_categories", [])) or "none found yet") + "."
        + (" Already found in infrastructure code, so leave out: " + ", ".join(s["id"] for s in inv.get("stores", []) if s.get("found_fields") or (s.get("provenance") or {}).get("source") == "iac") + "." if any(s.get("found_fields") for s in inv.get("stores", [])) else ""),
    ))  # fmt: skip
    code_flows = [
        f for f in inv.get("flows", []) if (f.get("provenance") or {}).get("source") != "user_answer"
    ]
    unresolved = [
        line.split(": ", 1)[1]
        for line in (inv.get("coverage") or {}).get("not_seen", [])
        if line.startswith(UNRESOLVED_CALL + ": ")
    ]
    ask(Question(
        "recipients",
        "Which outside companies or services receive data from the system (for example CV parsing, background checks, e-mail, analytics), in which country, and what legal safeguard covers sending the data there (for example standard contract clauses)?",
        ("cross_border_transfer", "processor_contract", "notice"),
        [{"id": "cv_parser", "to": "CV-parsing SaaS", "data_categories": ["cv_document"], "destination_country": "US", "mechanism": "standard contractual clauses", "derogation_claimed": None}],
        "List none if no outside service receives personal data. Leave mechanism and derogation_claimed empty if there is no arrangement."
        + (" Already found in code, so list only others: " + ", ".join(f"{f['id']} ({f['to']})" for f in code_flows) + "." if code_flows else "")
        + (" The code also calls addresses it could not work out, so please say where these go: " + "; ".join(unresolved) + "." if unresolved else ""),
    ))  # fmt: skip
    for flow in code_flows:
        if not flow.get("destination_country") or "mechanism" not in flow or not flow.get("data_categories"):
            sends = ", ".join(flow.get("data_categories") or []) or "something the reader could not tell"
            ask(Question(
                f"flow.{flow['id']}",
                f"The code sends data to {flow['to']}. Which company runs it, in which country is the data handled, and what legal safeguard covers sending the data there?",
                ("cross_border_transfer", "processor_contract"),
                {"vendor": "CV-parsing vendor", "destination_country": "IN", "mechanism": None, "derogation_claimed": None, "data_categories": flow.get("data_categories") or ["cv_document"]},
                f"Found at {flow['provenance']['locator']}; it appears to send: {sends}. Leave mechanism and derogation_claimed empty if there is no arrangement.",
            ))  # fmt: skip
    code_decisions = [
        d
        for d in inv.get("automated_decisions", [])
        if (d.get("provenance") or {}).get("source") != "user_answer"
    ]
    ask(Question(
        "automated_decisions",
        "Does the system make any decision about a person with no person involved, such as rejecting an application below a score? If so, what goes in and can a person review it?",
        ("automated_decision_making",),
        [{"id": "auto_reject", "component": "screening service", "inputs": ["assessment_result"], "output": "application rejected", "human_review_step": False, "contest_channel": False, "significant_effect": True, "exception_claimed": None}],
        "List none if every decision about a person is made or checked by a person. "
        "contest_channel: can the person give their view and challenge the decision? "
        "significant_effect: does the decision have a legal effect on the person, or affect them as seriously (for example losing a job chance)? "
        "exception_claimed: contract, authorised_by_law, explicit_consent, or empty."
        + (" Already found in code, so list only others: " + ", ".join(d["id"] for d in code_decisions) + "." if code_decisions else ""),
    ))  # fmt: skip
    for d in code_decisions:
        if (
            d.get("significant_effect") is None
            or d.get("contest_channel") is None
            or "exception_claimed" not in d
        ):
            step = (
                "with no human step seen in that branch"
                if d.get("human_review_step") is False
                else "and may involve a person"
            )
            ask(Question(
                f"decision.{d['id']}",
                f"The code at {d['provenance']['locator']} sets {d.get('output')} from a score, {step}. Does this decision affect people seriously, can they give their view and challenge it, and does the company rely on an exception for it?",
                ("automated_decision_making",),
                {"significant_effect": True, "contest_channel": False, "exception_claimed": None},
                "significant_effect: a legal effect, or one as serious, such as losing a job chance. "
                "Add human_review_step: true if a person checks every such decision before it takes effect. "
                "exception_claimed: contract, authorised_by_law, explicit_consent, or empty.",
            ))  # fmt: skip
    if not any(d.get("kind") == "notice" for d in inv.get("documents", [])):
        ask(Question(
            "notice",
            "Where do people read the privacy notice for this system (a link or a file), do they see it before they submit their data, and which of the items below does it contain?",
            ("notice",),
            {"path_or_url": "https://example.com/privacy", "shown_before_submit": True, "items_present": ["controller_identity", "purposes_and_legal_basis"], "already_informed": False},
            "Items: " + "; ".join(f"{i.id} ({i.text})" for i in notice_items().values()) + ". "
            "Answer none if there is no notice. Set already_informed only if people have all this information before the system collects anything."
            + _forms_note(inv),
        ))  # fmt: skip
    leads = findings_to_confirm(inv)
    if leads:
        out.append(Question(
            "confirm_findings",
            "The tool read the code, infrastructure and templates and found the items below. Which of them are wrong?",
            ("security", "cross_border_transfer", "automated_decision_making", "notice", "retention"),
            {"reject": [leads[0].split(": ")[0]]},
            "Answer none if all are right. Every item you do not reject is stored as confirmed by you, and a failure may then rest on it.",
            tuple(leads),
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


def _forms_note(inv: dict[str, Any]) -> str:
    forms = inv.get("collection_points", [])
    if not forms:
        return ""
    parts = []
    for f in forms:
        seen = f.get("notice_link_seen")
        link = (
            f"links to {f['notice_link']}"
            if seen
            else (
                "has no link to a privacy notice"
                if seen is False
                else "may link to a notice in a part the reader could not find"
            )
        )
        parts.append(f"{f['id']} ({f['provenance']['locator']}) {link}")
    return " Forms found in templates: " + "; ".join(parts) + "."


def _unconfirmed(item: dict[str, Any]) -> bool:
    prov = item.get("provenance") or {}
    return prov.get("source") != "user_answer" and not prov.get("confirmed_by")


def _found_items(inv: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(key, what was found, where) for each reader finding a person has not confirmed yet.

    `what` names no file or line, so it stays the same when unrelated lines of a file move, and
    changes when what the reader found changes.
    """
    out = []
    for s in inv.get("stores", []):
        if s.get("found_fields") and not (s.get("confirmed") or {}).get("confirmed_by"):
            out.append((
                f"store:{s['id']}",
                "; ".join(f"{k} {s[k]!r}" for k in s["found_fields"]),
                "; ".join(f"{k} {s[k]!r} ({v})" for k, v in s["found_fields"].items()),
            ))  # fmt: skip
    for f in inv.get("flows", []):
        if _unconfirmed(f):
            out.append((f"flow:{f['id']}", f"the code sends data to {f['to']}", f["provenance"]["locator"]))
    for d in inv.get("automated_decisions", []):
        if _unconfirmed(d):
            step = "no human step seen" if d.get("human_review_step") is False else "a person may be involved"
            out.append((
                f"decision:{d['id']}",
                f"sets {d.get('output')} from a score, {step}",
                d["provenance"]["locator"],
            ))  # fmt: skip
    for j in inv.get("deletion_jobs", []):
        if _unconfirmed(j):
            out.append(
                (f"job:{j['id']}", f"deletes from {', '.join(j['deletes'])}", j["provenance"]["locator"])
            )
    for f in inv.get("collection_points", []):
        if _unconfirmed(f):
            link = {
                True: f"links to {f.get('notice_link')}",
                False: "no link to a privacy notice on the page",
                None: "link not known",
            }[f.get("notice_link_seen")]
            out.append((
                f"form:{f['id']}",
                f"collects {', '.join(f['fields'])}; {link}",
                f["provenance"]["locator"],
            ))  # fmt: skip
    return out


def findings_to_confirm(inv: dict[str, Any]) -> list[str]:
    """One line per reader finding a person has not confirmed yet: 'id: what was found'."""
    return [
        f"{key}: {where}" if key.startswith("store:") else f"{key}: {what} ({where})"
        for key, what, where in _found_items(inv)
    ]


def finding_statements(inv: dict[str, Any]) -> dict[str, str]:
    """Each unconfirmed reader finding as a statement a person can confirm or reject by name,
    such as 'flow:cv_parser: the code sends data to api.example', mapped to its key.

    The statement also names the details a rule may rest on (the kinds of data a flow sends,
    what a decision reads, after how many days a job deletes), so that a confirmation stops
    counting when one of them changes.
    """
    items = {
        **{f"flow:{x['id']}": x for x in inv.get("flows", [])},
        **{f"decision:{x['id']}": x for x in inv.get("automated_decisions", [])},
        **{f"job:{x['id']}": x for x in inv.get("deletion_jobs", [])},
    }
    out = {}
    for key, what, _ in _found_items(inv):
        item = items.get(key) or {}
        extra = []
        if item.get("data_categories"):
            extra.append("data: " + ", ".join(item["data_categories"]))
        if item.get("inputs"):
            extra.append("reads: " + ", ".join(item["inputs"]))
        if item.get("after_days") is not None:
            extra.append(f"after {item['after_days']} days")
        out[f"{key}: {what}" + (f" ({'; '.join(extra)})" if extra else "")] = key
    return out


_LINE = re.compile(r":\d+(?= \(|$)")


def guess_statements(inv: dict[str, Any]) -> dict[str, str]:
    """Each unconfirmed guess from a column or field name as a statement without a line number,
    such as 'db/schema.sql (users.email): contact_details', mapped to its locator."""
    return {
        f"{_LINE.sub('', e['locator'], count=1)}: {cat['id']}": e["locator"]
        for cat in inv.get("data_categories", [])
        for e in cat.get("evidence", [])
        if not e.get("confirmed_by") and e.get("confidence") != "high"
    }


def questions_document(qs: list[Question]) -> dict[str, Any]:
    """A YAML-ready list of questions and an answers template."""
    return {
        "note": (
            "These are questions only a person at the company can answer. Write the answers in a new "
            "YAML file with three parts: answered_by (your name and role), answered_on (today's date, "
            "YYYY-MM-DD) and answers (each question's id, then the answer, shaped like its "
            "example_answer). Then run `evidex discover` again with --answers and that file. The report "
            "names the person in answered_by as the one who confirmed each answer."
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
