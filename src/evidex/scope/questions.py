"""Questions about what the tool cannot see in code or schema."""

from __future__ import annotations

import re
from typing import Any

from evidex.core import data_categories, notice_items
from evidex.discover.findings import UNRESOLVED_CALL
from evidex.scope.models import Question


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
