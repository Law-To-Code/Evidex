"""Turn an inventory into the input the rules read: facts and law-neutral check results.

Every check returns one of found, missing, unclear or not_run, and says whether the facts
behind it were confirmed by a person. Checks that need a collector this version does not
have (code flows, IaC, traffic, UI, documents) return not_run, never missing.
"""

from __future__ import annotations

from typing import Any

from evidex.core import CheckOutcome, checks

FOUND, MISSING, UNCLEAR, NOT_RUN = (o.value for o in CheckOutcome)
_NONE_WORDS = {
    "",
    "none",
    "none yet",
    "no",
    "nothing",
    "not yet",
    "not set",
    "unknown",
    "n/a",
    "na",
    "manual review only",
}


def _confirmed(prov: dict[str, Any] | None) -> bool:
    return bool(prov and prov.get("confirmed_by"))


def _by(prov: dict[str, Any] | None) -> str | None:
    return (prov or {}).get("confirmed_by") or None


def _ev(item: dict[str, Any], fact_id: str | None = None, field: str | None = None) -> dict[str, Any]:
    """One evidence entry: where the fact was found, which fact, and who confirmed it.

    With `field`, a store points at the line that set that field (such as its ACL) when a
    reader found it there.
    """
    loc, note = item["locator"], None
    found = (item.get("field_locators") or {}).get(field) if field else None
    if found:
        loc, _, note = found.partition(": ")
    out = {"locator": loc, "fact_id": fact_id or item["id"], "confirmed_by": item.get("confirmed_by")}
    if note:
        out["note"] = note
    return out


def _result(outcome: str, confirmed: bool = False, evidence: list[dict] | None = None, **detail: Any) -> dict:
    return {"outcome": outcome, "confirmed": confirmed, "evidence": evidence or [], "detail": detail}


def build_facts(inv: dict[str, Any]) -> dict[str, Any]:
    coverage = inv.get("coverage") or {}
    open_qs = set(coverage.get("open_questions", []))
    answered = set(coverage.get("answered", []))
    org = inv.get("organisation") or {}
    cats = inv.get("data_categories") or []
    store_ids_with_data = {sid for c in cats for sid in c.get("stores", [])}
    stores = [
        {
            "id": s["id"],
            "country": s.get("country"),
            "public": s.get("public"),
            "encryption_at_rest": s.get("encryption_at_rest"),
            "ttl_days": s.get("ttl_days"),
            "holds_personal_data": s.get("holds_personal_data", s["id"] in store_ids_with_data),
            "confirmed": _confirmed(s.get("confirmed")) or _confirmed(s.get("provenance")),
            # the file the store was found in, not the answer that confirmed it
            "locator": (s.get("provenance") or s.get("confirmed") or {}).get("locator", s["id"]),
            "field_locators": s.get("found_fields") or {},
            "confirmed_by": _by(s.get("confirmed")) or _by(s.get("provenance")),
        }
        for s in inv.get("stores") or []
    ]
    flows = [
        {
            "id": f["id"],
            "to": f.get("to"),
            "destination_country": f.get("destination_country"),
            "mechanism": f.get("mechanism"),
            "derogation_claimed": f.get("derogation_claimed"),
            "confirmed": _confirmed(f.get("provenance")),
            "locator": f["provenance"]["locator"],
            "confirmed_by": _by(f.get("provenance")),
        }
        for f in inv.get("flows") or []
    ]
    decisions = [
        {
            "id": d["id"],
            "component": d.get("component"),
            "inputs": d.get("inputs") or [],
            "human_review_step": d.get("human_review_step"),
            "contest_channel": d.get("contest_channel"),
            "significant_effect": d.get("significant_effect"),
            "exception_claimed": d.get("exception_claimed"),
            "confirmed": _confirmed(d.get("provenance")),
            "locator": d["provenance"]["locator"],
            "confirmed_by": _by(d.get("provenance")),
        }
        for d in inv.get("automated_decisions") or []
    ]
    jobs = [
        {
            "id": j["id"],
            "categories": j.get("data_categories") or [],
            "confirmed": _confirmed(j.get("provenance")),
            "locator": j["provenance"]["locator"],
        }
        for j in inv.get("deletion_jobs") or []
    ]
    categories = []
    for c in cats:
        ret = c.get("retention") or {}
        deleted_by = str(ret.get("deleted_by", "")).strip().lower() if ret else ""
        by_job = [j for j in jobs if c["id"] in j["categories"]]
        raw_period = ret.get("period", "")
        categories.append(
            {
                "id": c["id"],
                "stores": list(dict.fromkeys(c.get("stores") or [])),
                "has_period": not isinstance(raw_period, bool)
                and str(raw_period).strip().lower() not in _NONE_WORDS,
                "deletion_named": bool(ret) and "deleted_by" in ret and deleted_by not in _NONE_WORDS,
                # a reader can show that something deletes a category, never that nothing does
                "deletion_found": [j["locator"] for j in by_job],
                "deletion_found_confirmed": bool(by_job) and all(j["confirmed"] for j in by_job),
                "deletion_absent": bool(ret)
                and "deleted_by" in ret
                and deleted_by in _NONE_WORDS
                and not by_job,
                "locator": (ret.get("provenance") or {}).get("locator")
                or (c.get("evidence") or [{}])[0].get("locator", c["id"]),
                "confirmed": _confirmed(ret.get("provenance")),
                "confirmed_by": _by(ret.get("provenance")),
            }
        )
    notices = [d for d in inv.get("documents") or [] if d.get("kind") == "notice"]
    notice = None
    if notices:
        n = notices[0]
        notice = {
            "locator": n["path_or_url"],
            "shown_before_submit": n.get("shown_before_submit"),
            "items_present": n.get("items_present"),
            "already_informed": n.get("already_informed") is True,
            "confirmed": _confirmed(n.get("provenance")),
            "confirmed_by": _by(n.get("provenance")),
        }
    forms = [
        {
            "id": f["id"],
            "link_seen": f.get("notice_link_seen"),
            "confirmed": _confirmed(f.get("provenance")),
            "locator": f["provenance"]["locator"],
            "confirmed_by": _by(f.get("provenance")),
        }
        for f in inv.get("collection_points") or []
    ]
    bases = [str(p.get("lawful_basis_claimed") or "").lower() for p in inv.get("purposes") or []]
    return {
        "open_questions": sorted(open_qs),
        "organisation": {
            "establishment_countries": [e["country"] for e in org.get("establishments") or []],
            "establishments_known": bool(org.get("establishments")),
            "offers_to": org.get("offers_to"),
            "dpo_appointed": org.get("dpo_appointed"),
        },
        "subjects_known": bool(inv.get("data_subjects")),
        "subject_countries": sorted(
            {c for s in inv.get("data_subjects") or [] for c in s.get("countries") or []}
        ),
        "purposes_known": bool(inv.get("purposes")),
        "bases": bases,
        "categories": categories,
        "stores": stores,
        "flows": flows,
        "recipients_known": bool(inv.get("flows")) or "recipients" in answered,
        "decisions": decisions,
        "decisions_known": bool(inv.get("automated_decisions")) or "automated_decisions" in answered,
        "notice": notice,
        "notice_known": notice is not None or "notice" in answered,
        "forms": forms,
        "deletion_jobs": jobs,
    }


def run_checks(facts: dict[str, Any], classes: dict[str, list[str]]) -> dict[str, dict]:
    """Compute every catalogue check this version can answer from the inventory."""
    out = {cid: _result(NOT_RUN) for cid in checks()}
    cats, stores, decisions = facts["categories"], facts["stores"], facts["decisions"]

    # retention
    if cats:
        lacking = [c["id"] for c in cats if not c["has_period"]]
        if not lacking:
            ev = [_ev(c, f"retention.{c['id']}") for c in cats]
            out["retention.period_documented"] = _result(FOUND, all(c["confirmed"] for c in cats), ev)
        else:
            ev = [_ev(c, f"retention.{c['id']}") for c in cats if not c["has_period"]]
            out["retention.period_documented"] = _result(UNCLEAR, False, ev, lacking=lacking)
        absent = [c for c in cats if c["deletion_absent"]]
        named = [c for c in cats if c["deletion_named"] or c["deletion_found"]]
        if absent:
            ev = [_ev(c, f"retention.{c['id']}") for c in absent]
            out["retention.deletion_job"] = _result(
                MISSING, any(c["confirmed"] for c in absent), ev, lacking=[c["id"] for c in absent]
            )
        elif named and len(named) == len(cats):
            ev = [_ev(c, f"retention.{c['id']}") for c in named if c["deletion_named"]]
            ev += [
                {"locator": loc, "fact_id": f"deletion.{c['id']}"}
                for c in named
                for loc in c["deletion_found"]
            ]
            conf = all(
                (c["deletion_named"] and c["confirmed"]) or c["deletion_found_confirmed"] for c in named
            )
            out["retention.deletion_job"] = _result(FOUND, conf, ev)
        else:
            out["retention.deletion_job"] = _result(
                UNCLEAR, lacking=[c["id"] for c in cats if c not in named]
            )
        # Cross-store deletion coverage (can_settle: false — always guides human review).
        # Only per-store evidence (a positive ttl_days, or a single-store category with a
        # deletion job / named deletion) counts as covering a store; multi-store categories
        # with only category-level deletion metadata stay UNCLEAR so secondary stores are
        # never assumed deleted.
        store_map = {s["id"]: s for s in stores}
        pairs = [(c, sid) for c in cats for sid in c.get("stores", [])]
        if pairs:
            covered_ev: list[dict[str, Any]] = []
            missing_pairs: list[str] = []
            missing_ev: list[dict[str, Any]] = []
            missing_confirmed = False
            unclear_pairs: list[str] = []
            unclear_ev: list[dict[str, Any]] = []
            seen_ev: set[tuple[str, str, str | None]] = set()
            all_conf = True

            def _add_ev(bucket: list[dict[str, Any]], entry: dict[str, Any]) -> None:
                key = (
                    str(entry.get("fact_id") or ""),
                    str(entry.get("locator") or ""),
                    entry.get("confirmed_by"),
                )
                if key not in seen_ev:
                    seen_ev.add(key)
                    bucket.append(entry)

            for c, sid in pairs:
                st = store_map.get(sid)
                if st is None:
                    unclear_pairs.append(f"{c['id']}@{sid}")
                    _add_ev(unclear_ev, _ev(c, f"retention.{c['id']}"))
                    continue
                ttl = st.get("ttl_days")
                has_ttl = isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0
                single_store = len(c.get("stores", [])) == 1
                has_job = single_store and bool(c["deletion_found"])
                has_named = single_store and c["deletion_named"]
                if has_ttl or has_job or has_named:
                    pair_conf = True
                    if has_ttl:
                        _add_ev(covered_ev, _ev(st, f"store.{sid}"))
                        pair_conf = pair_conf and st["confirmed"]
                    if has_job:
                        for loc in c["deletion_found"]:
                            _add_ev(covered_ev, {"locator": loc, "fact_id": f"deletion.{c['id']}"})
                        pair_conf = pair_conf and c["deletion_found_confirmed"]
                    if has_named:
                        _add_ev(covered_ev, _ev(c, f"retention.{c['id']}"))
                        pair_conf = pair_conf and c["confirmed"]
                    all_conf = all_conf and pair_conf
                elif c["deletion_absent"]:
                    missing_pairs.append(f"{c['id']}@{sid}")
                    _add_ev(missing_ev, _ev(c, f"retention.{c['id']}"))
                    missing_confirmed = missing_confirmed or c["confirmed"]
                else:
                    unclear_pairs.append(f"{c['id']}@{sid}")
                    _add_ev(unclear_ev, _ev(c, f"retention.{c['id']}"))
            if missing_pairs:
                out["dsr.deletion_reaches_all_stores"] = _result(
                    MISSING,
                    missing_confirmed,
                    missing_ev + unclear_ev,
                    uncovered=missing_pairs + unclear_pairs,
                )
            elif unclear_pairs:
                out["dsr.deletion_reaches_all_stores"] = _result(
                    UNCLEAR, False, unclear_ev, uncovered=unclear_pairs
                )
            else:
                out["dsr.deletion_reaches_all_stores"] = _result(FOUND, all_conf, covered_ev)

    # notice
    n = facts["notice"]
    no_link = [f for f in facts.get("forms", []) if f["link_seen"] is False]
    if n is None:
        if facts["notice_known"]:
            out["notice.shown_before_submit"] = _result(MISSING, True, [], note="no notice")
            out["notice.items_present"] = _result(MISSING, True, [], items=[])
        else:
            out["notice.shown_before_submit"] = _result(UNCLEAR)
            out["notice.items_present"] = _result(UNCLEAR)
    else:
        ev = [_ev({**n, "id": "notice"})]
        sbs = n["shown_before_submit"]
        out["notice.shown_before_submit"] = _result(
            UNCLEAR if sbs is None else FOUND if sbs else MISSING, n["confirmed"], ev
        )
        items = n["items_present"]
        out["notice.items_present"] = (
            _result(UNCLEAR, False, ev) if items is None else _result(FOUND, n["confirmed"], ev, items=items)
        )
    if no_link and not (n is None and facts["notice_known"]):
        # A form whose whole page has no link raises the gap, whatever the notice answer says;
        # only a person rejecting that finding clears it.
        out["notice.shown_before_submit"] = _result(
            MISSING,
            all(f["confirmed"] for f in no_link),
            [_ev(f) for f in no_link],
            forms=[f["id"] for f in no_link],
        )

    # automated decisions
    if decisions:
        ev = [_ev(d) for d in decisions]
        conf = all(d["confirmed"] for d in decisions)
        solely = [d["id"] for d in decisions if d["human_review_step"] is False]
        out["adm.solely_automated_path"] = _result(
            FOUND if solely else MISSING,
            conf,
            [e for e in ev if e["fact_id"] in solely] if solely else ev,
            decisions=solely,
        )
        out["adm.human_review_step"] = _tri([d["human_review_step"] for d in decisions], conf, ev)
        out["adm.contest_channel"] = _tri([d["contest_channel"] for d in decisions], conf, ev)
        special = set(classes.get("special_categories", [])) | set(classes.get("criminal_data", []))
        hits = sorted({i for d in decisions for i in d["inputs"] if i in special})
        using = [e for e, d in zip(ev, decisions, strict=True) if set(d["inputs"]) & special]
        out["adm.special_category_inputs"] = _result(
            FOUND if hits else MISSING, conf, using if hits else ev, categories=hits
        )
    elif facts["decisions_known"]:
        out["adm.solely_automated_path"] = _result(MISSING, True)

    # security
    held = [s for s in stores if s["holds_personal_data"]]
    if held:
        conf = all(s["confirmed"] for s in held)
        ev = [_ev(s, field="public") for s in held]
        public = [s["id"] for s in held if s["public"] is True]
        if public:
            out["sec.public_buckets"] = _result(
                FOUND, conf, [e for e in ev if e["fact_id"] in public], stores=public
            )
        elif all(s["public"] is False for s in held):
            out["sec.public_buckets"] = _result(MISSING, conf, ev)
        else:
            out["sec.public_buckets"] = _result(
                UNCLEAR, False, [e for e, s in zip(ev, held, strict=True) if s["public"] is None]
            )
        enc = [s["encryption_at_rest"] for s in held]
        out["sec.encryption_at_rest"] = _tri(
            enc,
            conf,
            [_ev(s, field="encryption_at_rest") for s in held],
            lacking=[s["id"] for s in held if s["encryption_at_rest"] is not True],
        )

    # transfers
    located = [s for s in stores if s["country"]]
    if located:
        out["xfer.store_region"] = _result(
            FOUND if len(located) == len(stores) else UNCLEAR,
            all(s["confirmed"] for s in located),
            [_ev(s, field="country") for s in located],
        )
    flows = facts["flows"]
    if flows:
        ev = [_ev(f) for f in flows]
        conf = all(f["confirmed"] for f in flows)
        out["xfer.vendor_country"] = _tri([bool(f["destination_country"]) or None for f in flows], conf, ev)
        lacking = [f["id"] for f in flows if not f["mechanism"]]
        out["xfer.mechanism_recorded"] = _result(
            MISSING if lacking else FOUND,
            conf,
            [e for e in ev if e["fact_id"] in lacking] if lacking else ev,
            lacking=lacking,
        )
    elif facts["recipients_known"]:
        out["xfer.vendor_country"] = _result(MISSING, True)
    return out


def _tri(values: list, confirmed: bool, evidence: list[dict], **detail: Any) -> dict:
    """found if every value is True, missing if any is False, else unclear.

    `evidence` has one entry per value; the result keeps the entries its outcome rests on:
    the False ones for missing, the unknown ones for unclear, all of them for found.
    """
    if any(v is False for v in values):
        return _result(
            MISSING, confirmed, [e for e, v in zip(evidence, values, strict=True) if v is False], **detail
        )
    if values and all(v is True for v in values):
        return _result(FOUND, confirmed, evidence, **detail)
    return _result(UNCLEAR, False, [e for e, v in zip(evidence, values, strict=True) if v is None], **detail)
