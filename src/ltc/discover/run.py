"""Run discovery end to end: collectors, classifier, answers, open questions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ltc._files import load_document
from ltc.discover import Collected
from ltc.discover.build import build_inventory
from ltc.discover.detect import PatternDetector, PresidioDetector, ValueDetector
from ltc.discover.models import read_models
from ltc.discover.sql_ddl import read_ddl
from ltc.discover.sqlite import read_sqlite
from ltc.inventory import validate_inventory
from ltc.scope import Question, apply_answers, questions


def discover(
    name: str,
    ddl: list[str] = (),
    sqlite: list[str] = (),
    models: list[str] = (),
    answers: list[str] = (),
    store: str | None = None,
    sample: int = 0,
    detector: ValueDetector | None = None,
    scanned_on: str | None = None,
    version: str | None = None,
) -> tuple[dict[str, Any], list[Question]]:
    """Return a validated draft inventory and the questions still open."""
    if not (ddl or sqlite or models):
        raise ValueError("give at least one --ddl, --sqlite or --models source")
    if sample and detector is None:
        detector = PatternDetector()
    collected: list[Collected] = []
    collected += [read_ddl(p, store) for p in ddl]
    collected += [read_sqlite(p, store, sample=sample, detector=detector) for p in sqlite]
    collected += [read_models(p, store) for p in models]
    inv = build_inventory(name, collected, scanned_on=scanned_on, version=version)
    if sample:
        inv["coverage"]["collectors_run"] = sorted(
            {*inv["coverage"]["collectors_run"], f"values:{detector.name}"}
        )
    for path in answers:
        inv = apply_answers(inv, load_document(path), Path(path).name)
    open_qs = questions(inv)
    inv["coverage"]["open_questions"] = [q.id for q in open_qs]
    validate_inventory(inv)
    return inv, open_qs


def make_detector(kind: str, model: str | None = None) -> ValueDetector:
    if kind == "presidio":
        return PresidioDetector(model=model)
    return PatternDetector()
