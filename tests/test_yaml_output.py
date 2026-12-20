"""`dump_yaml` writes the same bytes as `yaml.safe_dump`, with the C dumper only where checked."""

from __future__ import annotations

import yaml

from evidex._files import dump_yaml

OPTIONS = {"sort_keys": False, "allow_unicode": True, "width": 100}


def test_ascii_documents_match_safe_dump():
    doc = {
        "name": "HireFlow",
        "values": ["candidate", "CV: 2026", "a 'quote'", 'a "quote"', "back\\slash", "long " * 30],
        "nested": {"empty": "", "n": 7, "ok": True, "none": None, "ratio": 0.5},
    }
    assert dump_yaml(doc, **OPTIONS) == yaml.safe_dump(doc, **OPTIONS)


def test_non_ascii_and_control_text_fall_back_to_safe_dump():
    for value in ("Caf\u00e9", "\u65e5\u672c\u8a9e", "\U0001f600", "line\nbreak", "tab\there", "nel\u0085"):
        doc = {"note": value, "items": [value, 1, None]}
        assert dump_yaml(doc, **OPTIONS) == yaml.safe_dump(doc, **OPTIONS)


def test_scalars_and_flow_style_match_safe_dump():
    for value in ("candidate", "Caf\u00e9", "\U0001f600", "123", None, 3, [1, "Caf\u00e9"]):
        options = {"default_flow_style": None, "allow_unicode": True, "sort_keys": False}
        assert dump_yaml(value, **options) == yaml.safe_dump(value, **options)
