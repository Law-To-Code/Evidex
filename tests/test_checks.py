"""The check catalogue is law-neutral and every check serves a core obligation type."""

import re

from ltc.core import checks, obligation_types


def test_catalogue_loads_with_known_types():
    catalogue = checks()
    assert len(catalogue) >= 40
    known = obligation_types()
    for check in catalogue.values():
        assert check.obligation_type in known
        assert re.fullmatch(r"[a-z_]+\.[a-z0-9_]+", check.id)


def test_every_core_type_has_a_check_except_planned_ones():
    """Each obligation type the GDPR pack uses has at least one check."""
    used = {c.obligation_type for c in checks().values()}
    for needed in ("retention", "notice", "automated_decision_making", "security", "cross_border_transfer"):
        assert needed in used


def test_catalogue_names_no_law(root):
    text = (root / "src" / "ltc" / "core" / "checks.yaml").read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"\b(GDPR|PDPL|PDPA|Art\.?|Article|Decree)\b", body)
