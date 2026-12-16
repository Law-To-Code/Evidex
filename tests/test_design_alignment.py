"""The design-stage excerpt pack must only use obligation types the core defines."""

from evidex._files import load_document
from evidex.core import obligation_types


def test_design_excerpt_packs_bind_known_core_types(root):
    known = obligation_types()
    paths = sorted((root / "docs" / "design" / "sketches" / "packs").glob("*.yaml"))
    assert [p.name for p in paths] == ["eu-gdpr.yaml"]
    for path in paths:
        pack = load_document(path)
        for rule in pack["rules"]:
            assert rule["core_obligation"] in known, f"{path.name}: {rule['id']}"
