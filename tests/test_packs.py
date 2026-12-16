import pytest

from evidex._files import ValidationFailed
from evidex.packs import is_signed_off, load_pack


def test_example_pack_is_valid_and_unsigned(fixtures):
    pack = load_pack(fixtures / "packs" / "xx-example.yaml")
    assert not is_signed_off(pack)
    assert [r["id"] for r in pack["rules"]] == ["xx-example/s4", "xx-example/s7"]


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("bad-unknown-obligation.yaml", "unknown core obligation"),
        ("bad-rule-prefix.yaml", "must start with the pack id"),
        ("bad-citation-status.yaml", "probably fine"),
        ("bad-unknown-check.yaml", "unknown check"),
        ("bad-review-and-pass.yaml", "cannot have passed_if"),
        ("bad-quote-and-quotes.yaml", "should not be valid"),
        ("bad-notice-item.yaml", "unknown notice item"),
        ("bad-category-class.yaml", "unknown data category 'shoe_size'"),
    ],
)
def test_bad_packs_are_rejected(fixtures, name, message):
    with pytest.raises(ValidationFailed, match=message):
        load_pack(fixtures / "packs" / name)


def test_every_shipped_pack_is_valid(root):
    """Packs in packs/ must always validate."""
    for path in sorted((root / "packs").glob("*.yaml")):
        load_pack(path)


def test_every_shipped_pack_with_rego_has_its_file(root):
    from evidex.packs import rego_path

    for path in sorted((root / "packs").glob("*.yaml")):
        rego = rego_path(load_pack(path), path)
        assert rego is None or rego.is_file(), path
