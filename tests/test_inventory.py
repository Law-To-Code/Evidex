import pytest

from evidex._files import ValidationFailed
from evidex.inventory import load_inventory


def test_hireflow_example_is_valid(root):
    inv = load_inventory(root / "examples" / "hireflow" / "inventory.yaml")
    assert inv["system"]["name"] == "HireFlow"


def test_dangling_store_reference_is_caught(fixtures):
    with pytest.raises(ValidationFailed, match="unknown store 'missing_store'"):
        load_inventory(fixtures / "inventories" / "bad-dangling-store.yaml")


def test_store_without_provenance_is_rejected(fixtures):
    with pytest.raises(ValidationFailed, match="provenance"):
        load_inventory(fixtures / "inventories" / "bad-no-provenance.yaml")
