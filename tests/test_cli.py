from evidex.cli import main


def test_validate_inventory_ok(root, capsys):
    assert main(["validate", "inventory", str(root / "examples" / "hireflow" / "inventory.yaml")]) == 0
    assert "valid inventory" in capsys.readouterr().out


def test_validate_pack_fails(fixtures, capsys):
    assert main(["validate", "pack", str(fixtures / "packs" / "bad-rule-prefix.yaml")]) == 1
    assert "must start with the pack id" in capsys.readouterr().err
