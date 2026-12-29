import json

import yaml

from patchorder.cli import main


def _asset(asset_id, version="1.0", count=2, exposure="internal"):
    return {
        "id": asset_id,
        "product": "Example product",
        "vendor": "Example vendor",
        "version": version,
        "count": count,
        "owner": "example-team",
        "exposure": exposure,
    }


def _write(path, rows):
    path.write_text(yaml.safe_dump({"name": "Fictional inventory", "assets": rows}), encoding="utf-8")
    return str(path)


def test_inventory_diff_classifies_snapshots_and_gates(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [_asset("z-removed"), _asset("b-kept"), _asset("c-changed")])
    after = _write(tmp_path / "after.yaml", [
        _asset("c-changed", version="1.1", count=4, exposure="internet"),
        _asset("b-kept"), _asset("a-added"),
    ])
    assert main(["inventory", "diff", before, after, "--json", "--fail-on-change"]) == 4
    stdout = capsys.readouterr()
    assert stdout.err == ""
    report = json.loads(stdout.out)
    assert report["schema"] == "patchorder.inventory-diff/v1"
    assert report["summary"] == {"added": 1, "removed": 1, "changed": 1}
    changes = report["changes"]
    assert [row["id"] for row in changes] == ["a-added", "c-changed", "z-removed"]
    assert changes[1]["fields"] == {
        "version": {"before": "1.0", "after": "1.1"},
        "count": {"before": 2, "after": 4},
        "exposure": {"before": "internal", "after": "internet"},
    }


def test_unchanged_reordered_input_does_not_trip_gate(tmp_path, capsys):
    first = _asset("a")
    second = _asset("b")
    before = _write(tmp_path / "before.yaml", [first, second])
    after = _write(tmp_path / "after.yaml", [second, first])
    assert main(["inventory", "diff", before, after, "--fail-on-change"]) == 0
    assert capsys.readouterr().out == "0 added, 0 removed, 0 changed\n"


def test_inventory_diff_requires_stable_ids_before_emitting_results(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [_asset("a")])
    without_id = _asset("a")
    without_id.pop("id")
    after = _write(tmp_path / "after.yaml", [without_id])
    assert main(["inventory", "diff", before, after, "--json"]) == 1
    out = capsys.readouterr()
    assert out.out == ""
    assert "explicit, non-empty id" in out.err


def test_exposure_growth_gate_is_per_asset_and_preserves_json_stdout(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [
        _asset("b-scale-out", count=2, exposure="internet"),
        _asset("a-newly-exposed", count=2),
        _asset("legacy-removed", count=100, exposure="internet"),
    ])
    after = _write(tmp_path / "after.yaml", [
        _asset("c-added", count=1, exposure="internet"),
        _asset("b-scale-out", count=3, exposure="internet"),
        _asset("a-newly-exposed", count=2, exposure="internet"),
        _asset("d-empty", count=0, exposure="internet"),
    ])
    assert main(["inventory", "diff", before, after, "--json", "--fail-on-exposure-growth"]) == 4
    captured = capsys.readouterr()
    assert json.loads(captured.out)["summary"] == {"added": 2, "removed": 1, "changed": 2}
    assert captured.err.splitlines() == [
        'gate: "a-newly-exposed" internet-facing hosts: 0 -> 2',
        'gate: "b-scale-out" internet-facing hosts: 2 -> 3',
        'gate: "c-added" internet-facing hosts: 0 -> 1',
    ]


def test_exposure_growth_gate_ignores_internal_changes_and_exposure_decreases(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [
        _asset("a", count=3, exposure="internet"), _asset("b", count=5, exposure="internet")
    ])
    after = _write(tmp_path / "after.yaml", [
        _asset("a", count=2, exposure="internet"), _asset("b", count=10), _asset("c", count=5)
    ])
    assert main(["inventory", "diff", before, after, "--fail-on-exposure-growth"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "1 added, 0 removed, 2 changed" in captured.out


def test_invalid_utf8_inventory_is_reported_without_diff(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [_asset("a")])
    after = tmp_path / "after.yaml"
    after.write_bytes(b"assets: \xff")
    assert main(["inventory", "diff", before, str(after), "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read inventory" in captured.err
    assert "Traceback" not in captured.err


def test_inventory_check_rejects_whitespace_only_explicit_id(tmp_path, capsys):
    inventory = _write(tmp_path / "inventory.yaml", [_asset("   ")])
    assert main(["inventory", "check", inventory]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "id must not be blank" in captured.err


def test_inventory_diff_blank_baseline_detects_first_exposed_group(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [])
    after = _write(tmp_path / "after.yaml", [_asset("first-group", count=3, exposure="internet")])
    assert main(["inventory", "diff", before, after, "--json", "--fail-on-exposure-growth"]) == 4
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["summary"] == {"added": 1, "removed": 0, "changed": 0}
    assert [row["id"] for row in report["changes"]] == ["first-group"]
    assert captured.err == 'gate: "first-group" internet-facing hosts: 0 -> 3\n'


def test_inventory_diff_detects_removal_of_last_group(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [_asset("last-group")])
    after = _write(tmp_path / "after.yaml", [])
    assert main(["inventory", "diff", before, after, "--json", "--fail-on-change"]) == 4
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["summary"] == {"added": 0, "removed": 1, "changed": 0}
    assert report["changes"][0]["id"] == "last-group"
    assert captured.err == ""


def test_inventory_diff_two_empty_snapshots_do_not_trip_gates(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [])
    after = _write(tmp_path / "after.yaml", [])
    assert main(["inventory", "diff", before, after, "--fail-on-exposure-growth", "--fail-on-change"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "0 added, 0 removed, 0 changed\n"
    assert captured.err == ""


def test_inventory_diff_still_rejects_missing_assets_and_check_rejects_empty(tmp_path, capsys):
    empty = _write(tmp_path / "empty.yaml", [])
    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("name: Fictional inventory\n", encoding="utf-8")
    assert main(["inventory", "diff", empty, str(invalid), "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "invalid.yaml: assets must be a list" in captured.err
    assert main(["inventory", "check", empty]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "assets must be a non-empty list" in captured.err


def test_inventory_diff_refuses_duplicate_exposure_before_gate(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [_asset("edge")])
    after = tmp_path / "after.yaml"
    after.write_text(yaml.safe_dump({"assets": [_asset("edge", exposure="internet")]})
                     .replace("exposure: internet", 'exposure: internet\n  "exposure": internal'), encoding="utf-8")
    assert main(["inventory", "diff", before, str(after), "--json", "--fail-on-exposure-growth"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "duplicate inventory field" in captured.err
    assert "Traceback" not in captured.err
    assert main(["inventory", "check", str(after)]) == 1
    assert "duplicate inventory field" in capsys.readouterr().err


def test_inventory_rejects_duplicate_assets_and_merged_anchor_fields(tmp_path, capsys):
    path = tmp_path / "duplicate.yaml"
    for raw in ("assets: []\nassets: []\n", "defaults: &defaults {count: 1, count: 2}\nassets: []\n"):
        path.write_text(raw, encoding="utf-8")
        assert main(["inventory", "check", str(path)]) == 1
        assert "duplicate inventory field" in capsys.readouterr().err


def test_inventory_allows_explicit_override_of_yaml_merge(tmp_path, capsys):
    before = _write(tmp_path / "before.yaml", [_asset("edge")])
    after = tmp_path / "after.yaml"
    after.write_text("defaults: &defaults {count: 2, exposure: internal}\n"
                     "assets:\n- <<: *defaults\n  id: edge\n  product: Example product\n"
                     "  vendor: Example vendor\n  version: '1.0'\n  owner: example-team\n"
                     "  exposure: internet\n", encoding="utf-8")
    assert main(["inventory", "diff", before, str(after), "--fail-on-exposure-growth"]) == 4
    assert 'internet-facing hosts: 0 -> 2' in capsys.readouterr().err
