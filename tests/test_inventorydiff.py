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
