import json
from dataclasses import replace

import pytest

import patchorder.cli as cli
from patchorder.engine import run_demo
from patchorder.report import finding_sort_key


def _report(*findings, as_of="2026-12-05", warnings=None):
    report = run_demo(as_of=as_of)
    return replace(report, findings=list(findings), as_of=as_of, warnings=warnings or [])


def _finding(**changes):
    return replace(run_demo(as_of="2026-12-05").findings[0], **changes)


def test_empty_sarif_is_deterministic_and_preserves_missing_as_of():
    from patchorder.sarifout import render_sarif

    report = _report(as_of=None)
    text = render_sarif(report)
    payload = json.loads(text)

    assert text.endswith("\n") and not text.endswith("\n\n")
    assert render_sarif(report) == text
    assert payload == {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "patchorder", "rules": []}},
            "results": [],
            "properties": {"as_of": None},
        }],
    }


def test_sarif_rules_results_order_and_input_are_stable():
    from patchorder.sarifout import render_sarif

    normal_b = _finding(asset_id="asset-b", cve_id="CVE-TEST-0002", points=99, kev=False)
    normal_a = replace(normal_b, asset_id="asset-a", cve_id="CVE-TEST-0001")
    overdue = replace(
        normal_b, asset_id="asset-z", points=1, kev=True,
        kev_days_until_due=None, kev_overdue_days=1,
    )
    findings = [normal_b, normal_a, overdue]
    report = _report(*findings)
    before = list(report.findings)

    run = json.loads(render_sarif(report))["runs"][0]

    assert run["tool"]["driver"]["rules"] == [
        {"id": "CVE-TEST-0001"}, {"id": "CVE-TEST-0002"}
    ]
    assert [item["ruleId"] for item in run["results"]] == [
        item.cve_id for item in sorted(findings, key=finding_sort_key)
    ]
    assert all("locations" not in item for item in run["results"])
    assert {item["ruleId"] for item in run["results"]} == {
        rule["id"] for rule in run["tool"]["driver"]["rules"]
    }
    assert report.findings == before


@pytest.mark.parametrize(
    ("description", "shown"),
    [("", "(no description)"), ("  ", "  "), ('Grüße "x"\nnext', 'Grüße "x"\nnext')],
)
def test_sarif_preserves_finding_values(description, shown):
    from patchorder.sarifout import render_sarif

    finding = _finding(
        asset_id="asset-1", cve_id="CVE-TEST-0001", description=description,
        points=1.234567, kev=True, kev_date="2026-11-01",
        kev_due_date="invalid", kev_days_until_due=None, kev_overdue_days=None,
    )
    result = json.loads(render_sarif(_report(finding)))["runs"][0]["results"][0]

    assert result["level"] == "warning"
    assert result["message"]["text"] == f"CVE-TEST-0001 on asset-1: {shown}"
    assert result["properties"] == {
        "asset_id": "asset-1", "priority": 1.234567, "kev": True,
        "kev_date": "2026-11-01", "kev_due": "invalid",
        "kev_days_until_due": None, "kev_overdue_days": None,
    }


@pytest.mark.parametrize(
    ("due", "remaining", "overdue", "kev"),
    [
        ("2026-12-04", -1, 1, True), ("2026-12-05", 0, 0, True),
        ("2026-12-12", 7, 0, True), (None, None, None, True),
        ("invalid", None, None, True), (None, None, None, False),
    ],
)
def test_sarif_copies_precomputed_due_values(due, remaining, overdue, kev):
    from patchorder.sarifout import render_sarif

    finding = _finding(
        kev=kev, kev_due_date=due, kev_days_until_due=remaining,
        kev_overdue_days=overdue,
    )
    props = json.loads(render_sarif(_report(finding)))["runs"][0]["results"][0]["properties"]
    assert (props["kev_due"], props["kev_days_until_due"], props["kev_overdue_days"]) == (
        due, remaining, overdue
    )


def _inventory(path):
    path.write_text(
        "schema: patchorder.inventory/v1\nname: Example\nassets:\n"
        "  - id: asset-1\n    product: widget\n    vendor: example\n"
        "    version: '1'\n    count: 1\n    owner: ops\n    exposure: internal\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize("command", ["demo", "scan"])
def test_sarif_cli_stdout_file_and_gate(command, tmp_path, monkeypatch, capsys):
    overdue = _finding(kev=True, kev_days_until_due=-1, kev_overdue_days=1)
    report = _report(overdue)
    monkeypatch.setattr(cli, "run_demo", lambda: report)
    monkeypatch.setattr(cli, "live_scan", lambda *args, **kwargs: report)
    inventory = tmp_path / "inventory.yaml"
    _inventory(inventory)
    base = [command]
    if command == "scan":
        base += ["-i", str(inventory), "--offline", "--no-discover-cpes"]

    assert cli.main(base + ["--format", "sarif", "--fail-on", "kev-overdue"]) == 4
    captured = capsys.readouterr()
    assert json.loads(captured.out)["version"] == "2.1.0"
    assert "gate:" in captured.err

    report = _report(replace(overdue, kev_days_until_due=0, kev_overdue_days=0))
    assert cli.main(base + ["--format", "sarif", "--fail-on", "kev-due:0"]) == 4
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    report = _report(replace(overdue, kev_days_until_due=1, kev_overdue_days=0))
    assert cli.main(base + ["--format", "sarif", "--fail-on", "kev-due:0"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"

    output = tmp_path / "nested" / "findings.sarif"
    output.parent.mkdir()
    output.write_text("old", encoding="utf-8")
    assert cli.main(base + ["--format", "sarif", "--output", str(output)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(output.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert "wrote" in captured.err


@pytest.mark.parametrize("command", ["demo", "scan"])
@pytest.mark.parametrize("columns", ["cve_id", "unknown", ""])
def test_sarif_columns_fail_before_data_access(command, columns, tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("data accessed")

    monkeypatch.setattr(cli, "run_demo", fail)
    monkeypatch.setattr(cli, "load_inventory", fail)
    args = [command, "--format", "sarif", "--columns", columns]
    if command == "scan":
        args[1:1] = ["-i", str(tmp_path / "missing.yaml")]
    assert cli.main(args) == 2


def test_unknown_format_is_usage_error():
    with pytest.raises(SystemExit) as error:
        cli.main(["demo", "--format", "unknown"])
    assert error.value.code == 2


def test_offline_empty_sarif_keeps_exit_3_with_gate(tmp_path, monkeypatch, capsys):
    inventory = tmp_path / "inventory.yaml"
    _inventory(inventory)
    report = _report(warnings=["offline mode: no cached records"])
    monkeypatch.setattr(cli, "live_scan", lambda *args, **kwargs: report)

    code = cli.main([
        "scan", "-i", str(inventory), "--offline", "--no-discover-cpes",
        "--format", "sarif", "--fail-on", "kev-overdue",
    ])

    assert code == 3
    assert json.loads(capsys.readouterr().out)["runs"][0]["results"] == []


def test_documented_demo_sarif_command(monkeypatch, capsys):
    monkeypatch.setattr("patchorder.engine.utc_now", lambda: "2026-12-05T00:00:00+00:00")
    assert cli.main(["demo", "--format", "sarif", "--fail-on", "kev-overdue"]) == 4
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
