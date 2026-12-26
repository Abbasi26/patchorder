"""Refuse incompatible or damaged scan baselines before reporting gate success."""

import json
from pathlib import Path

import pytest

from patchorder.cli import main


def _scan(state, report, saved):
    fixture = Path(__file__).resolve().parents[1] / "examples" / "offline-scan"
    return main([
        "scan", "-i", str(fixture / "inventory.yaml"),
        "-l", str(fixture / "inventory.lock.yaml"), "--offline", "--pinned-only",
        "--no-discover-cpes", "--cache-dir", str(fixture / "cache"),
        "--state", str(state), "--fail-on", "new", "--format", "json",
        "--output", str(report), "--save-state", str(saved),
    ])


@pytest.mark.parametrize(("payload", "message"), [
    (b'{"schema":"other/v9","cve_ids":["CVE-2023-44487"]}', "unsupported state schema"),
    (b'{"schema":null,"cve_ids":["CVE-2023-44487"]}', "unsupported state schema"),
    (b'{"cve_ids":["CVE-2023-44487",123]}', "cve_ids entry 2"),
    (b'{"cve_ids":["CVE-2023-44487",true]}', "cve_ids entry 2"),
    (b'{"cve_ids":["CVE-2023-44487",{}]}', "cve_ids entry 2"),
    (b'{"cve_ids":["CVE-2023-44487",""]}', "cve_ids entry 2"),
    (b'{"cve_ids":["CVE-2023-44487"," x "]}', "cve_ids entry 2"),
    (b'{"cve_ids":["\xff"]}', "not valid UTF-8"),
])
def test_bad_baseline_cannot_pass_gate_or_replace_outputs(tmp_path, capsys, payload, message):
    state = tmp_path / "previous.json"
    state.write_bytes(payload)
    report = tmp_path / "report.json"
    report.write_bytes(b"keep report")
    saved = tmp_path / "saved.json"
    saved.write_bytes(b"keep baseline")
    assert _scan(state, report, saved) == 1
    result = capsys.readouterr()
    assert result.out == ""
    assert message in result.err
    assert "gate: passed" not in result.err
    assert "Traceback" not in result.err
    assert report.read_bytes() == b"keep report"
    assert saved.read_bytes() == b"keep baseline"
    assert state.read_bytes() == payload


def test_directory_baseline_reports_read_error(tmp_path, capsys):
    state = tmp_path / "previous.json"
    state.mkdir()
    report, saved = tmp_path / "report.json", tmp_path / "saved.json"
    assert _scan(state, report, saved) == 1
    assert "cannot read state file" in capsys.readouterr().err
    assert not report.exists() and not saved.exists()


@pytest.mark.parametrize("schema", [{}, {"schema": "patchorder.state/v1"}])
def test_legacy_and_current_baselines_still_work(tmp_path, capsys, schema):
    state = tmp_path / "previous.json"
    state.write_text(json.dumps({**schema, "cve_ids": ["CVE-2023-44487", "CVE-2023-44487"]}))
    report, saved = tmp_path / "report.json", tmp_path / "saved.json"
    assert _scan(state, report, saved) == 0
    assert "gate: passed (new)" in capsys.readouterr().err
    assert json.loads(saved.read_text())["cve_ids"] == ["CVE-2023-44487"]
