from pathlib import Path

import pytest

from patchorder.cli import main


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"entries: []\n", "entries must be a mapping"),
        (b"entries: false\n", "entries must be a mapping"),
        (b"entries: null\n", "entries must be a mapping"),
        (b"entries: ''\n", "entries must be a mapping"),
        (b"entries: \xff\n", "not valid UTF-8"),
    ],
)
def test_resolve_refuses_to_replace_a_malformed_lock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], payload: bytes, message: str
):
    inventory = tmp_path / "inventory.yaml"
    inventory.write_text("assets:\n  - id: demo\n    product: nginx\n    version: 1.25.2\n    count: 1\n    owner: demo\n    exposure: internal\n", encoding="utf-8")
    lock = tmp_path / "pins.yaml"
    lock.write_bytes(payload)

    assert main(["resolve", "--inventory", str(inventory), "--lock", str(lock), "--offline", "--write"]) == 1
    output = capsys.readouterr()
    assert message in output.err
    assert "Traceback" not in output.err
    assert lock.read_bytes() == payload


def test_explicit_missing_scan_lock_fails_without_writing(tmp_path, capsys):
    inventory = Path(__file__).resolve().parents[1] / "examples/offline-scan/inventory.yaml"
    missing = tmp_path / "typo.lock.yaml"
    report = tmp_path / "report.json"
    report.write_text("unchanged", encoding="utf-8")
    state = tmp_path / "state.json"
    state.write_text("unchanged", encoding="utf-8")
    assert main([
        "scan", "-i", str(inventory), "-l", str(missing), "--offline",
        "--pinned-only", "--no-discover-cpes", "--format", "json",
        "--output", str(report), "--save-state", str(state),
    ]) == 1
    output = capsys.readouterr()
    assert "lock file not found" in output.err
    assert output.out == ""
    assert report.read_text() == state.read_text() == "unchanged"


def test_explicit_missing_check_lock_fails_but_implicit_lock_is_optional(tmp_path, capsys):
    inventory = tmp_path / "inventory.yaml"
    inventory.write_text("assets:\n  - id: demo\n    product: nginx\n    version: 1.25.2\n    count: 1\n    owner: demo\n    exposure: internal\n", encoding="utf-8")
    missing = tmp_path / "typo.lock.yaml"
    assert main(["inventory", "check", str(inventory), "-l", str(missing), "--json"]) == 1
    output = capsys.readouterr()
    assert "lock file not found" in output.err
    assert output.out == ""
    assert main(["inventory", "check", str(inventory), "--json"]) == 0
    assert "no CPE candidate offline" in capsys.readouterr().out
