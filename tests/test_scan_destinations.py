"""Guard scan inputs and outputs against accidental path collisions."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from patchorder.cli import main


@pytest.mark.parametrize("alias", ["same", "relative", "symlink", "hardlink"])
def test_scan_refuses_shared_report_and_state_destination(tmp_path, monkeypatch, capsys, alias):
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "briefing.json"
    if alias == "relative":
        state = "briefing.json"
    elif alias == "same":
        state = output
    else:
        output.write_bytes(b"keep existing briefing")
        state = tmp_path / "state.json"
        try:
            if alias == "symlink":
                state.symlink_to(output)
            else:
                os.link(output, state)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"{alias} not available: {exc}")

    assert main([
        "scan", "-i", "not-read.yaml", "--offline",
        "--output", str(output), "--save-state", str(state),
    ]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--output and --save-state must use different files" in captured.err
    if alias in {"symlink", "hardlink"}:
        assert output.read_bytes() == b"keep existing briefing"
        assert state.read_bytes() == b"keep existing briefing"
    else:
        assert not output.exists()


def test_scan_allows_reusing_previous_state_path_with_separate_briefing(tmp_path):
    fixture = Path(__file__).resolve().parents[1] / "examples" / "offline-scan"
    state = tmp_path / "state.json"
    state.write_text('{"cve_ids": []}', encoding="utf-8")
    output = tmp_path / "briefing.csv"

    assert main([
        "scan", "-i", str(fixture / "inventory.yaml"),
        "-l", str(fixture / "inventory.lock.yaml"), "--offline", "--no-discover-cpes",
        "--pinned-only", "--cache-dir", str(fixture / "cache"), "--format", "csv",
        "--output", str(output), "--state", str(state), "--save-state", str(state),
    ]) == 0

    updated = json.loads(state.read_text(encoding="utf-8"))
    assert updated["schema"] == "patchorder.state/v1"
    assert updated["cve_ids"]
    assert updated["cve_ids"][0] in output.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("target", "flag", "input_flag", "alias"),
    [
        ("inventory.yaml", "--output", "--inventory", "relative"),
        ("inventory.yaml", "--save-state", "--inventory", "hardlink"),
        ("inventory.lock.yaml", "--output", "--lock", "symlink"),
        ("inventory.lock.yaml", "--save-state", "--lock", "implicit"),
        ("previous.json", "--output", "--state", "relative"),
    ],
)
def test_scan_refuses_overwriting_a_read_only_input(
    tmp_path, monkeypatch, capsys, target, flag, input_flag, alias,
):
    fixture = Path(__file__).resolve().parents[1] / "examples" / "offline-scan"
    monkeypatch.chdir(tmp_path)
    for name in ("inventory.yaml", "inventory.lock.yaml"):
        (tmp_path / name).write_bytes((fixture / name).read_bytes())
    (tmp_path / "previous.json").write_text('{"cve_ids": []}', encoding="utf-8")
    original = tmp_path / target
    destination = target if alias in {"relative", "implicit"} else "alias.out"
    if alias in {"symlink", "hardlink"}:
        try:
            if alias == "symlink":
                (tmp_path / destination).symlink_to(original)
            else:
                os.link(original, tmp_path / destination)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"{alias} not available: {exc}")
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}

    argv = [
        "scan", "-i", str(tmp_path / "inventory.yaml"), "--offline", "--no-discover-cpes",
        "--pinned-only", "--cache-dir", str(fixture / "cache"),
        "--state", str(tmp_path / "previous.json"), flag, destination,
    ]
    if alias != "implicit":
        argv += ["--lock", str(tmp_path / "inventory.lock.yaml")]
    assert main(argv) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"{flag} and {input_flag} must use different files" in captured.err
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


@pytest.mark.parametrize(("flag", "directory"), [("--output", False), ("--save-state", True)])
def test_offline_scan_preserves_csaf_inputs(tmp_path, flag, directory):
    root = Path(__file__).resolve().parents[1]
    fixture = root / "examples" / "offline-scan"
    advisories = tmp_path / "advisories"
    advisories.mkdir()
    advisory = advisories / "advisory.json"
    original = (root / "src/patchorder/data/demo/csaf/fixture-openssl.json").read_bytes()
    advisory.write_bytes(original)
    destination = advisory
    if directory:
        destination = tmp_path / "linked-state.json"
        try:
            os.link(advisory, destination)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"hardlink not available: {exc}")

    result = subprocess.run([
        sys.executable, "-m", "patchorder", "scan", "-i", str(fixture / "inventory.yaml"),
        "-l", str(fixture / "inventory.lock.yaml"), "--offline", "--no-discover-cpes",
        "--pinned-only", "--cache-dir", str(fixture / "cache"),
        "--csaf", str(advisories if directory else advisory), flag, str(destination),
    ], capture_output=True, text=True, check=False)

    assert result.returncode == 2, result.stdout + result.stderr
    assert f"{flag} and --csaf must use different files" in result.stderr
    assert advisory.read_bytes() == destination.read_bytes() == original
