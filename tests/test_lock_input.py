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
