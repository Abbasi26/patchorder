import pytest

from patchorder.cli import main


@pytest.mark.parametrize("value", ["0", "-1", "3.5"])
def test_scan_rejects_bad_page_count_before_reading_input(value, tmp_path, capsys):
    inventory = tmp_path / "missing.yaml"
    report = tmp_path / "report.md"
    with pytest.raises(SystemExit) as exc:
        main(["scan", "-i", str(inventory), "--offline", f"--max-pages={value}", "--output", str(report)])
    assert exc.value.code == 2
    assert "--max-pages: must be a positive page count" in capsys.readouterr().err
    assert not report.exists()
