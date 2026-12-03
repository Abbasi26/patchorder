"""KEV dueDate handling and the fictional Ivanti Connect Secure demo rows."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import replace

import pytest

from patchorder.briefing import render_html, render_json, render_markdown
from patchorder.cpe import with_version
from patchorder.csvout import render_csv
from patchorder.engine import live_scan, run_demo, run_with_records
from patchorder.errors import PatchorderError
from patchorder.gate import evaluate_gates, parse_gate
from patchorder.models import Inventory
from patchorder.records import from_nvd_cve, parse_kev
from patchorder.report import days_until_due, finding_sort_key, overdue_days
from patchorder.versions import split_portable_update


def _by_asset(report):
    found = {}
    for finding in report.findings:
        found.setdefault(finding.asset_id, {})[finding.cve_id] = finding
    return found


def test_release_suffix_is_split_like_a_cpe_update():
    assert split_portable_update("22.8R2.4") == ("22.8", "r2.4")
    assert split_portable_update("22.8r2") == ("22.8", "r2")
    assert split_portable_update("9.8p1") == ("9.8", "p1")
    assert split_portable_update("1.1.1w") == ("1.1.1w", None)
    assert split_portable_update("25.1.1.3") == ("25.1.1.3", None)
    assert with_version("cpe:2.3:a:ivanti:connect_secure", "22.8R2.4") == (
        "cpe:2.3:a:ivanti:connect_secure:22.8:*:*:*:*:*:*:*"
    )


def test_overdue_days():
    assert overdue_days("2026-11-02", "2026-11-03") == 1
    assert overdue_days("2026-10-16", "2026-11-03T07:00:00+00:00") == 18
    assert overdue_days("2026-11-13", "2026-11-03") == 0
    assert overdue_days("2026-11-03", "2026-11-03") == 0
    assert overdue_days(None, "2026-11-03") is None
    assert overdue_days("not a date", "2026-11-03") is None


@pytest.mark.parametrize(
    ("due", "as_of", "expected"),
    [
        ("2026-12-02", "2026-12-03", -1),
        ("2026-12-03", "2026-12-03", 0),
        ("2026-12-10", "2026-12-03", 7),
        ("2026-12-11", "2026-12-03", 8),
        ("2026-12-01", "2026-11-30", 1),
        ("2027-01-01", "2026-12-31", 1),
        ("2028-03-01", "2028-02-28", 2),
        (None, "2026-12-03", None),
        ("invalid", "2026-12-03", None),
        ("2026-12-03 trailing", "2026-12-03", None),
    ],
)
def test_days_until_due_is_signed(due, as_of, expected):
    assert days_until_due(due, as_of) == expected


def test_kev_and_nvd_due_dates_are_parsed():
    kev = parse_kev({"count": 1, "vulnerabilities": [{"cveID": "CVE-2026-104935", "dueDate": "2026-10-16"}]})
    assert kev.entries["CVE-2026-104935"].due_date == "2026-10-16"
    record = from_nvd_cve({"id": "CVE-2026-104935", "cisaExploitAdd": "2026-10-13", "cisaActionDue": "2026-10-16"})
    assert record.cisa_action_due == "2026-10-16"


def test_demo_vpn_rows_match_by_release_and_carry_due_dates():
    report = run_demo(as_of="2026-11-03")
    found = _by_asset(report)
    gateway = found["vpn-gateway"]
    assert set(gateway) == {"CVE-2026-104935", "CVE-2026-111357"}
    assert gateway["CVE-2026-104935"].kev_due_date == "2026-10-16"
    assert gateway["CVE-2026-104935"].kev_overdue_days == 18
    assert gateway["CVE-2026-104935"].kev_days_until_due == -18
    assert gateway["CVE-2026-111357"].kev_due_date == "2026-11-02"
    assert gateway["CVE-2026-111357"].kev_overdue_days == 1
    # NVD lists 22.8 r2.5 for CVE-2026-111357 only, so the lab row has one finding.
    assert set(found["vpn-gateway-lab"]) == {"CVE-2026-111357"}
    kinds = {(note.asset_id, note.kind) for note in report.notes if "CVE-2026-104935" in note.text}
    assert ("vpn-gateway-lab", "not_affected") in kinds
    # The due date does not change points.
    assert all("due" not in part.text for part in gateway["CVE-2026-104935"].parts)


def test_kev_overdue_gate_depends_on_the_as_of_day():
    early = run_demo(as_of="2026-10-20")
    line = evaluate_gates(early, [parse_gate("kev-overdue")])[0]
    assert line.startswith("--fail-on kev-overdue: 2 finding(s)")
    assert "vpn-gateway:CVE-2026-104935" in line
    assert "CVE-2026-111357" not in line
    late = run_demo(as_of="2026-11-03")
    assert "4 finding(s)" in evaluate_gates(late, [parse_gate("kev-overdue")])[0]


def test_kev_due_gate_is_inclusive_and_rejects_invalid_thresholds():
    report = run_demo(as_of="2026-11-03")
    base = report.findings[0]
    report = replace(
        report,
        findings=[
            replace(base, asset_id="late", kev=True, kev_days_until_due=-1),
            replace(base, asset_id="today", kev=True, kev_days_until_due=0),
            replace(base, asset_id="boundary", kev=True, kev_days_until_due=7),
            replace(base, asset_id="later", kev=True, kev_days_until_due=8),
            replace(base, asset_id="unknown", kev=True, kev_days_until_due=None),
            replace(base, asset_id="plain", kev=False, kev_days_until_due=-5),
        ],
    )
    gate = parse_gate("kev-due:7")
    assert gate.label() == "kev-due:7"
    assert "3 finding(s)" in evaluate_gates(report, [gate])[0]
    assert "2 finding(s)" in evaluate_gates(report, [parse_gate("kev-due:0")])[0]
    for value in ("kev-due", "kev-due:", "kev-due:-1", "kev-due:+1", "kev-due:1.5", "kev-due:nan", "kev-due:inf", "kev-due:text"):
        with pytest.raises(PatchorderError) as error:
            parse_gate(value)
        assert error.value.code == 2


def test_due_dates_in_markdown_json_and_csv():
    report = run_demo(as_of="2026-11-03")
    markdown = render_markdown(report)
    assert "KEV due date 2026-10-16 passed 18 days before 2026-11-03" in markdown
    assert "KEV due date 2026-11-02 passed 1 day before 2026-11-03" in markdown
    payload = json.loads(render_json(report))
    assert payload["as_of"] == "2026-11-03"
    row = next(f for f in payload["findings"] if f["asset_id"] == "vpn-gateway" and f["cve_id"] == "CVE-2026-104935")
    assert row["kev_due_date"] == "2026-10-16"
    assert row["kev_due"] == row["kev_due_date"]
    assert row["kev_days_until_due"] == -18
    assert row["kev_overdue_days"] == 18
    rows = list(csv.DictReader(io.StringIO(render_csv(report))))
    lab = next(r for r in rows if r["asset_id"] == "vpn-gateway-lab")
    assert lab["kev_due_date"] == "2026-11-02"
    assert lab["kev_due"] == "2026-11-02"
    assert lab["kev_date"]
    assert lab["kev_days_until_due"] == "-1"
    assert lab["kev_overdue_days"] == "1"
    plain = next(r for r in rows if r["kev"] == "no")
    assert plain["kev_due_date"] == ""
    assert plain["kev_overdue_days"] == ""
    assert plain["kev_days_until_due"] == ""
    html = render_html(report)
    assert "added 2026-10-13" in html
    assert "due 2026-10-16, -18 d" in html


def test_overdue_findings_rank_first_everywhere():
    report = run_demo(as_of="2026-11-03")
    base = report.findings[0]
    normal = replace(base, asset_id="asset-a", cve_id="CVE-TEST-0001", points=99, kev=False, kev_days_until_due=None, kev_overdue_days=None)
    overdue = replace(base, asset_id="asset-z", cve_id="CVE-TEST-9999", points=1, kev=True, kev_days_until_due=-1, kev_overdue_days=1)
    assert finding_sort_key(overdue) < finding_sort_key(normal)
    rows = list(csv.DictReader(io.StringIO(render_csv(replace(report, findings=[normal, overdue])))))
    assert [row["asset_id"] for row in rows] == ["asset-z", "asset-a"]
    payload = json.loads(render_json(replace(report, findings=sorted([normal, overdue], key=finding_sort_key))))
    assert payload["top_actions"][0]["asset_id"] == "asset-z"


def test_text_marks_unknown_kev_due_date():
    report = run_demo(as_of="2026-11-03")
    finding = replace(
        next(item for item in report.findings if item.kev),
        kev_due_date=None,
        kev_days_until_due=None,
        kev_overdue_days=None,
    )
    markdown = render_markdown(replace(report, findings=[finding]))
    assert "KEV due date unknown; days until due unknown" in markdown


class _EmptyFetcher:
    def __init__(self):
        self.called = False

    def fetch(self, _resolutions):
        self.called = True
        return [], [], []

    def kev(self):
        return None


def test_as_of_propagates_through_record_and_live_paths(monkeypatch):
    inventory = Inventory("Example", [], "fixture")
    monkeypatch.setattr("patchorder.engine.utc_now", lambda: "2026-12-04T00:00:00+00:00")
    direct = run_with_records(inventory, [], [], None, {}, [], None, mode="test", warnings=[], sources=[], as_of="2026-12-03")
    assert direct.as_of == "2026-12-03"
    defaulted = run_with_records(inventory, [], [], None, {}, [], None, mode="test", warnings=[], sources=[])
    assert defaulted.as_of == "2026-12-04"
    live = live_scan(inventory, [], _EmptyFetcher(), [], None, pinned_only=False, as_of="2026-12-03")
    assert live.as_of == "2026-12-03"


@pytest.mark.parametrize("value", ["", "2026-2-03", "2026-02-30", "2026-12-03T00:00:00Z"])
def test_invalid_explicit_as_of_fails_before_live_data_access(value):
    fetcher = _EmptyFetcher()
    with pytest.raises(PatchorderError) as error:
        live_scan(Inventory("Example", [], "fixture"), [], fetcher, [], None, pinned_only=False, as_of=value)
    assert error.value.code == 2
    assert fetcher.called is False


def test_invalid_as_of_fails_before_records_are_read():
    class UnreadableRecords:
        def __iter__(self):
            raise AssertionError("records were read")

    with pytest.raises(PatchorderError) as error:
        run_with_records(
            Inventory("Example", [], "fixture"), [], UnreadableRecords(), None, {}, [], None,
            mode="test", warnings=[], sources=[], as_of="invalid",
        )
    assert error.value.code == 2
