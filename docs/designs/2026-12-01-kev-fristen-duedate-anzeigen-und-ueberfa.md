# KEV Due Dates: Display and Gate for Upcoming Deadlines

## 1. Problem Statement

The CISA Known Exploited Vulnerabilities (KEV) catalog includes two date fields for each entry:
- `dateAdded`: when the vulnerability was added to the catalog
- `dueDate`: the deadline by which US federal agencies must remediate

patchorder already parses `dueDate` and exposes it as `kev_due_date` in findings, calculates `kev_overdue_days` (days past the due date on the run's `as_of` date), and provides a `--fail-on kev-overdue` gate that trips when any KEV finding is overdue. The `dateAdded` field is stored as `kev_date` and appears in Markdown/JSON but not CSV.

Operators need a gate that triggers **before** the deadline passes — i.e., when a KEV due date falls within N days (including already-overdue items). This allows CI pipelines and scheduled jobs to fail early while there is still time to act. The existing `kev-overdue` gate only trips after the deadline has passed.

Additionally, the `dateAdded` field should be surfaced in all output formats (Text, CSV, JSON) for auditability, and the "days until deadline" metric should be available alongside the existing "days overdue" metric.

## 2. Goals & Non-Goals

### Goals
- Add a new `--fail-on kev-due:N` gate that trips when any KEV finding's `dueDate` is within N days of the run's `as_of` date (N ≥ 0). N = 0 means due today or already overdue.
- Expose `dateAdded` (as `kev_date_added`) in CSV output alongside the existing `kev_due_date` and `kev_overdue_days`.
- Add a computed field `kev_due_in_days` (signed integer: negative = overdue, zero = due today, positive = days remaining) to all output formats for consistent "time to deadline" visibility.
- Keep the injectable `as_of` date for deterministic testing (already implemented).
- All changes offline-testable with pytest; no network calls in tests.

### Non-Goals
- Change the priority scoring formula (KEV listing remains 40 points regardless of due date proximity).
- Add notification/alerting beyond exit codes.
- Modify the KEV catalog fetching or caching logic.
- Support relative dates like "next Friday" — only integer day offsets.

## 3. User-Facing Behavior

### New Gate: `--fail-on kev-due:N`
```bash
# Trip if any KEV finding is due within 7 days (including overdue)
python -m patchorder scan -i inventory.yaml --fail-on kev-due:7

# Trip if any KEV finding is due today or overdue (equivalent to kev-overdue but inclusive of "due today")
python -m patchorder scan -i inventory.yaml --fail-on kev-due:0

# Combine with other gates
python -m patchorder scan -i inventory.yaml --fail-on kev-due:14 --fail-on priority:70
```
Exit code 4 when tripped, same as other gates. The briefing is printed regardless.

### Output Fields (all formats)
| Format | New/Changed Fields |
|--------|-------------------|
| Markdown (top actions & findings) | "KEV added 2026-10-13, due 2026-10-16 (in -18 days)" — shows signed days to deadline |
| JSON | `kev_date_added` (string), `kev_due_date` (string), `kev_due_in_days` (int), `kev_overdue_days` (int, ≥ 0 or null) |
| CSV | Columns `kev_date_added`, `kev_due_date`, `kev_due_in_days`, `kev_overdue_days` (append to existing `COLUMNS`) |
| HTML | KEV cell shows "KEV, due in -18 d" (negative = overdue) or "KEV, due in 5 d" |

### Prioritization
Findings already sort by `points` descending. KEV-listed CVEs get 40 points, so they naturally appear first. No change to sort order.

### Injectable `as_of` Date
The `as_of` parameter (ISO date string) controls "today" for all deadline calculations. Used by `run_demo(as_of="2026-11-03")` and can be threaded through `live_scan` for testing. No CLI flag for `as_of` in live mode — only the demo and tests use it.

## 4. Alternatives Considered

### Alternative A: Only add `kev-due:N` gate, no new output fields
- **Pros**: Minimal change, addresses the core CI need.
- **Cons**: Operators cannot see "days until deadline" in CSV/JSON without computing it themselves. `dateAdded` remains absent from CSV. Inconsistent with the principle that all KEV metadata should be visible in all outputs.

### Alternative B: Add `days_until_due` as a separate field, keep `kev_overdue_days`
- **Pros**: Clear separation: `kev_overdue_days` for "how late", `kev_due_in_days` for "where are we relative to deadline".
- **Cons**: Two fields for one concept. `kev_overdue_days` = `max(0, -kev_due_in_days)`. Redundant but explicit for existing consumers.

### Alternative C: Replace `kev_overdue_days` with signed `kev_due_in_days`
- **Pros**: Single source of truth.
- **Cons**: Breaking change for existing CSV/JSON consumers who expect `kev_overdue_days` ≥ 0 or null.

### Decision: Alternative B (add `kev_due_in_days`, keep `kev_overdue_days`)
- `kev_due_in_days` is the canonical signed metric (negative = overdue, 0 = due today, positive = days left).
- `kev_overdue_days` remains for backward compatibility: `max(0, -kev_due_in_days)` when due date exists, else null.
- `kev_date_added` added to CSV for completeness.
- This is additive, non-breaking, and gives consumers both the signed and clamped views.

### Alternative D: `kev-due:N` gate semantics — "within N days" vs "exactly N days"
- "Within N days" (≤ N) matches the use case: "alert me while I still have time".
- "Exactly N days" would require multiple gates to cover a window.
- Decision: "within N days" (inclusive of overdue). N=0 → due today or past.

## 5. Risks & Mitigations

| Risk | Mitigation |
|------|------------|
| Gate parsing ambiguity: `kev-due:7` vs `priority:7` | Prefix `kev-due:` is distinct; `parse_gate` checks exact prefixes. |
| Negative `kev_due_in_days` confusing in CSV | Document clearly: negative = overdue. Keep `kev_overdue_days` as the non-negative view. |
| `as_of` not threaded to live scan | Not required for this feature. Demo and tests cover determinism. Live scan uses UTC now. |
| KEV catalog missing `dueDate` for some entries | `kev_due_in_days` and `kev_overdue_days` are null when `dueDate` absent. Gate only evaluates findings with a due date. |
| CSV column order change breaks consumers | Append new columns at end; `--columns` lets users select explicit order. |

## 6. Acceptance Criteria

1. **Gate `kev-due:N` parses and validates**
   - `kev-due:0`, `kev-due:7`, `kev-due:30` accepted.
   - Non-integer, negative N, or missing N → exit 2 with clear error.

2. **Gate `kev-due:N` evaluates correctly**
   - Finding with `dueDate = as_of + 3 days` → trips `kev-due:7`, not `kev-due:2`.
   - Finding with `dueDate = as_of - 5 days` → trips `kev-due:0`, `kev-due:7`, `kev-due:30`.
   - Finding with no `dueDate` → never trips any `kev-due:N` gate.
   - Finding with `kev=False` → never trips.

3. **Output fields present and correct**
   - JSON: every KEV finding has `kev_date_added`, `kev_due_date`, `kev_due_in_days`, `kev_overdue_days`.
   - CSV: columns `kev_date_added`, `kev_due_date`, `kev_due_in_days`, `kev_overdue_days` appended to `COLUMNS`.
   - Markdown: "KEV added YYYY-MM-DD, due YYYY-MM-DD (in X days)" where X is signed.
   - HTML: KEV cell shows "KEV, due in X d" with signed X.

4. **Backward compatibility**
   - Existing `kev_overdue_days` values unchanged (still ≥ 0 or null).
   - Existing `kev-due` gate not added before (no conflict).
   - All existing tests pass.

5. **Tests offline and deterministic**
   - New pytest tests in `test_kev_due_date.py` and `test_v02_gate_csv_inventory.py`.
   - Use `run_demo(as_of="...")` for fixed-time scenarios.
   - No network access (conftest blocks sockets).

---

## Detailed Implementation Plan

### Affected Files & Functions

| File | Changes |
|------|---------|
| `src/patchorder/gate.py` | Add `kev-due` parsing and evaluation logic |
| `src/patchorder/report.py` | Add `kev_due_in_days` to `Finding`; compute in `assemble()` |
| `src/patchorder/briefing.py` | Update `_due_text`, `_kev_cell`, `_finding_dict` for new fields |
| `src/patchorder/csvout.py` | Extend `COLUMNS` tuple; update `render_csv` row dict |
| `tests/test_kev_due_date.py` | Add tests for `kev-due:N` gate, `kev_due_in_days`, `kev_date_added` in outputs |
| `tests/test_v02_gate_csv_inventory.py` | Add CLI gate tests for `kev-due:N` |

---

### 1. `src/patchorder/gate.py`

**Parse function (`parse_gate`)**
- Add new branch for `value.startswith("kev-due:")`.
- Extract integer N after colon.
- Validate: N ≥ 0, integer.
- Return `Gate("kev-due", float(N))` (threshold stored as float for consistency with `priority`/`epss`).
- Update error message to include `kev-due:N`.

**Evaluation function (`evaluate_gates`)**
- Add branch for `gate.kind == "kev-due"`:
  ```python
  threshold_days = int(gate.threshold)
  hits = [
      f for f in report.findings
      if f.kev and f.kev_due_date is not None and f.kev_due_in_days is not None and f.kev_due_in_days <= threshold_days
  ]
  ```
- Note: `kev_due_in_days ≤ N` captures "due within N days" (negative = overdue, 0 = today, positive = future).

**Gate label**
- `label()` method: return `f"kev-due:{self.threshold:g}"` for `kev-due` kind.

---

### 2. `src/patchorder/report.py`

**Finding dataclass**
- Add field: `kev_due_in_days: int | None = None`
- `kev_date_added` already exists as `kev_date` — rename for clarity? **Decision: keep `kev_date` as internal name, expose as `kev_date_added` in outputs.** No model change needed.

**`assemble()` function**
- After computing `kev_overdue_days = overdue_days(kev_due, as_of)`:
  ```python
  due_day = _parse_day(kev_due)
  as_of_day = _parse_day(as_of)
  if due_day is not None and as_of_day is not None:
      kev_due_in_days = (due_day - as_of_day).days  # positive = days left, negative = overdue
  else:
      kev_due_in_days = None
  ```
- Pass `kev_due_in_days=kev_due_in_days` to `Finding` constructor.

**`overdue_days()` helper**
- Keep as-is (returns `max(0, days_past)` or `None`).

---

### 3. `src/patchorder/briefing.py`

**`_due_text(finding, as_of)`**
- Update to use `kev_due_in_days`:
  ```python
  if finding.kev_due_in_days is not None:
      days = finding.kev_due_in_days
      if days < 0:
          return f"KEV due date {finding.kev_due_date} passed {-days} day{'s' if days != -1 else ''} before {as_of}"
      elif days == 0:
          return f"KEV due date {finding.kev_due_date} is today ({as_of})"
      else:
          return f"KEV due date {finding.kev_due_date} in {days} day{'s' if days != 1 else ''}"
  ```

**`_md_finding()`**
- Already calls `_due_text`; no change needed.

**`_kev_cell()` (HTML)**
- Update to show signed days:
  ```python
  if finding.kev_due_in_days is not None:
      return f"KEV, due in {finding.kev_due_in_days:+d} d"
  return "KEV"
  ```

**`_finding_dict()` (JSON)**
- Add keys:
  ```python
  "kev_date_added": finding.kev_date,
  "kev_due_in_days": finding.kev_due_in_days,
  ```

---

### 4. `src/patchorder/csvout.py`

**`COLUMNS` tuple**
- Append four new columns at the end:
  ```python
  COLUMNS = (
      ...,
      "kev_due_date", "kev_overdue_days",
      "kev_date_added", "kev_due_in_days",
  )
  ```

**`render_csv()` row dict**
- Add entries:
  ```python
  "kev_date_added": _cell(f.kev_date),
  "kev_due_in_days": _cell(f.kev_due_in_days),
  ```

---

### 5. Tests

#### `tests/test_kev_due_date.py`

**New test: `test_kev_due_in_days_signed()`**
```python
def test_kev_due_in_days_signed():
    report = run_demo(as_of="2026-11-03")
    gateway = report.findings[0]  # CVE-2026-104935, due 2026-10-16
    assert gateway.kev_due_in_days == -18
    assert gateway.kev_overdue_days == 18
    lab = next(f for f in report.findings if f.asset_id == "vpn-gateway-lab")
    assert lab.kev_due_in_days == -1
    assert lab.kev_overdue_days == 1
```

**New test: `test_kev_due_gate_within_window()`**
```python
def test_kev_due_gate_within_window():
    early = run_demo(as_of="2026-10-10")  # before both due dates
    # CVE-2026-104935 due 2026-10-16 (in 6 days), CVE-2026-111357 due 2026-11-02 (in 23 days)
    assert evaluate_gates(early, [parse_gate("kev-due:7")])[0].startswith("--fail-on kev-due:7: 1 finding(s)")
    assert evaluate_gates(early, [parse_gate("kev-due:30")])[0].startswith("--fail-on kev-due:30: 2 finding(s)")
    assert evaluate_gates(early, [parse_gate("kev-due:5")]) == []

    late = run_demo(as_of="2026-11-03")  # both overdue
    assert "4 finding(s)" in evaluate_gates(late, [parse_gate("kev-due:0")])[0]
    assert "4 finding(s)" in evaluate_gates(late, [parse_gate("kev-due:7")])[0]
```

**New test: `test_kev_due_gate_invalid_input()`**
```python
def test_kev_due_gate_invalid_input():
    for bad in ("kev-due:x", "kev-due:-1", "kev-due:", "kev-due:3.5"):
        with pytest.raises(PatchorderError, match="kev-due needs a non-negative integer"):
            parse_gate(bad)
```

**New test: `test_kev_date_added_in_outputs()`**
```python
def test_kev_date_added_in_outputs():
    report = run_demo(as_of="2026-11-03")
    # JSON
    payload = json.loads(render_json(report))
    row = next(f for f in payload["findings"] if f["asset_id"] == "vpn-gateway" and f["cve_id"] == "CVE-2026-104935")
    assert row["kev_date_added"] == "2026-10-13"
    assert row["kev_due_in_days"] == -18
    # CSV
    rows = list(csv.DictReader(io.StringIO(render_csv(report))))
    lab = next(r for r in rows if r["asset_id"] == "vpn-gateway-lab")
    assert lab["kev_date_added"] == "2026-10-30"
    assert lab["kev_due_in_days"] == "-1"
    # Markdown
    markdown = render_markdown(report)
    assert "KEV added 2026-10-13, due 2026-10-16 (in -18 days)" in markdown
```

#### `tests/test_v02_gate_csv_inventory.py`

**New test: `test_cli_kev_due_gate()`**
```python
def test_cli_kev_due_gate(capsys):
    # as_of not exposed via CLI; demo uses fixed fixture dates.
    # The demo fixture has KEV due dates 2026-10-16 and 2026-11-02.
    # run_demo() uses utc_now() for as_of, which varies. Use main with demo and a fixed as_of is not possible via CLI.
    # Instead test the gate logic directly (already in test_kev_due_date.py).
    # This test verifies the CLI parses the gate without error.
    assert main(["demo", "--fail-on", "kev-due:0", "--format", "json"]) in (0, 4)  # depends on real date
    captured = capsys.readouterr()
    assert "gate:" in captured.err
```

**New test: `test_cli_kev_due_invalid()`**
```python
def test_cli_kev_due_invalid(capsys):
    assert main(["demo", "--fail-on", "kev-due:x"]) == 2
    assert "kev-due needs a non-negative integer" in capsys.readouterr().err
```

---

### 6. Documentation Updates

- **README.md**: Add `kev-due:N` to the `--fail-on` examples table and description.
- **CHANGELOG.md**: Add entry under "Added" for the new gate and output fields.

---

### 7. Error Behavior Summary

| Error Condition | Exit Code | Message |
|-----------------|-----------|---------|
| `--fail-on kev-due:x` (non-integer) | 2 | `--fail-on kev-due:x: kev-due needs a non-negative integer` |
| `--fail-on kev-due:-1` | 2 | `--fail-on kev-due:-1: kev-due needs a non-negative integer` |
| `--fail-on kev-due:` (empty) | 2 | `--fail-on kev-due:: kev-due needs a non-negative integer` |
| `--fail-on kev-due:3.5` | 2 | `--fail-on kev-due:3.5: kev-due needs a non-negative integer` |

---

### 8. Test Cases Summary (pytest)

| Test | Description |
|------|-------------|
| `test_kev_due_in_days_signed` | `kev_due_in_days` negative for overdue, positive for future, zero for today |
| `test_kev_due_gate_within_window` | Gate trips when due date ≤ N days from as_of |
| `test_kev_due_gate_invalid_input` | Parse rejects non-integer, negative, empty, float |
| `test_kev_date_added_in_outputs` | `kev_date_added` and `kev_due_in_days` appear in JSON, CSV, Markdown |
| `test_kev_due_gate_excludes_non_kev` | Non-KEV findings never trip `kev-due:N` |
| `test_kev_due_gate_excludes_missing_due_date` | KEV findings without dueDate never trip |
| `test_cli_kev_due_gate` | CLI accepts `kev-due:N` and runs |
| `test_cli_kev_due_invalid` | CLI rejects invalid `kev-due:` values with exit 2 |

---

### 9. Scope & Diff Estimate

- **Files modified**: 5 source files + 2 test files
- **Lines changed**: ~120 lines (well under 300)
- **No new dependencies**
- **No database/schema changes**
- **No network behavior changes**
- **Single PR, single topic**