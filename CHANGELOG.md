# Changelog

## Unreleased

- Added deterministic SARIF 2.1.0 output for `demo` and `scan`, including existing KEV deadline fields and gate-compatible output.
- Removed internal restore notes and the original agent task prompt (`RESTORE_REPORT.md`, `SPEC.md`) from the repository root.
- KEV deadlines now include signed `kev_days_until_due`, the `kev_due` output alias, `kev_date` in CSV, the inclusive `kev-due:N` gate, injectable scan dates, and consistent overdue-first ordering across reports and actions.
- Inventory rows can set `device_class` to `windows` or `windows-server`. Shared build families such as 26100 then offer only the matching edition. A Windows Server vNext build (29621 or later), as documented for the Intune Insider preview, does not invent a CPE.
- CI: the setuptools build backend is in the hash-pinned `requirements-ci.txt`, and the project is installed with `--no-build-isolation`, so the build no longer downloads an unhashed setuptools.
- Dependabot: weekly Python updates (uv ecosystem) for `pyproject.toml`, `requirements-ci.in` and the hash-pinned `requirements-ci.txt`. `requirements-ci.txt` is now compiled from `requirements-ci.in` so Dependabot can recompile it with hashes.
- Demo: fictional Oracle Java SE rows for CVE-2026-114938 (Java4Shell) with a recorded NVD document (status Received, official Oracle CVSS 3.1 8.1, CNA affected versions, no invented CPE ranges or EPSS). The CVE is not in the demo KEV catalog. `from_nvd_cve` now reads NVD `affected` / `affectedData` when present; CPE `configurations` still win when both exist.
- Dependencies: runtime, dev and build requirements in `pyproject.toml` are pinned to exact versions (`==`). CI installs from the hash-pinned `requirements-ci.txt` (`pip install --require-hashes`), then the project itself with `--no-deps`. Prompted by the malicious `agent-framework` 1.26.1/1.26.2 releases on PyPI ([MAL-2026-20101](https://osv.dev/vulnerability/MAL-2026-20101)); none of these projects depend on it.
- `--columns NAMES` with `--format csv` on `scan` and `demo`: write only the named columns, in the given order. Unknown or repeated names exit 2 before any request.
- Docs: `docs/windows-autopatch.md` maps findings to the Windows Autopatch approval model (automatic/manual approval, deferral, expedite, pause), with Microsoft sources. A test keeps its example in sync with the demo output.
- KEV due dates: each KEV finding carries `kev_due_date` (KEV `dueDate`, or NVD `cisaActionDue` when no KEV file is loaded) and `kev_overdue_days` relative to the run's UTC date. Shown in Markdown, HTML, JSON (`as_of`) and as two new trailing CSV columns. Points are unchanged.
- `--fail-on kev-overdue`: exit 4 when a KEV finding is past its due date.
- Ivanti-style release strings (`22.8R2.4`) are split into CPE version `22.8` and update `r2.4`.
- Demo: fictional VPN gateway rows on Ivanti Connect Secure 22.8R2.4 and 22.8R2.5 with recorded NVD, KEV (catalog 2026.10.30) and EPSS data for CVE-2026-104935 and CVE-2026-111357.

## 0.2.0 - 2026-10-28

- `--fail-on kev|new|internet|priority:N` on `scan` and `demo` (repeatable). Exit 4 when a gate matches; the briefing is still printed.
- `--format csv`: one row per finding, sorted by priority, with spreadsheet formula injection neutralized.
- `patchorder inventory check`: offline lint for rows a scan cannot decide, duplicates, zero counts, and orphaned lock pins. `--strict` exits 4 on warnings.
- `patchorder inventory from-csv`: CSV export to inventory YAML with quoted versions and common header aliases.
- CI on Python 3.11 to 3.13 with demo gate and inventory check smoke steps.
- ROADMAP.md, issue forms, and a pull request template.
- Renamed the project from `patchwindow` to `patchorder`: package, CLI, environment variables, files and docs. Entries below use the old name.

## 0.1.0 - 2026-10-21

- First release.
- Inventory YAML, CPE candidates with a confidence score, and a lock file.
- Interactive and non-interactive `resolve`.
- Local version matching for NVD ranges, CVE List 5 version blocks, OpenSSH `p` suffixes, OpenSSL letter suffixes, and Windows builds such as `10.0.22631.4037`.
- Priority points from the loaded CISA KEV catalog, EPSS, CVSS, exposure, host count, and version-specific CSAF hits, with the arithmetic printed on every finding.
- Briefings in Markdown, HTML, and JSON, including top actions, what is new since the last state file, fixed-version hints, and source links.
- Disk cache, per-host spacing, and `--offline`. `demo` uses bundled fixtures and does not use the network.
- Optional OpenAI-compatible summary that is off unless `--llm` is passed and that sends CVE identifiers and description text only.
