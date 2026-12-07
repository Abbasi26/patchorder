"""SARIF 2.1.0 export for findings without invented source locations."""

from __future__ import annotations

import json

from patchorder.report import Report, finding_sort_key


def render_sarif(report: Report) -> str:
    rules = [{"id": cve_id} for cve_id in sorted({item.cve_id for item in report.findings})]
    results = []
    for finding in sorted(report.findings, key=finding_sort_key):
        description = finding.description if finding.description != "" else "(no description)"
        results.append({
            "ruleId": finding.cve_id,
            "level": "warning",
            "message": {"text": f"{finding.cve_id} on {finding.asset_id}: {description}"},
            "properties": {
                "asset_id": finding.asset_id,
                "priority": finding.points,
                "kev": finding.kev,
                "kev_date": finding.kev_date,
                "kev_due": finding.kev_due_date,
                "kev_days_until_due": finding.kev_days_until_due,
                "kev_overdue_days": finding.kev_overdue_days,
            },
        })
    payload = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "patchorder", "rules": rules}},
            "results": results,
            "properties": {"as_of": report.as_of},
        }],
    }
    return json.dumps(payload, indent=2) + "\n"
