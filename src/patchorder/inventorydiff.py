"""Deterministic, offline comparisons of two explicitly keyed inventories."""

from __future__ import annotations

import json
from dataclasses import asdict

from patchorder.models import Inventory

_FIELDS = ("product", "vendor", "version", "count", "owner", "exposure", "device_class")


def compare(before: Inventory, after: Inventory) -> dict:
    old = {asset.id: asset for asset in before.assets}
    new = {asset.id: asset for asset in after.assets}
    changes = []
    summary = {"added": 0, "removed": 0, "changed": 0}
    for asset_id in sorted(old.keys() | new.keys()):
        left, right = old.get(asset_id), new.get(asset_id)
        if left is None:
            row = {"kind": "added", "id": asset_id, "after": asdict(right)}
        elif right is None:
            row = {"kind": "removed", "id": asset_id, "before": asdict(left)}
        else:
            fields = {
                name: {"before": getattr(left, name), "after": getattr(right, name)}
                for name in _FIELDS
                if getattr(left, name) != getattr(right, name)
            }
            if not fields:
                continue
            row = {"kind": "changed", "id": asset_id, "fields": fields}
        summary[row["kind"]] += 1
        changes.append(row)
    return {"schema": "patchorder.inventory-diff/v1", "summary": summary, "changes": changes}


def describe(report: dict) -> str:
    """Quote inventory text so one cell cannot overwrite another in a terminal."""
    summary = report["summary"]
    lines = [f"{summary['added']} added, {summary['removed']} removed, {summary['changed']} changed"]
    for row in report["changes"]:
        lines.append(f"{row['kind']}: {json.dumps(row['id'])}")
        if row["kind"] == "changed":
            for name, values in row["fields"].items():
                lines.append(f"  {name}: {json.dumps(values['before'])} -> {json.dumps(values['after'])}")
        else:
            asset = row["after"] if row["kind"] == "added" else row["before"]
            lines.append(f"  {json.dumps(asset['product'])} {json.dumps(asset['version'])} ({asset['count']} hosts)")
    return "\n".join(lines)
