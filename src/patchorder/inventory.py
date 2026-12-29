"""Load inventory.yaml. Versions must be quoted strings so 1.10 does not become 1.1."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from patchorder.errors import PatchorderError
from patchorder.models import Asset, Inventory

_EXPOSURES = {"internet": "internet", "internal": "internal"}
_DEVICE_CLASSES = {"windows": "windows", "windows-client": "windows", "windows-server": "windows-server"}
_SLUG = re.compile(r"[^a-z0-9]+")


class _InventoryLoader(yaml.SafeLoader):
    """Reject repeated explicit fields before YAML merge keys are expanded."""

    def get_single_data(self):
        node = self.get_single_node()
        if node is None:
            return None
        pending = [node]
        visited = set()
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            if isinstance(current, yaml.MappingNode):
                fields = set()
                for key, value in current.value:
                    if isinstance(key, yaml.ScalarNode) and key.tag in {
                        "tag:yaml.org,2002:str", "tag:yaml.org,2002:merge"
                    }:
                        identity = (key.tag, key.value)
                        if identity in fields:
                            raise yaml.constructor.ConstructorError(
                                "while reading inventory mapping", current.start_mark,
                                "duplicate inventory field", key.start_mark,
                            )
                        fields.add(identity)
                    pending.extend((key, value))
            elif isinstance(current, yaml.SequenceNode):
                pending.extend(current.value)
        return self.construct_document(node)


def _require_mapping(data: object, path: Path) -> dict:
    if not isinstance(data, dict):
        raise PatchorderError(f"{path}: inventory file must be a mapping")
    return data


def _string(value: object, label: str) -> str:
    if isinstance(value, bool) or value is None:
        raise PatchorderError(f"{label} is missing")
    if isinstance(value, float):
        raise PatchorderError(
            f"{label} was read as the number {value}. Quote versions in YAML "
            '(version: "1.25.2"). An unquoted 1.10 would be read as 1.1.'
        )
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, str) or not value.strip():
        raise PatchorderError(f"{label} must be a string")
    text = value.strip()
    if len(text) > 80:
        raise PatchorderError(f"{label} is longer than 80 characters")
    return text


def _slug(vendor: str, product: str, version: str, used: set[str]) -> str:
    raw = "-".join(part for part in (vendor, product, version) if part)
    slug = _SLUG.sub("-", raw.lower()).strip("-") or "asset"
    base = slug
    number = 2
    while slug in used:
        slug = f"{base}-{number}"
        number += 1
    used.add(slug)
    return slug



def _parse_device_class(value: object, where: str) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, bool) or not isinstance(value, str):
        raise PatchorderError(
            f"{where} device_class must be windows, windows-server, or omitted"
        )
    key = value.strip().lower()
    parsed = _DEVICE_CLASSES.get(key)
    if parsed is None:
        raise PatchorderError(
            f"{where} device_class {value!r} must be windows, windows-server, or omitted"
        )
    return parsed


def load_inventory(
    path: Path, *, require_explicit_ids: bool = False, allow_empty: bool = False
) -> Inventory:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise PatchorderError(f"cannot read inventory {path}: {exc}") from exc
    return parse_inventory(text, path, require_explicit_ids=require_explicit_ids, allow_empty=allow_empty)


def parse_inventory(
    text: str, path: Path, *, require_explicit_ids: bool = False, allow_empty: bool = False
) -> Inventory:
    """Validate inventory YAML, including newly generated text before it is saved."""
    try:
        data = yaml.load(text, Loader=_InventoryLoader)
    except yaml.YAMLError as exc:
        raise PatchorderError(f"{path} is not valid YAML: {exc}") from exc
    mapping = _require_mapping(data, path)
    schema = mapping.get("schema")
    if schema is not None and schema != "patchorder.inventory/v1":
        raise PatchorderError(f"{path}: unsupported schema {schema!r}")
    name = mapping.get("name") or path.stem
    if not isinstance(name, str):
        raise PatchorderError(f"{path}: name must be a string")
    assets = mapping.get("assets")
    if not isinstance(assets, list) or (not allow_empty and not assets):
        requirement = "a list" if allow_empty else "a non-empty list"
        raise PatchorderError(f"{path}: assets must be {requirement}")
    used: set[str] = set()
    loaded: list[Asset] = []
    for index, raw in enumerate(assets, start=1):
        if not isinstance(raw, dict):
            raise PatchorderError(f"{path}: asset {index} must be a mapping")
        where = f"{path} asset {index}"
        product = _string(raw.get("product"), f"{where} product")
        vendor = raw.get("vendor", "")
        if vendor is None:
            vendor = ""
        if isinstance(vendor, float):
            raise PatchorderError(f"{where} vendor must be a string")
        if not isinstance(vendor, str):
            raise PatchorderError(f"{where} vendor must be a string")
        vendor = vendor.strip()
        version = _string(raw.get("version"), f"{where} version")
        count = raw.get("count")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise PatchorderError(f"{where} count must be a non-negative integer")
        owner = raw.get("owner")
        if not isinstance(owner, str) or not owner.strip():
            raise PatchorderError(f"{where} owner must be a string")
        exposure_raw = raw.get("exposure")
        if not isinstance(exposure_raw, str):
            raise PatchorderError(f"{where} exposure must be internet or internal")
        exposure = _EXPOSURES.get(exposure_raw.strip().lower())
        if exposure is None:
            raise PatchorderError(f"{where} exposure must be internet or internal")
        device_class = _parse_device_class(raw.get("device_class"), where)
        asset_id = raw.get("id")
        if require_explicit_ids and (not isinstance(asset_id, str) or not asset_id.strip()):
            raise PatchorderError(f"{where} must have an explicit, non-empty id for inventory diff")
        if asset_id is None or asset_id == "":
            asset_id = _slug(vendor, product, version, used)
        elif not isinstance(asset_id, str):
            raise PatchorderError(f"{where} id must be a string")
        else:
            asset_id = asset_id.strip()
            if not asset_id:
                raise PatchorderError(f"{where} id must not be blank; omit it to generate an id")
            if asset_id in used:
                raise PatchorderError(f"{where} duplicates id {asset_id}")
            used.add(asset_id)
        loaded.append(
            Asset(
                id=asset_id,
                product=product,
                vendor=vendor,
                version=version,
                count=count,
                owner=owner.strip(),
                exposure=exposure,
                device_class=device_class,
            )
        )
    return Inventory(name=name.strip(), assets=loaded, source=str(path))
