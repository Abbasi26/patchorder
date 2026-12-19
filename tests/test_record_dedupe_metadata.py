from dataclasses import replace

import pytest

from patchorder.models import Record
from patchorder.records import dedupe_records


@pytest.mark.parametrize("configured_first", [False, True])
def test_prefer_configured_record_without_discarding_kev_metadata(configured_first):
    bare = Record(
        "CVE-2026-0042", "advisory metadata", [], [], None, None, None,
        cisa_exploit_add="2026-12-17", cisa_name="Demo advisory",
        cisa_action_due="2027-01-08",
    )
    configured = Record(
        bare.cve_id, "version data", [{"nodes": []}], [], None, None, None,
        cisa_name="Preferred advisory title",
    )
    inputs = [configured, bare] if configured_first else [bare, configured]

    assert dedupe_records(inputs) == [
        replace(
            configured,
            cisa_exploit_add="2026-12-17",
            cisa_action_due="2027-01-08",
        )
    ]
    assert configured.cisa_exploit_add is None
