from patchorder.records import parse_epss


def test_epss_rejects_impossible_probabilities_and_tolerates_invalid_percentile():
    items = [
        {"cve": f"CVE-2026-{i:04d}", "epss": invalid}
        for i, invalid in enumerate((True, -0.1, 1.1, "NaN", "inf", "unknown"))
    ] + [
        {"cve": "CVE-2026-1000", "epss": "0", "percentile": True},
        {"cve": "CVE-2026-1001", "epss": "1", "percentile": "1.1"},
        {"cve": "CVE-2026-1002", "epss": "0.5", "percentile": "bad"},
        {"cve": "CVE-2026-1003", "epss": "0.5", "percentile": "0"},
    ]
    accepted = parse_epss({"data": items})
    assert list(accepted) == ["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"]
    assert [score.percentile for score in accepted.values()] == [None, None, None, 0.0]
