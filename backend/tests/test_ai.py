from app.ai import _safe_findings


def test_safe_findings_limits_count_and_field_lengths():
    result = _safe_findings({
        "findings": [
            {"title": "A" * 500, "severity": "High", "evidence": "B" * 1000, "remediation": "C" * 1000}
            for _ in range(40)
        ]
    })
    assert len(result) == 30
    assert len(result[0]["title"]) == 180
    assert len(result[0]["evidence"]) == 700
    assert len(result[0]["remediation"]) == 700


def test_safe_findings_ignores_non_dict_items():
    assert _safe_findings({"findings": ["ignore", None]}) == []
