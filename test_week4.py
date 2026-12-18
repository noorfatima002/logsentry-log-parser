from app import analyze

LOG = """2026-01-15 10:00:00 LOGIN FAILED user=admin ip=203.0.113.50
2026-01-15 10:00:08 LOGIN FAILED user=admin ip=203.0.113.50
2026-01-15 10:00:15 LOGIN FAILED user=root ip=203.0.113.50
2026-01-15 10:00:22 LOGIN FAILED user=admin ip=203.0.113.50
2026-01-15 10:00:30 LOGIN FAILED user=test ip=203.0.113.50
2026-01-15 10:01:00 LOGIN SUCCESS user=ali ip=192.168.1.10
BROKEN LINE
"""


def test_summary_numbers():
    r = analyze(LOG, "simple", 5, 2)
    assert r["failed"] == 5
    assert r["success"] == 1
    assert r["total"] == 6
    assert r["ignored"] == 1


def test_alert_and_chart_data():
    r = analyze(LOG, "simple", 5, 2)
    assert [a["ip"] for a in r["alerts"]] == ["203.0.113.50"]
    assert r["per_minute"].sum() == 5


def test_empty_text_has_no_failures():
    r = analyze("", "simple")
    assert r["failed"] == 0 and r["alerts"] == []
