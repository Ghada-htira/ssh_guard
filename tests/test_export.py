import json
from datetime import datetime

from ssh_guard.alerts import Alert, Severity
from ssh_guard.export import alert_to_dict, export_alerts_json

ALERT = Alert(Severity.HIGH, "BRUTE_FORCE", "1.2.3.4", 12,
              datetime(2025, 12, 10, 8, 0, 0), datetime(2025, 12, 10, 8, 5, 0),
              "12 échecs d'authentification")


def test_alert_to_dict_fields():
    d = alert_to_dict(ALERT)
    assert d["severity"] == "HIGH"
    assert d["start"] == "2025-12-10T08:00:00"
    assert d["count"] == 12 and d["ip"] == "1.2.3.4"


def test_export_writes_valid_json(tmp_path):
    out = export_alerts_json([ALERT], tmp_path / "alerts.json", source="x.log")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["alert_count"] == 1 and data["source"] == "x.log"
    assert data["alerts"][0]["rule"] == "BRUTE_FORCE"
    assert "échecs" in data["alerts"][0]["description"]   # UTF-8 conservé


def test_export_empty_list(tmp_path):
    out = export_alerts_json([], tmp_path / "empty.json")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["alerts"] == [] and data["alert_count"] == 0
