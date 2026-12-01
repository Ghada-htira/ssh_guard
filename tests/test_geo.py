"""Tests de la géolocalisation. Un faux lecteur remplace la base MaxMind : aucun
fichier .mmdb n'est nécessaire pour lancer les tests."""
from datetime import datetime
from types import SimpleNamespace

import geoip2.errors
import pytest

import geo_report
import main as cli
from ssh_guard.alerts import Alert, Severity
from ssh_guard.geo import GeoLocator, failures_by_country
from ssh_guard.live import format_alert
from ssh_guard.models import EventType, LogEntry

KNOWN = {"1.2.3.4": ("FR", "France", "Paris"), "5.6.7.8": ("CN", "China", "Beijing")}


class FakeReader:
    def __init__(self, database_type="GeoLite2-Country"):
        self.calls = []
        self._type = database_type

    def metadata(self):
        return SimpleNamespace(database_type=self._type)

    def _response(self, ip):
        self.calls.append(ip)
        if ip not in KNOWN:
            raise geoip2.errors.AddressNotFoundError(f"{ip} not found")
        code, name, city = KNOWN[ip]
        return SimpleNamespace(country=SimpleNamespace(iso_code=code, name=name),
                               city=SimpleNamespace(name=city))

    country = city = _response

    def close(self):
        pass


def entry(ip, kind=EventType.FAILED_PASSWORD):
    return LogEntry(datetime(2025, 12, 10, 6, 0, 0), ip, "root", kind)


def test_lookup_known_unknown_and_private():
    reader = FakeReader()
    geo = GeoLocator(reader=reader)
    assert geo.lookup("1.2.3.4").country_code == "FR"
    assert geo.lookup("9.9.9.9") is None             # publique mais absente de la base
    assert geo.lookup("192.168.1.1") is None         # privée
    assert "192.168.1.1" not in reader.calls          # jamais cherchée dans la base
    assert geo.lookup("pas une ip") is None


def test_labels():
    geo = GeoLocator(reader=FakeReader())
    assert (geo.label("1.2.3.4"), geo.label("10.0.0.1"), geo.label("9.9.9.9")) == ("FR", "privée", "?")


def test_results_are_cached():
    reader = FakeReader()
    geo = GeoLocator(reader=reader)
    for _ in range(3):
        geo.lookup("1.2.3.4")
        geo.lookup("9.9.9.9")
    assert reader.calls == ["1.2.3.4", "9.9.9.9"]


def test_city_database_returns_city():
    geo = GeoLocator(reader=FakeReader("GeoLite2-City"))
    assert geo.lookup("5.6.7.8").city == "Beijing"
    assert GeoLocator(reader=FakeReader()).lookup("5.6.7.8").city is None


def test_failures_by_country_counts_only_failures():
    geo = GeoLocator(reader=FakeReader())
    entries = [entry("1.2.3.4"), entry("1.2.3.4"), entry("5.6.7.8"), entry("10.0.0.1"),
               entry("1.2.3.4", EventType.ACCEPTED)]
    stats = failures_by_country(entries, geo)
    assert [(s.country, s.failures, s.ips) for s in stats] == [
        ("FR", 2, 1), ("CN", 1, 1), ("privée", 1, 1)]
    assert stats[0].name == "France"


def test_format_alert_adds_country_only_when_given():
    alert = Alert(Severity.HIGH, "BRUTE_FORCE", "1.2.3.4", 9, datetime(2025, 1, 1), datetime(2025, 1, 1), "x")
    assert format_alert(alert).endswith("x")
    assert format_alert(alert, "FR").endswith("x  [FR]")


def test_cli_geo_adds_country_to_alerts(tmp_path, monkeypatch, capsys):
    log = tmp_path / "auth.log"
    log.write_text("".join(
        f"Dec 10 06:00:{s:02d} srv sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
        for s in range(1, 7)))
    db = tmp_path / "fake.mmdb"
    db.write_bytes(b"")
    monkeypatch.setattr("ssh_guard.geo.GeoLocator", lambda path: GeoLocator(reader=FakeReader()))
    assert cli.main([str(log), "--geo", str(db)]) == 0
    assert "[FR]" in capsys.readouterr().out


def test_cli_geo_rejects_missing_file(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("")
    with pytest.raises(SystemExit):
        cli.main([str(log), "--geo", str(tmp_path / "absent.mmdb")])


def test_cli_geo_reports_unreadable_database(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text("")
    db = tmp_path / "broken.mmdb"
    db.write_bytes(b"ceci n'est pas une base MaxMind")
    with pytest.raises(SystemExit):
        cli.main([str(log), "--geo", str(db)])
    assert "illisible" in capsys.readouterr().err


def test_geo_report_writes_files(tmp_path, monkeypatch):
    log = tmp_path / "auth.log"
    lines = [f"Dec 10 06:00:{s:02d} srv sshd[1]: Failed password for root from {ip} port 22 ssh2\n"
             for s in range(1, 5) for ip in ("1.2.3.4", "5.6.7.8")]
    log.write_text("".join(lines))
    db = tmp_path / "fake.mmdb"
    db.write_bytes(b"")
    monkeypatch.setattr(geo_report, "GeoLocator", lambda path: GeoLocator(reader=FakeReader()))
    out = tmp_path / "out"
    assert geo_report.main([str(log), "--geo", str(db), "--output-dir", str(out)]) == 0
    text = (out / "geo_report.md").read_text(encoding="utf-8")
    assert "France" in text and "MaxMind" in text
    assert (out / "geo_countries.png").stat().st_size > 1000
