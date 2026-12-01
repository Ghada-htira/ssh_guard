"""Tests du suivi de fichier. Aucun test n'attend réellement : `sleep` est simulé
et c'est lui qui écrit dans le fichier, ce qui rend les scénarios déterministes."""
import json
import sys

import pytest

import main as cli
from ssh_guard.detectors import BruteForceDetector, UserEnumerationDetector
from ssh_guard.engine import DetectionEngine
from ssh_guard.follow import follow_lines
from ssh_guard.live import append_alert_jsonl, process_stream
from ssh_guard.parser import LogParser


def collect(path, actions, **kwargs):
    """Lance follow_lines ; `actions[i]` est exécutée au (i+1)-ème sleep. Fin après toutes."""
    calls = []

    def fake_sleep(_seconds):
        index = len(calls)
        calls.append(_seconds)
        if index < len(actions):
            actions[index]()

    # +1 : laisse une dernière lecture après la dernière action
    stop = lambda: len(calls) > len(actions)
    lines = follow_lines(path, sleep=fake_sleep, stop=stop, **kwargs)
    # Windows : write_text() écrit \r\n ; on normalise pour comparer le contenu
    return [line.replace("\r\n", "\n") for line in lines]


def append(path, text):
    def action():
        with path.open("ab") as handle:
            handle.write(text.encode())
    return action


def test_follow_skips_existing_content_by_default(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("old\n")
    assert collect(log, [append(log, "new1\nnew2\n")]) == ["new1\n", "new2\n"]


def test_follow_from_start_replays_existing_content(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("old\n")
    assert collect(log, [append(log, "new\n")], from_start=True) == ["old\n", "new\n"]


def test_follow_waits_for_complete_line(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("")
    got = collect(log, [append(log, "abc"), append(log, "def\n")])
    assert got == ["abcdef\n"]


def test_follow_handles_truncation(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("aaaa\nbbbb\n")

    def truncate_and_write():
        log.write_text("cc\n")          # fichier plus court qu'avant

    assert collect(log, [truncate_and_write], from_start=True) == ["aaaa\n", "bbbb\n", "cc\n"]


@pytest.mark.skipif(sys.platform == "win32",
                    reason="Windows interdit de renommer un fichier ouvert")
def test_follow_handles_rotation(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("")

    def rotate():
        log.rename(tmp_path / "a.log.1")
        log.write_text("after rotation\n")

    assert collect(log, [rotate]) == ["after rotation\n"]


def test_follow_survives_missing_file_during_rotation(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("")
    # sous Windows on ne peut pas supprimer un fichier ouvert : on simule via un chemin absent
    if sys.platform == "win32":
        pytest.skip("suppression d'un fichier ouvert impossible sous Windows")
    got = collect(log, [log.unlink, lambda: log.write_text("back\n")])
    assert got == ["back\n"]


def test_follow_undecodable_bytes_do_not_crash(tmp_path):
    log = tmp_path / "a.log"
    log.write_bytes(b"")

    def write_bad():
        with log.open("ab") as handle:
            handle.write(b"caf\xe9\n")

    (line,) = collect(log, [write_bad])
    assert line.startswith("caf")


# ---------- Bout en bout : fichier -> parseur -> moteur -> alertes ----------

def fail_line(second, ip="9.9.9.9", user="root"):
    return (f"Dec 10 06:00:{second:02d} srv sshd[1]: Failed password for {user} "
            f"from {ip} port 22 ssh2\n")


def test_end_to_end_alert_appears_as_soon_as_threshold_is_reached(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("")
    parser = LogParser(log)
    engine = DetectionEngine([BruteForceDetector(3, 10, realtime=True),
                              UserEnumerationDetector(99, realtime=True)])
    seen_after_batch = []
    emitted = []

    def after_second_batch():
        seen_after_batch.append(len(emitted))   # alertes déjà reçues avant la 3e ligne

    actions = [
        append(log, fail_line(1) + fail_line(2)),
        after_second_batch,
        append(log, fail_line(3) + "garbage line\n"),
    ]
    lines = collect_lazy(log, actions)
    process_stream(lines, parser, engine, emitted.append)

    assert seen_after_batch == [0]               # 2 échecs : pas encore d'alerte
    assert len(emitted) == 1                     # le 3e déclenche l'alerte
    assert emitted[0].ip == "9.9.9.9"
    assert parser.stats.lines_read == 4
    assert parser.stats.recognized == 3


def collect_lazy(path, actions):
    """Comme collect, mais en générateur paresseux (alertes avant la fin du flux)."""
    calls = []

    def fake_sleep(_s):
        index = len(calls)
        calls.append(_s)
        if index < len(actions):
            actions[index]()

    return follow_lines(path, sleep=fake_sleep, stop=lambda: len(calls) > len(actions))


def test_append_alert_jsonl_writes_one_json_object_per_line(tmp_path):
    from datetime import datetime
    from ssh_guard.alerts import Alert, Severity
    alert = Alert(Severity.HIGH, "BRUTE_FORCE", "1.2.3.4", 7,
                  datetime(2025, 1, 1), datetime(2025, 1, 1, 0, 1), "é accent")
    out = tmp_path / "alerts.jsonl"
    append_alert_jsonl(alert, out)
    append_alert_jsonl(alert, out)
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2 and rows[0]["ip"] == "1.2.3.4"
    assert "é accent" in out.read_text(encoding="utf-8")   # accents conservés


# ---------- Ligne de commande ----------

def test_cli_follow_end_to_end(tmp_path, monkeypatch, capsys):
    log = tmp_path / "auth.log"
    log.write_text("")
    alerts_log = tmp_path / "alerts.jsonl"
    fake_lines = [fail_line(s) for s in range(1, 6)] + ["noise\n"]
    monkeypatch.setattr(cli, "follow_lines", lambda *a, **k: (line for line in fake_lines))

    assert cli.main([str(log), "--follow", "--alerts-log", str(alerts_log)]) == 0

    out = capsys.readouterr().out
    assert "BRUTE_FORCE" in out and "alertes : 1" in out
    (row,) = [json.loads(l) for l in alerts_log.read_text(encoding="utf-8").splitlines()]
    assert row["rule"] == "BRUTE_FORCE"


@pytest.mark.parametrize("extra", [
    ["--follow", "--json", "x.json"],
    ["--from-start"],
    ["--alerts-log", "x.jsonl"],
    ["--follow", "--poll-interval", "0"],
    ["--follow", "--poll-interval", "nan"],
    ["--follow", "--poll-interval", "abc"],
])
def test_cli_rejects_invalid_follow_options(tmp_path, extra):
    log = tmp_path / "a.log"
    log.write_text("")
    extra = [str(tmp_path / e) if e.endswith((".json", ".jsonl")) else e for e in extra]
    with pytest.raises(SystemExit) as info:
        cli.main([str(log), *extra])
    assert info.value.code == 2


def test_cli_alerts_log_cannot_be_the_analysed_file(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("")
    with pytest.raises(SystemExit):
        cli.main([str(log), "--follow", "--alerts-log", str(log)])
