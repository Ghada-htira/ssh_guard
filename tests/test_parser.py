from datetime import datetime

import pytest

from ssh_guard.models import EventType, LogEntry
from ssh_guard.parser import LogParser

PREFIX = "Dec 10 06:55:46 LabSZ-server sshd[24200]: "


@pytest.fixture
def parser(tmp_path):
    return LogParser(tmp_path / "unused.log", year=2025)


def test_failed_password_valid_user(parser):
    e = parser.parse_line(PREFIX + "Failed password for root from 1.2.3.4 port 38926 ssh2")
    assert e == LogEntry(datetime(2025, 12, 10, 6, 55, 46), "1.2.3.4", "root",
                         EventType.FAILED_PASSWORD, 0)


def test_failed_password_invalid_user(parser):
    e = parser.parse_line(PREFIX + "Failed password for invalid user webmaster "
                          "from 173.234.31.186 port 38926 ssh2")
    assert e.event_type is EventType.FAILED_PASSWORD_INVALID_USER
    assert (e.username, e.ip) == ("webmaster", "173.234.31.186")


def test_accepted(parser):
    e = parser.parse_line(PREFIX + "Accepted password for fztu from 119.137.62.142 port 49116 ssh2")
    assert e.event_type is EventType.ACCEPTED and e.username == "fztu"


def test_invalid_user_notice(parser):
    e = parser.parse_line(PREFIX + "Invalid user admin from 5.6.7.8")
    assert e.event_type is EventType.INVALID_USER and e.username == "admin"


def test_max_auth_exceeded(parser):
    e = parser.parse_line(PREFIX + "error: maximum authentication attempts exceeded for "
                          "root from 1.2.3.4 port 5555 ssh2 [preauth]")
    assert e.event_type is EventType.MAX_AUTH_EXCEEDED


@pytest.mark.parametrize("line", [
    "",
    "n'importe quoi",
    PREFIX + "Connection closed by 1.2.3.4 [preauth]",
    PREFIX + "Failed password for root from 999.1.1.1 port 22 ssh2",  # IP invalide
])
def test_malformed_or_irrelevant_line_is_ignored(parser, line):
    assert parser.parse_line(line) is None


def test_entry_is_immutable(parser):
    e = parser.parse_line(PREFIX + "Failed password for root from 1.2.3.4 port 1 ssh2")
    with pytest.raises(AttributeError):
        e.ip = "9.9.9.9"


def test_counters_and_streaming(tmp_path):
    log = tmp_path / "sample.log"
    log.write_text(
        PREFIX + "Failed password for root from 1.2.3.4 port 1 ssh2\n"
        "ligne corrompue\n"
        + PREFIX + "Accepted password for bob from 1.2.3.4 port 2 ssh2\n"
        + PREFIX + "Connection closed by 1.2.3.4 [preauth]\n",
        encoding="utf-8",
    )
    p = LogParser(log)
    entries = p.parse()
    assert next(entries).username == "root"      # générateur paresseux
    assert p.stats.lines_read == 1
    rest = list(entries)
    assert len(rest) == 1
    assert (p.stats.lines_read, p.stats.recognized, p.stats.ignored) == (4, 2, 2)
