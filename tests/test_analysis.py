from datetime import datetime

from ssh_guard.analysis import (entries_to_dataframe, hourly_distribution,
                                invalid_user_ratio, top_ips, top_usernames)
from ssh_guard.integrity import sha256_file
from ssh_guard.models import EventType, LogEntry


def e(hour, ip, user, kind):
    return LogEntry(datetime(2025, 12, 10, hour, 0, 0), ip, user, kind)


def sample():
    F, I, A = (EventType.FAILED_PASSWORD, EventType.FAILED_PASSWORD_INVALID_USER,
               EventType.ACCEPTED)
    return entries_to_dataframe([
        e(1, "1.1.1.1", "root", F), e(1, "1.1.1.1", "root", F),
        e(2, "2.2.2.2", "admin", I), e(2, "1.1.1.1", "bob", I),
        e(3, "3.3.3.3", "alice", A),
    ])


def test_top_ips_counts_only_failures():
    s = top_ips(sample())
    assert s["1.1.1.1"] == 3 and "3.3.3.3" not in s.index


def test_hourly_has_24_hours():
    s = hourly_distribution(sample())
    assert len(s) == 24 and s[1] == 2 and s[2] == 2 and s[3] == 0


def test_top_usernames():
    assert top_usernames(sample()).index[0] == "root"


def test_invalid_ratio():
    assert invalid_user_ratio(sample()) == 0.5


def test_ratio_without_failures():
    assert invalid_user_ratio(entries_to_dataframe([])) == 0.0


def test_sha256_known_value(tmp_path):
    f = tmp_path / "x.txt"
    f.write_bytes(b"abc")
    assert sha256_file(f, chunk_size=2) == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
