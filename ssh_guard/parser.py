"""Lecture paresseuse et analyse (regex) d'un fichier de logs sshd."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator, Optional

from .models import EventType, LogEntry

# Le format syslog classique n'indique pas l'année : choix explicite et documenté.
# On prend 2025 par défaut (valeur arbitraire, bissextile = non) ; modifiable via
# le paramètre `year`. Seuls les écarts entre dates comptent pour la détection.
DEFAULT_YEAR = 2025

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}

# En-tête syslog : "Dec 10 06:55:46 LabSZ-server sshd[24200]: <message>"
_HEADER = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)

_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"

# Ordre important : "invalid user" doit être testé avant le cas général.
_PATTERNS: tuple[tuple[EventType, re.Pattern[str]], ...] = (
    (EventType.FAILED_PASSWORD_INVALID_USER,
     re.compile(rf"^Failed password for invalid user (?P<user>.*?) from {_IP} port \d+")),
    (EventType.FAILED_PASSWORD,
     re.compile(rf"^Failed password for (?P<user>\S+) from {_IP} port \d+")),
    (EventType.ACCEPTED,
     re.compile(rf"^Accepted \S+ for (?P<user>\S+) from {_IP} port \d+")),
    (EventType.MAX_AUTH_EXCEEDED,
     re.compile(rf"^error: maximum authentication attempts exceeded for "
                rf"(?:invalid user )?(?P<user>.*?) from {_IP} port \d+")),
    (EventType.INVALID_USER,
     re.compile(rf"^Invalid user (?P<user>.*?) from {_IP}\s*$")),
)


@dataclass
class ParserStats:
    """Compteurs consultables après (ou pendant) le traitement."""

    lines_read: int = 0
    recognized: int = 0

    @property
    def ignored(self) -> int:
        return self.lines_read - self.recognized


class LogParser:
    """Transforme un fichier de logs sshd en flux de LogEntry."""

    def __init__(self, path: Path | str, year: int = DEFAULT_YEAR) -> None:
        self.path = Path(path)
        self.year = year
        self.stats = ParserStats()

    def parse_line(self, line: str, line_number: int = 0) -> Optional[LogEntry]:
        """Analyse une ligne ; retourne None si elle n'est pas pertinente."""
        header = _HEADER.match(line.rstrip("\r\n"))
        if header is None:
            return None
        message = header.group("msg")
        for event_type, pattern in _PATTERNS:
            match = pattern.match(message)
            if match is None:
                continue
            ip = match.group("ip")
            try:
                ipaddress.ip_address(ip)
                timestamp = datetime(
                    self.year, _MONTHS[header.group("month")], int(header.group("day")),
                    int(header.group("h")), int(header.group("m")), int(header.group("s")),
                )
            except (ValueError, KeyError):
                return None  # IP ou date invalide : ligne mal formée
            return LogEntry(timestamp, ip, match.group("user"), event_type, line_number)
        return None

    def parse_lines(self, lines: Iterable[str]) -> Iterator[LogEntry]:
        """Générateur : analyse un flux de lignes quelconque (fichier, suivi en continu...).

        Les compteurs sont cumulés (non remis à zéro). Les numéros de ligne sont
        relatifs au flux reçu : en mode suivi sans --from-start, ils commencent à 1
        à la première ligne nouvelle, pas au début du fichier.
        """
        for number, line in enumerate(lines, start=1):
            self.stats.lines_read += 1
            entry = self.parse_line(line, number)
            if entry is not None:
                self.stats.recognized += 1
                yield entry

    def parse(self) -> Iterator[LogEntry]:
        """Générateur : lit le fichier ligne par ligne, sans le charger en mémoire.

        Les compteurs sont remis à zéro à chaque appel.
        """
        self.stats = ParserStats()
        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            yield from self.parse_lines(handle)
