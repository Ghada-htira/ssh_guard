"""Géolocalisation des adresses IP avec une base MaxMind GeoLite2 hors ligne.

Aucune requête réseau : la base (.mmdb) est lue sur le disque. Fonctionne avec
GeoLite2-Country ou GeoLite2-City (le pays est toujours disponible ; la ville
seulement avec la base City). Les adresses privées ou réservées ne sont jamais
cherchées dans la base.

geoip2 n'est importé que si ce module l'est : le reste du projet reste utilisable
sans lui.
"""
from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

import geoip2.database
import geoip2.errors

from .models import LogEntry

PRIVATE = "privée"      # adresse non routable : inutile de la chercher dans la base
UNKNOWN = "?"           # adresse publique absente de la base
_CACHE_LIMIT = 10_000


@dataclass(frozen=True)
class GeoInfo:
    country_code: str
    country_name: str
    city: Optional[str] = None


class GeoLocator:
    """Interroge une base GeoLite2 ; les résultats sont mis en cache."""

    def __init__(self, database: Path | str | None = None, *, reader: Any = None) -> None:
        if reader is None:
            if database is None:
                raise ValueError("il faut une base .mmdb")
            reader = geoip2.database.Reader(str(database))
        self._reader = reader
        self._is_city = "City" in reader.metadata().database_type
        self._cache: dict[str, Optional[GeoInfo]] = {}

    def lookup(self, ip: str) -> Optional[GeoInfo]:
        """Retourne la localisation, ou None (adresse privée, invalide ou absente)."""
        if ip in self._cache:
            return self._cache[ip]
        info = self._lookup_uncached(ip)
        if len(self._cache) >= _CACHE_LIMIT:
            self._cache.clear()
        self._cache[ip] = info
        return info

    def _lookup_uncached(self, ip: str) -> Optional[GeoInfo]:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not address.is_global:
            return None
        try:
            if self._is_city:
                response = self._reader.city(ip)
                city = response.city.name
            else:
                response = self._reader.country(ip)
                city = None
        except geoip2.errors.AddressNotFoundError:
            return None
        code = response.country.iso_code
        if not code:
            return None
        return GeoInfo(code, response.country.name or code, city)

    def label(self, ip: str) -> str:
        """Étiquette courte pour l'affichage : code pays, « privée » ou « ? »."""
        info = self.lookup(ip)
        if info is not None:
            return info.country_code
        try:
            return UNKNOWN if ipaddress.ip_address(ip).is_global else PRIVATE
        except ValueError:
            return UNKNOWN

    def close(self) -> None:
        self._reader.close()

    def __enter__(self) -> "GeoLocator":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


@dataclass(frozen=True)
class CountryStats:
    country: str          # code pays, « privée » ou « ? »
    name: str
    ips: int
    failures: int


def failures_by_country(entries: Iterable[LogEntry], locator: GeoLocator) -> list[CountryStats]:
    """Échecs d'authentification et IP distinctes par pays, du plus actif au moins actif."""
    failures: Counter[str] = Counter()
    ips: dict[str, set[str]] = {}
    names: dict[str, str] = {}
    for entry in entries:
        if not entry.event_type.is_failure:
            continue
        info = locator.lookup(entry.ip)
        code = locator.label(entry.ip)
        names.setdefault(code, info.country_name if info else code)
        failures[code] += 1
        ips.setdefault(code, set()).add(entry.ip)
    return [CountryStats(c, names[c], len(ips[c]), n) for c, n in failures.most_common()]
