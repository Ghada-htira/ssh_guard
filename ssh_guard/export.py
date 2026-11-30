"""Export des alertes au format JSON."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Iterable

from .alerts import Alert


def alert_to_dict(alert: Alert) -> dict:
    """Représentation JSON-compatible d'une alerte (dates en ISO 8601)."""
    return {
        "severity": alert.severity.name,
        "rule": alert.rule,
        "ip": alert.ip,
        "count": alert.count,
        "start": alert.start.isoformat(),
        "end": alert.end.isoformat(),
        "description": alert.description,
    }


def export_alerts_json(alerts: Iterable[Alert], path: Path | str,
                       source: str | None = None) -> Path:
    """Écrit les alertes dans un fichier JSON (UTF-8) et retourne son chemin."""
    items = [alert_to_dict(a) for a in alerts]
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "source": source,
        "alert_count": len(items),
        "alerts": items,
    }
    out = Path(path)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out
