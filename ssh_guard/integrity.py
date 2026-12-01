"""Intégrité des preuves : empreinte SHA-256 d'un fichier."""
from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK_SIZE = 1024 * 1024  # 1 Mio


def sha256_file(path: Path | str, chunk_size: int = CHUNK_SIZE) -> str:
    """Calcule le SHA-256 d'un fichier par blocs (mémoire constante)."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()
