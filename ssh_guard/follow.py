"""Suivi continu d'un fichier en croissance (équivalent de `tail -f`)."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import BinaryIO, Callable, Iterator, Optional


def _reopen_if_rotated(path: Path, handle: BinaryIO, inode: int) -> tuple[BinaryIO, int, bool]:
    """Gère la rotation (remplacement du fichier) et la troncature.

    Appelée uniquement quand le fichier courant est entièrement lu. Le booléen
    retourné indique qu'on a changé de fichier ou rembobiné : il y a donc
    probablement du contenu à lire tout de suite.
    """
    try:
        stat = os.stat(path)
    except FileNotFoundError:
        return handle, inode, False   # rotation en cours : le nouveau fichier n'existe pas encore
    if inode and stat.st_ino != inode:
        handle.close()                # nouveau fichier sous le même nom : on le lit depuis le début
        new_handle = path.open("rb")
        return new_handle, os.fstat(new_handle.fileno()).st_ino, True
    if stat.st_size < handle.tell():
        handle.seek(0)                # fichier tronqué (copytruncate) : on repart du début
        return handle, inode, True
    return handle, inode, False


def follow_lines(
    path: Path | str,
    *,
    from_start: bool = False,
    poll_interval: float = 1.0,
    stop: Optional[Callable[[], bool]] = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Iterator[str]:
    """Générateur infini : retourne chaque nouvelle ligne complète du fichier.

    - Par défaut, démarre à la fin du fichier (seules les lignes futures sont
      lues) ; `from_start=True` rejoue d'abord tout le contenu existant.
    - Scrutation périodique (`poll_interval` secondes) : aucune dépendance externe
      et comportement identique sous Windows, Linux et macOS.
    - Une ligne écrite à moitié n'est retournée qu'une fois son `\\n` arrivé.
    - Rotation et troncature du fichier sont détectées (voir `_reopen_if_rotated`).
    - `stop` (optionnel) est testé avant chaque lecture ; `sleep` est injectable
      pour que les tests n'attendent pas réellement. Interruption : Ctrl+C
      (KeyboardInterrupt) ou `close()` du générateur.
    """
    path = Path(path)
    handle = path.open("rb")
    try:
        if not from_start:
            handle.seek(0, os.SEEK_END)
        inode = os.fstat(handle.fileno()).st_ino
        while True:
            if stop is not None and stop():
                return
            position = handle.tell()
            raw = handle.readline()
            if raw.endswith(b"\n"):
                yield raw.decode("utf-8", errors="replace")
                continue
            if raw:
                handle.seek(position)  # ligne incomplète : on la relira une fois terminée
            handle, inode, changed = _reopen_if_rotated(path, handle, inode)
            if not changed:
                sleep(poll_interval)
    finally:
        handle.close()
