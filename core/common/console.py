"""Force la sortie console en UTF-8.

Sous Windows, la console utilise par défaut cp1252, qui ne sait pas afficher
certains caractères (accents, symboles). On reconfigure stdout/stderr en UTF-8
pour éviter les plantages et l'affichage mojibake.
"""
from __future__ import annotations

import sys


def force_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # Python 3.7+
        except (AttributeError, ValueError):
            pass
