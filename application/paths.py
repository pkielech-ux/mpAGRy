"""Ścieżki projektu MPAGR."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
LOG = ROOT / "log"
CACHE = ROOT / "cache"
BIN = ROOT / "bin"


def resolve(path, base=None) -> Path:
    p = Path(str(path)).expanduser()
    if not p.is_absolute():
        p = (base or ROOT) / p
    return p


def ensure_dirs(*paths) -> None:
    for p in paths or (DATA, LOG, CACHE):
        Path(p).mkdir(parents=True, exist_ok=True)


def project_root() -> Path:
    return ROOT
