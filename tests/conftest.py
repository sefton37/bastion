"""
conftest.py — Shared fixtures for Bastion v0 tests (Spec #222).

Provides:
  - tmp_bastion_db: isolated bastion.db in a temp dir, WAL mode
  - tmp_archive_db: isolated bastion-archive.db in a temp dir, WAL mode
  - bastion_repo: Path constant for the repo root
"""

import os
import sqlite3
from pathlib import Path

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def tmp_bastion_db(tmp_path, monkeypatch):
    """Create an isolated bastion.db in tmp_path with correct schema.

    Sets BASTION_BASE_DIR so db.py resolves to tmp_path.
    Returns the Path to the created bastion.db.

    Fails pre-implementation with ModuleNotFoundError (db.py absent).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    import sys
    for mod_name in list(sys.modules.keys()):
        if mod_name == "db":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))

    import db as _db
    db_path = tmp_path / "bastion.db"
    _db.init_bastion_db(db_path)
    yield db_path

    for mod_name in list(sys.modules.keys()):
        if mod_name == "db":
            del sys.modules[mod_name]


@pytest.fixture
def tmp_archive_db(tmp_path, monkeypatch):
    """Create an isolated bastion-archive.db in tmp_path with correct schema.

    Returns the Path to the created bastion-archive.db.

    Fails pre-implementation with ModuleNotFoundError (db.py absent).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    import sys
    for mod_name in list(sys.modules.keys()):
        if mod_name == "db":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))

    import db as _db
    archive_path = tmp_path / "bastion-archive.db"
    _db.init_archive_db(archive_path)
    yield archive_path

    for mod_name in list(sys.modules.keys()):
        if mod_name == "db":
            del sys.modules[mod_name]
