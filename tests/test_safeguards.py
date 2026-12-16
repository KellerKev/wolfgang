"""Safeguards for the persisted permission store (wolfgang/core/permissions.py).

Covers:
  (a) the persisted permissions.json is written 0600,
  (b) a group/world-writable permissions.json is treated as untrusted on load,
  (c) dangerously-broad cached directory grants ("/", $HOME) are never honored.

All offline; uses tmp_path.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from wolfgang.core.permissions import (
    PermissionsStore,
    make_file_read_dir_key,
    persist_permission_decision,
)

WINDOWS = os.name == "nt"


def _perms_with_dir_grant(working_dir: str, directory: str) -> dict:
    key = json.dumps(
        make_file_read_dir_key(directory), sort_keys=True, separators=(",", ":")
    )
    return {
        "working_dirs": {
            working_dir: {"cache": {key: {"result": "granted", "created_at": "now"}}}
        }
    }


# --- (a) persisted file is 0600 -------------------------------------------


@pytest.mark.skipif(WINDOWS, reason="POSIX file modes")
def test_persisted_permissions_file_is_0600(tmp_path: Path) -> None:
    pj = tmp_path / "permissions.json"
    persist_permission_decision(
        pj,
        working_dir=str(tmp_path),
        key_obj=make_file_read_dir_key(str(tmp_path / "proj")),
        result="granted",
    )
    assert pj.is_file()
    mode = stat.S_IMODE(pj.stat().st_mode)
    assert mode == 0o600, oct(mode)


# --- (b) group/world-writable file is rejected on load --------------------


@pytest.mark.skipif(WINDOWS, reason="POSIX file modes")
def test_group_writable_permissions_file_is_ignored_on_load(tmp_path: Path) -> None:
    wd = str(tmp_path)
    proj = str(tmp_path / "proj")
    pj = tmp_path / "permissions.json"
    pj.write_text(json.dumps(_perms_with_dir_grant(wd, proj)), encoding="utf-8")
    os.chmod(pj, 0o660)  # group-writable

    store = PermissionsStore.from_file(pj, working_dir=wd)
    # Nothing from disk should be honored.
    assert store.match_dir_grant(key_type="file_read_dir", path=proj) is None
    assert store.check(make_file_read_dir_key(proj)) is None


@pytest.mark.skipif(WINDOWS, reason="POSIX file modes")
def test_trusted_owner_only_file_is_honored(tmp_path: Path) -> None:
    wd = str(tmp_path)
    proj = str(tmp_path / "proj")
    pj = tmp_path / "permissions.json"
    pj.write_text(json.dumps(_perms_with_dir_grant(wd, proj)), encoding="utf-8")
    os.chmod(pj, 0o600)

    store = PermissionsStore.from_file(pj, working_dir=wd)
    dec = store.match_dir_grant(key_type="file_read_dir", path=str(Path(proj) / "f"))
    assert dec is not None and dec.result == "granted"


# --- (c) dangerously-broad directory grants are not honored ---------------


@pytest.mark.skipif(WINDOWS, reason="uses POSIX root / home paths")
@pytest.mark.parametrize("danger", ["/", str(Path.home())])
def test_broad_dir_grant_not_honored(tmp_path: Path, danger: str) -> None:
    wd = str(tmp_path)
    perms = _perms_with_dir_grant(wd, danger)
    store = PermissionsStore(perms, working_dir=wd)
    # A target under the dangerous root must NOT be granted.
    target = str(Path(danger) / "anything")
    assert store.match_dir_grant(key_type="file_read_dir", path=target) is None


def test_normal_subdir_grant_still_honored(tmp_path: Path) -> None:
    wd = str(tmp_path)
    proj = str(tmp_path / "myproject")
    perms = _perms_with_dir_grant(wd, proj)
    store = PermissionsStore(perms, working_dir=wd)
    dec = store.match_dir_grant(
        key_type="file_read_dir", path=str(Path(proj) / "src" / "x.py")
    )
    assert dec is not None and dec.result == "granted"
