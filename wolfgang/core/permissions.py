from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _is_dangerous_grant_dir(directory: str) -> bool:
    """True if `directory` is too broad to ever honor as a cached grant.

    A first malicious write must not be able to seed a blanket grant on "/",
    the user's home directory, or an ancestor of home like "/Users" / "/home".
    """
    try:
        d = Path(directory).expanduser().resolve()
    except Exception:
        # If we can't even resolve it, treat it as dangerous.
        return True

    if d == Path(d.anchor or "/"):  # filesystem root
        return True

    try:
        home = Path.home().resolve()
    except Exception:
        home = None

    if home is not None:
        if d == home:
            return True
        # Ancestor of home (e.g. "/Users", "/home").
        if d in home.parents:
            return True

    return False


def _grant_key_is_dangerous(key_str: str) -> bool:
    """True if a persisted cache key encodes a too-broad directory grant."""
    try:
        key_obj = json.loads(key_str)
    except Exception:
        return False
    if not isinstance(key_obj, dict):
        return False
    directory = key_obj.get("directory")
    if not isinstance(directory, str) or not directory:
        return False
    return _is_dangerous_grant_dir(directory)


def _file_is_trusted(path: Path) -> bool:
    """True unless the on-disk permissions file is unsafe.

    Unsafe = group/world-writable, or not owned by the current user.
    A missing file is "trusted" (there is simply nothing to load).
    """
    try:
        st = path.stat()
    except FileNotFoundError:
        return True
    except Exception:
        # Can't stat it -> don't trust it.
        return False

    # Group- or world-writable.
    if st.st_mode & 0o022:
        logger.warning(
            "Refusing to trust group/world-writable permissions file: %s", path
        )
        return False

    # Not owned by the current user (skip on platforms without getuid, e.g. Windows).
    getuid = getattr(os, "getuid", None)
    if getuid is not None:
        try:
            if st.st_uid != getuid():
                logger.warning(
                    "Refusing to trust permissions file not owned by current user: %s",
                    path,
                )
                return False
        except Exception:
            return False

    return True


@dataclass
class PermissionDecision:
    result: str  # "granted" | "denied"


class PermissionsStore:
    """Reads/writes provider-style permissions.json.

    This is a thin wrapper around the `working_dirs[<cwd>].cache` map.
    """

    def __init__(
        self,
        permissions: dict[str, Any],
        *,
        working_dir: str | None = None,
        source_path: str | Path | None = None,
    ) -> None:
        # If we know which file these grants came from, validate its
        # ownership/mode. A group/world-writable or non-owned file is
        # untrusted: its persisted grants are dropped entirely (session-only
        # in-memory grants are unaffected).
        if source_path is not None and not _file_is_trusted(Path(source_path)):
            permissions = {}
        self._raw = permissions or {}
        self._working_dir = working_dir or os.getcwd()
        self._session_cache: dict[str, PermissionDecision] = {}

    @classmethod
    def from_file(
        cls, permissions_json: str | Path, *, working_dir: str | None = None
    ) -> "PermissionsStore":
        """Load a store from disk, rejecting an untrusted permissions.json."""
        path = Path(permissions_json)
        data: dict[str, Any] = {}
        if _file_is_trusted(path):
            try:
                if path.is_file():
                    loaded = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        data = loaded
            except Exception:
                data = {}
        return cls(data, working_dir=working_dir, source_path=path)

    def _get_cache(self) -> dict[str, Any]:
        wd = (self._raw.get("working_dirs") or {}).get(self._working_dir) or {}
        cache = wd.get("cache") or {}
        if not isinstance(cache, dict):
            return {}
        # Drop dangerously-broad persisted directory grants ("/", $HOME, ...).
        out: dict[str, Any] = {}
        for key_str, rec in cache.items():
            if _grant_key_is_dangerous(key_str):
                logger.warning(
                    "Ignoring dangerously-broad persisted permission grant: %s", key_str
                )
                continue
            out[key_str] = rec
        return out

    def _iter_decisions(self):
        """Yield (key_str, decision_str) from session + persisted cache."""
        for k, dec in self._session_cache.items():
            if dec.result in ("granted", "denied"):
                yield k, dec.result

        cache = self._get_cache()
        for k, rec in cache.items():
            if isinstance(rec, dict) and rec.get("result") in ("granted", "denied"):
                yield k, rec["result"]

    def check(self, key_obj: dict[str, Any]) -> PermissionDecision | None:
        key = json.dumps(key_obj, sort_keys=True, separators=(",", ":"))
        if key in self._session_cache:
            return self._session_cache[key]

        cache = self._get_cache()
        rec = cache.get(key)
        if isinstance(rec, dict) and rec.get("result") in ("granted", "denied"):
            return PermissionDecision(result=rec["result"])
        return None

    def match_dir_grant(self, *, key_type: str, path: str) -> PermissionDecision | None:
        """Match `file_*_dir` keys as covering subpaths.

        If multiple grants match, deny wins over grant.
        """
        target = Path(path)
        saw_grant = False

        for key_str, decision in self._iter_decisions():
            try:
                key_obj = json.loads(key_str)
            except Exception:
                continue
            if not isinstance(key_obj, dict):
                continue
            if key_obj.get("type") != key_type:
                continue
            directory = key_obj.get("directory")
            if not isinstance(directory, str) or not directory:
                continue
            if _is_dangerous_grant_dir(directory):
                logger.warning(
                    "Ignoring dangerously-broad directory grant on %r", directory
                )
                continue
            if not is_path_under(target, Path(directory)):
                continue

            if decision == "denied":
                return PermissionDecision(result="denied")
            if decision == "granted":
                saw_grant = True

        if saw_grant:
            return PermissionDecision(result="granted")
        return None

    def session_grant(self, key_obj: dict[str, Any]) -> None:
        key = json.dumps(key_obj, sort_keys=True, separators=(",", ":"))
        self._session_cache[key] = PermissionDecision(result="granted")

    def session_deny(self, key_obj: dict[str, Any]) -> None:
        key = json.dumps(key_obj, sort_keys=True, separators=(",", ":"))
        self._session_cache[key] = PermissionDecision(result="denied")


def bash_base_command(command: str) -> str:
    cmd = (command or "").strip()
    if not cmd:
        return ""
    return cmd.split()[0]


# Programs that run other programs given in their arguments or options, or code from the project
# (`git -c alias.x='!cmd' x`, `find -exec`, `env cmd`, `sort --compress-program`, `python -c`, a
# Makefile, an npm script). A grant on the command word alone would cover any of that, so these
# are only ever granted per invocation: the exact command line.
_RUNS_OTHER_PROGRAMS = {
    # shells and interpreters
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "busybox", "node", "deno", "bun",
    "perl", "ruby", "php", "lua", "luajit", "tclsh", "wish", "rscript", "julia", "osascript",
    "pwsh", "powershell", "awk", "gawk", "mawk", "nawk", "sed", "gsed", "jshell", "groovy", "scala",
    # wrappers that run their arguments
    "env", "xargs", "parallel", "sudo", "doas", "su", "nice", "nohup", "timeout", "time", "watch",
    "command", "exec", "eval", "builtin", "stdbuf", "setsid", "chroot", "unshare", "nsenter", "flock",
    "strace", "ltrace", "gdb", "lldb", "valgrind", "script", "ssh", "expect", "open", "xdg-open",
    "start", "caffeinate", "taskset", "ionice", "chrt", "firejail", "bwrap",
    # an option or a config entry runs a program
    "git", "find", "sort", "tar", "zip", "unzip", "rsync", "ag", "rg", "less", "more", "man",
    "vi", "vim", "nvim", "view", "emacs", "nano", "ed", "ex", "dpkg", "rpm",
    # build tools, task runners and package managers run project code
    "make", "gmake", "cmake", "ninja", "meson", "just", "task", "npm", "npx", "yarn", "pnpm",
    "pip", "pip3", "pipx", "uv", "uvx", "pixi", "conda", "mamba", "micromamba", "poetry", "pdm",
    "hatch", "tox", "nox", "pytest", "cargo", "rustc", "go", "gradle", "gradlew", "mvn", "ant",
    "sbt", "rake", "bundle", "gem", "dotnet", "swift", "docker", "podman", "kubectl", "helm",
    "terraform", "ansible", "ansible-playbook", "vagrant", "nix", "nix-shell", "guix", "brew",
}
_INTERPRETER_PREFIX = re.compile(r"^(python|pypy|perl|ruby|node|php|lua|pip|java)[\d.]*$")


def base_grant_allowed(command: str) -> bool:
    """False when a grant on the command word alone would let the agent run arbitrary programs."""
    base = os.path.basename(bash_base_command(command)).lower()
    if not base or "=" in base:
        return False
    return base not in _RUNS_OTHER_PROGRAMS and not _INTERPRETER_PREFIX.match(base)


def make_bash_permission_key(command: str, *, bash_type: str) -> dict[str, Any]:
    # bash_type: "base_command" | "invocation"
    if bash_type == "base_command":
        return {"type": "bash", "bash_type": "base_command", "command": bash_base_command(command)}
    return {"type": "bash", "bash_type": "invocation", "command": command}


def make_file_read_dir_key(directory: str) -> dict[str, Any]:
    return {"type": "file_read_dir", "directory": directory}


def make_file_write_dir_key(directory: str) -> dict[str, Any]:
    return {"type": "file_write_dir", "directory": directory}


def make_web_access_key(tool_type: str) -> dict[str, Any]:
    return {"type": "web_access", "tool_type": tool_type}


def is_path_under(path: Path, directory: Path) -> bool:
    try:
        path_r = path.resolve()
        dir_r = directory.resolve()
        return dir_r == path_r or dir_r in path_r.parents
    except Exception:
        return False


def persist_permission_decision(
    permissions_json: Path,
    *,
    working_dir: str,
    key_obj: dict[str, Any],
    result: str,
    created_at: str | None = None,
) -> None:
    """Persist a decision into provider-style permissions.json (atomic)."""
    if result not in ("granted", "denied"):
        raise ValueError(f"invalid result: {result}")

    # Match the provider's timestamp formatting (e.g. 2026-02-12T15:41:31.041Z)
    if created_at is None:
        import datetime as _dt

        created_at = (
            _dt.datetime.now(_dt.timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )

    key_str = json.dumps(key_obj, sort_keys=True, separators=(",", ":"))

    data: dict[str, Any] = {}
    try:
        if permissions_json.is_file():
            data = json.loads(permissions_json.read_text(encoding="utf-8"))
    except Exception:
        data = {}

    wds = data.get("working_dirs")
    if not isinstance(wds, dict):
        wds = {}
        data["working_dirs"] = wds

    wd_obj = wds.get(working_dir)
    if not isinstance(wd_obj, dict):
        wd_obj = {}
        wds[working_dir] = wd_obj

    cache = wd_obj.get("cache")
    if not isinstance(cache, dict):
        cache = {}
        wd_obj["cache"] = cache

    cache[key_str] = {"result": result, "created_at": created_at}

    permissions_json.parent.mkdir(parents=True, exist_ok=True)
    tmp = permissions_json.with_name(f"{permissions_json.name}.tmp.{os.getpid()}")
    payload = json.dumps(data, indent=2, sort_keys=False) + "\n"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())

    # Restrict to owner-only before exposing the file under its final name.
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass

    os.replace(tmp, permissions_json)

    # Best-effort: ensure the final file is owner-only even if the rename
    # landed on a pre-existing (looser) inode on some platforms.
    try:
        os.chmod(permissions_json, 0o600)
    except Exception:
        pass
