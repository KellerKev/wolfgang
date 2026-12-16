"""Updates: say when a newer Wolfgang exists, and install it on request, only from its own build.

Wolfgang asks PyPI for the newest release of ``wolfgang-agent`` at most once a day, in the
background, and shows a one-line notice at the next start when there is one. The request carries
no identifier: only the version in the User-Agent. Switch the check off with ``[update]
check = false`` in ``~/.wolfgang/config.toml`` or ``WOLFGANG_NO_UPDATE_CHECK=1``; inside a
Wolfgang sandbox it never runs.

``wolfgang update`` installs the newest release, and only after two checks:

1. the downloaded wheel has the SHA-256 that PyPI lists for it, and
2. PyPI's provenance for that file (PEP 740, Sigstore-signed) says it was built and uploaded by
   the publish workflow of Wolfgang's own repository (``PUBLISHER``), and the signature verifies
   for exactly that file. A stolen PyPI upload token cannot produce this.

The verified file is then installed with the tool that installed Wolfgang (uv tool, pipx, pip or
uv in a virtual environment). Installs from conda/pixi and source checkouts are updated with their
own tools; the command says which.

``[update] auto = "patch"`` installs a verified patch release (same major and minor version) by
itself at the next start, before Wolfgang loads; minor and major releases always wait for
``wolfgang update``. ``/update`` in a session shows the state; installing happens outside a
running session, so no session ever runs a mix of two versions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from wolfgang import __version__

PROJECT = "wolfgang-agent"
PYPI = "https://pypi.org"
# The only build an update is accepted from: this repository's publish workflow on GitHub.
PUBLISHER = {"kind": "GitHub", "repository": "KellerKev/wolfgang", "workflow": "publish.yml"}
CHANGELOG = "https://github.com/KellerKev/wolfgang/blob/main/CHANGELOG.md"
CHECK_EVERY = 24 * 3600
TIMEOUT = 8


class UpdateError(Exception):
    """An update was refused or failed; the message says why, for the user."""


# --- settings and state ------------------------------------------------------------------------

def _home() -> Path:
    return Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()


def _cache_file() -> Path:
    return _home() / "update-check.json"


def settings() -> dict:
    """``[update]`` from config.toml: check (default true), auto ("off" or "patch")."""
    out = {"check": True, "auto": "off"}
    try:
        import tomllib
        with open(_home() / "config.toml", "rb") as fh:
            sec = tomllib.load(fh).get("update") or {}
    except (OSError, ValueError):
        sec = {}
    if isinstance(sec.get("check"), bool):
        out["check"] = sec["check"]
    if sec.get("auto") in ("off", "patch"):
        out["auto"] = sec["auto"]
    return out


def in_sandbox() -> bool:
    return bool(os.environ.get("WOLFGANG_SANDBOX"))


def check_enabled() -> bool:
    if os.environ.get("WOLFGANG_NO_UPDATE_CHECK", "").strip() not in ("", "0"):
        return False
    if in_sandbox():
        return False
    return settings()["check"]


def _index() -> str:
    """Where releases and files come from: PyPI, or a mirror (WOLFGANG_UPDATE_INDEX). Provenance
    is always read from PyPI itself and bound to the file by its digest, so a mirror cannot swap
    the file."""
    return os.environ.get("WOLFGANG_UPDATE_INDEX", PYPI).rstrip("/")


def _read_cache() -> dict:
    try:
        return json.loads(_cache_file().read_text())
    except (OSError, ValueError):
        return {}


def _write_cache(data: dict) -> None:
    try:
        _cache_file().parent.mkdir(parents=True, exist_ok=True)
        tmp = _cache_file().with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        tmp.replace(_cache_file())
    except OSError:
        pass


# --- versions ----------------------------------------------------------------------------------

def _v(s: str):
    from packaging.version import Version
    return Version(s)


def is_newer(candidate: str | None, current: str | None = None) -> bool:
    try:
        return bool(candidate) and _v(candidate) > _v(current or __version__)
    except Exception:
        return False


def is_patch_of(candidate: str, current: str | None = None) -> bool:
    """True for a later release with the same major and minor version (0.1.0 -> 0.1.3)."""
    try:
        a, b = _v(candidate), _v(current or __version__)
    except Exception:
        return False
    return (not a.is_prerelease and a.release[:2] == b.release[:2] and a > b)


@dataclass
class Release:
    version: str
    filename: str
    url: str
    sha256: str


def _get_json(url: str, accept: str = "application/json") -> dict:
    req = urllib.request.Request(url, headers={"Accept": accept,
                                               "User-Agent": f"wolfgang/{__version__} (update)"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.load(resp)


def latest_release(include_pre: bool = False) -> Release | None:
    """The newest release with a universal wheel that is not yanked."""
    data = _get_json(f"{_index()}/pypi/{PROJECT}/json")
    best: Release | None = None
    for ver, files in (data.get("releases") or {}).items():
        try:
            pv = _v(ver)
        except Exception:
            continue
        if pv.is_prerelease and not include_pre:
            continue
        wheel = next((f for f in files or [] if f.get("packagetype") == "bdist_wheel"
                      and f.get("filename", "").endswith("-py3-none-any.whl")
                      and not f.get("yanked")), None)
        if not wheel or not (wheel.get("digests") or {}).get("sha256"):
            continue
        if best is None or pv > _v(best.version):
            best = Release(ver, wheel["filename"], wheel["url"], wheel["digests"]["sha256"])
    return best


# --- the daily check and the notice ------------------------------------------------------------

def check(force: bool = False) -> dict:
    """Ask the index for the newest release, at most once a day unless ``force``. Returns the
    cached state: {"checked_at", "latest", "error"?}. Never raises."""
    state = _read_cache()
    if not force and time.time() - float(state.get("checked_at") or 0) < CHECK_EVERY:
        return state
    try:
        rel = latest_release()
        state = {"checked_at": time.time(), "latest": rel.version if rel else None}
    except (OSError, ValueError, urllib.error.URLError) as e:
        state = {**state, "checked_at": time.time(), "error": str(e)[:200]}
    _write_cache(state)
    return state


def refresh_in_background() -> threading.Thread | None:
    """Start the daily check without delaying the start; the notice shows at the next start."""
    if not check_enabled():
        return None
    t = threading.Thread(target=check, name="wolfgang-update-check", daemon=True)
    t.start()
    return t


def notice() -> str | None:
    """One line for the start screen when the last check found a newer release, else None."""
    if not check_enabled():
        return None
    latest = _read_cache().get("latest")
    if not is_newer(latest):
        return None
    kind = install_method()[0]
    how = {"source": "git pull", "conda": "pixi global update wolfgang-agent"}.get(kind,
                                                                                   "wolfgang update")
    return f"Wolfgang {latest} is available (you have {__version__}). To update, quit and run: {how}"


# --- how Wolfgang was installed ----------------------------------------------------------------

def _dist_info():
    from importlib import metadata
    try:
        return metadata.distribution(PROJECT)
    except metadata.PackageNotFoundError:
        return None


def install_method() -> tuple[str, str]:
    """(kind, detail). kind: source, conda, uv-tool, pipx, venv, system."""
    pkg_root = Path(__file__).resolve().parent.parent
    dist = _dist_info()
    if dist is None or (pkg_root / "pixi.toml").is_file() and (pkg_root / ".git").exists():
        return "source", str(pkg_root)
    try:
        direct = json.loads(dist.read_text("direct_url.json") or "{}")
    except ValueError:
        direct = {}
    if (direct.get("dir_info") or {}).get("editable"):
        return "source", direct.get("url", "")
    prefix = Path(sys.prefix)
    if (prefix / "conda-meta").is_dir():
        return "conda", str(prefix)
    if (prefix / "uv-receipt.toml").is_file():
        return "uv-tool", str(prefix)
    if "pipx" in prefix.parts and "venvs" in prefix.parts:
        return "pipx", str(prefix)
    if sys.prefix != sys.base_prefix:
        return "venv", str(prefix)
    return "system", str(prefix)


def install_command(wheel: Path) -> list[str]:
    """The command that installs ``wheel`` the same way Wolfgang was installed."""
    kind, _ = install_method()
    if kind == "uv-tool":
        uv = shutil.which("uv")
        if not uv:
            raise UpdateError("Wolfgang was installed with `uv tool`, but uv is not on PATH.")
        return [uv, "tool", "install", "--force", "--python", os.path.realpath(sys.executable),
                str(wheel)]
    if kind == "pipx":
        pipx = shutil.which("pipx")
        if not pipx:
            raise UpdateError("Wolfgang was installed with pipx, but pipx is not on PATH.")
        return [pipx, "install", "--force", str(wheel)]
    if kind == "venv":
        try:
            import pip  # noqa: F401
            return [sys.executable, "-m", "pip", "install", str(wheel)]
        except ImportError:
            uv = shutil.which("uv")
            if uv:
                return [uv, "pip", "install", "--python", sys.executable, str(wheel)]
            raise UpdateError("This environment has neither pip nor uv to install with.")
    if kind == "conda":
        raise UpdateError("Wolfgang was installed with pixi or conda: run "
                          "`pixi global update wolfgang-agent` (or `conda update wolfgang-agent`).")
    if kind == "source":
        raise UpdateError("This is a source checkout: update it with `git pull` "
                          "(and `pixi install`).")
    raise UpdateError("Wolfgang is installed into the system Python. Reinstall it with "
                      "`uv tool install wolfgang-agent` or pipx, which `wolfgang update` can update.")


# --- download and provenance -------------------------------------------------------------------

def _download(url: str, dest: Path) -> str:
    """Save ``url`` to ``dest``; return its SHA-256."""
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": f"wolfgang/{__version__} (update)"})
    with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
        while chunk := resp.read(1 << 16):
            h.update(chunk)
            out.write(chunk)
    return h.hexdigest()


def provenance(rel: Release) -> dict:
    """PyPI's provenance object for the release's wheel (always from PyPI, not a mirror)."""
    try:
        return _get_json(f"{PYPI}/integrity/{PROJECT}/{rel.version}/{rel.filename}/provenance",
                         accept="application/vnd.pypi.integrity.v1+json")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise UpdateError(f"PyPI has no provenance for {rel.filename}: it was not uploaded "
                              "by Wolfgang's publish workflow. Not installed.") from None
        raise


def verify_provenance(prov: dict, filename: str, sha256: str, *, publisher: dict = PUBLISHER,
                      offline: bool = False) -> dict:
    """Check that ``prov`` binds ``filename``/``sha256`` to ``publisher``. Every attestation of the
    publisher's bundle must verify (Sigstore certificate identity and signature, transparency log
    entry, subject digest). Returns what was verified; raises UpdateError otherwise."""
    try:
        from pypi_attestations import Distribution, GitHubPublisher, Provenance
    except ImportError as e:
        raise UpdateError("pypi-attestations is missing, so the release's provenance cannot be "
                          "checked. Not installed.") from e
    try:
        parsed = Provenance.model_validate(prov)
    except Exception as e:
        raise UpdateError(f"PyPI's provenance for {filename} is not readable: {e}") from None

    def _same(bundle_pub) -> bool:
        d = bundle_pub.model_dump() if hasattr(bundle_pub, "model_dump") else dict(bundle_pub)
        return (d.get("kind") == publisher["kind"]
                and str(d.get("repository", "")).lower() == publisher["repository"].lower()
                and d.get("workflow") == publisher["workflow"])

    bundles = [b for b in parsed.attestation_bundles if _same(b.publisher)]
    if not bundles:
        seen = [b.publisher.model_dump() for b in parsed.attestation_bundles]
        raise UpdateError(f"{filename} was not published by {publisher['repository']} "
                          f"({publisher['workflow']}); PyPI names {seen}. Not installed.")
    identity = GitHubPublisher(repository=publisher["repository"], workflow=publisher["workflow"])
    dist = Distribution(name=filename, digest=sha256)
    log_indexes = []
    for bundle in bundles:
        if not bundle.attestations:
            raise UpdateError(f"PyPI's provenance for {filename} holds no attestation. Not installed.")
        for att in bundle.attestations:
            try:
                att.verify(identity, dist, offline=offline)
            except Exception as e:
                raise UpdateError(f"The provenance of {filename} does not verify: {e}. "
                                  "Not installed.") from None
            for entry in att.verification_material.transparency_entries or []:
                if isinstance(entry, dict) and entry.get("logIndex") is not None:
                    log_indexes.append(entry["logIndex"])
    return {"repository": publisher["repository"], "workflow": publisher["workflow"],
            "log_indexes": log_indexes}


def _unverified_allowed() -> bool:
    """Only for trying the updater against a local test index: WOLFGANG_UPDATE_INDEX pointing
    somewhere other than PyPI AND WOLFGANG_UPDATE_UNVERIFIED=1. Never applies to PyPI."""
    return _index() != PYPI and os.environ.get("WOLFGANG_UPDATE_UNVERIFIED") == "1"


def fetch_verified(rel: Release, dest_dir: Path, say=print) -> Path:
    path = dest_dir / rel.filename
    got = _download(rel.url, path)
    if got != rel.sha256:
        raise UpdateError(f"{rel.filename} does not have the SHA-256 the index lists "
                          f"({got} instead of {rel.sha256}). Not installed.")
    say(f"  ✓ {rel.filename}: SHA-256 matches the index ({got[:16]}…)")
    if _unverified_allowed():
        say("  ! provenance NOT checked: WOLFGANG_UPDATE_UNVERIFIED=1 with a test index "
            f"({_index()}). Never use this with real releases.")
        return path
    info = verify_provenance(provenance(rel), rel.filename, got)
    logs = ", ".join(str(i) for i in info["log_indexes"]) or "—"
    say(f"  ✓ provenance: built and uploaded by github.com/{info['repository']} "
        f"({info['workflow']}); signature verified (Sigstore log entry {logs})")
    return path


# --- installing ---------------------------------------------------------------------------------

def install(rel: Release, say=print) -> int:
    install_command(Path(rel.filename))          # refuses early for conda, source and system
    with tempfile.TemporaryDirectory(prefix="wolfgang-update-") as tmp:
        wheel = fetch_verified(rel, Path(tmp), say=say)
        cmd = install_command(wheel)
        say(f"  installing: {' '.join(cmd)}")
        sys.stdout.flush()
        rc = subprocess.call(cmd)
    if rc == 0:
        _write_cache({**_read_cache(), "latest": rel.version, "installed": rel.version,
                      "installed_at": time.time()})
        say(f"✓ Wolfgang {rel.version} is installed. Start it again to use it; the sandbox "
            f"image for {rel.version} is built at the next `wolfgang sandbox run`.")
    else:
        say(f"✗ the install command failed (exit {rc}); Wolfgang {__version__} is unchanged.")
    return rc


def auto_update_at_start(argv: list[str]) -> None:
    """With ``[update] auto = "patch"``: install a verified patch release found by an earlier
    check, then start the new version in this process's place. Runs before Wolfgang loads."""
    if settings()["auto"] != "patch" or not check_enabled():
        return
    latest = _read_cache().get("latest")
    if not latest or not is_patch_of(latest):
        return
    if install_method()[0] not in ("uv-tool", "pipx", "venv"):
        return
    try:
        rel = latest_release()
        if rel is None or rel.version != latest:
            return
        print(f"Updating Wolfgang {__version__} → {rel.version} ([update] auto = \"patch\")")
        if install(rel) == 0:
            os.execv(sys.executable, [sys.executable, "-m", "wolfgang", *argv])
    except (UpdateError, OSError, urllib.error.URLError) as e:
        print(f"Automatic update skipped: {e}")


# --- the command ----------------------------------------------------------------------------------

def status_lines(force: bool = True) -> list[str]:
    """For /update inside a session: what is installed, what is newest, how to update."""
    kind, where = install_method()
    lines = [f"Wolfgang {__version__} ({kind}: {where})"]
    state = check(force=force)
    if state.get("error"):
        lines.append(f"Could not reach the index: {state['error']}")
    elif is_newer(state.get("latest")):
        lines.append(f"Wolfgang {state['latest']} is available. What changed: {CHANGELOG}")
        how = {"source": "git pull", "conda": "pixi global update wolfgang-agent"}.get(
            kind, "wolfgang update")
        lines.append(f"To update, quit this session and run: {how}")
    else:
        lines.append("This is the newest release.")
    return lines


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="wolfgang update",
                                description="Install the newest Wolfgang release, after checking "
                                            "that Wolfgang's own publish workflow built it.")
    p.add_argument("--check", action="store_true", help="only show whether there is a newer release")
    p.add_argument("-y", "--yes", action="store_true", help="install without asking")
    p.add_argument("--pre", action="store_true", help="include pre-releases")
    args = p.parse_args(argv)

    if in_sandbox():
        print("Inside a Wolfgang sandbox nothing is updated; update Wolfgang on the host.")
        return 0
    kind, where = install_method()
    print(f"Wolfgang {__version__} ({kind}: {where})")
    try:
        rel = latest_release(include_pre=args.pre)
    except (OSError, ValueError, urllib.error.URLError) as e:
        print(f"Could not reach {_index()}: {e}")
        return 1
    _write_cache({**_read_cache(), "checked_at": time.time(),
                  "latest": rel.version if rel else None})
    if rel is None or not is_newer(rel.version):
        print("This is the newest release.")
        return 0
    print(f"Wolfgang {rel.version} is available. What changed: {CHANGELOG}")
    if args.check:
        return 0
    try:
        install_command(Path(rel.filename))
    except UpdateError as e:
        print(e)
        return 1
    if not args.yes:
        if not sys.stdin.isatty():
            print("Not a terminal: run `wolfgang update --yes` to install without asking.")
            return 1
        if input(f"Install Wolfgang {rel.version}? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Not installed.")
            return 0
    try:
        return install(rel)
    except UpdateError as e:
        print(f"✗ {e}")
        return 1
    except (OSError, urllib.error.URLError) as e:
        print(f"✗ download failed: {e}")
        return 1
