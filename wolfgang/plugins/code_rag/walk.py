"""Project file discovery for the codebase index: gitignore-aware (via `git
ls-files` when in a repo, else a manual walk with sensible excludes), skipping
binary and oversized files. No third-party deps.
"""
from __future__ import annotations

import fnmatch
import os
import subprocess
from pathlib import Path

# Secret/credential filenames we must never index (matched against the basename,
# case-insensitively). Code chunks can be sent to embedding providers, so leaking
# these would be catastrophic — they are excluded regardless of .gitignore status.
SECRET_FILE_GLOBS = (
    ".env", ".env.*",
    "*.pem", "*.key",
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
    "*.p12", "*.pfx", "*.keystore", "*.crt",
    "credentials",
    ".netrc", ".npmrc", ".pypirc",
    "*.secret", "secrets.*", "*.kdbx",
)

EXCLUDE_DIRS = {
    ".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea", ".vscode", "target",
    ".next", ".cache", "vendor", "site-packages", ".pixi", ".tox", "coverage",
    "code_index", ".wolfgang",   # never index wolfgang's own on-disk stores
}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".tgz", ".bz2", ".7z", ".rar", ".jar", ".war", ".class",
    ".so", ".dylib", ".dll", ".exe", ".bin", ".o", ".a", ".obj", ".pyc", ".pyo",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".mov", ".avi",
    ".wav", ".flac", ".sqlite", ".db", ".lock", ".ipynb", ".min.js", ".map",
}


def project_root(start=None) -> str:
    """The git toplevel for ``start`` (or cwd), falling back to the directory itself."""
    base = str(start or os.getcwd())
    try:
        out = subprocess.run(
            ["git", "-C", base, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=5)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except Exception:
        pass
    return base


def _git_files(root: str):
    """Tracked + untracked-not-ignored files (respects .gitignore), or None if not a repo."""
    try:
        out = subprocess.run(
            ["git", "-C", root, "ls-files", "--cached", "--others", "--exclude-standard"],
            capture_output=True, text=True, timeout=20)
        if out.returncode == 0:
            return [ln for ln in out.stdout.splitlines() if ln.strip()]
    except Exception:
        pass
    return None


def _is_secret_file(basename: str) -> bool:
    """True when ``basename`` looks like a secret/credential file (case-insensitive)."""
    name = (basename or "").lower()
    return any(fnmatch.fnmatch(name, pat) for pat in SECRET_FILE_GLOBS)


def _looks_binary(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        with open(path, "rb") as f:
            return b"\0" in f.read(2048)
    except Exception:
        return True


def iter_source_files(root, *, max_file_bytes=256_000, max_files=4000, excludes=None):
    """Yield absolute paths of indexable source files under ``root`` (bounded)."""
    root = str(root)
    extra_excludes = set(excludes or ())
    rels = _git_files(root)
    count = 0

    def _emit(rel):
        nonlocal count
        ap = Path(root) / rel
        if not ap.is_file():
            return None
        parts = set(Path(rel).parts)
        if parts & EXCLUDE_DIRS or any(rel.startswith(e) or f"/{e}/" in f"/{rel}" for e in extra_excludes):
            return None
        if _is_secret_file(os.path.basename(rel)):
            return None
        try:
            if ap.stat().st_size > max_file_bytes:
                return None
        except Exception:
            return None
        if _looks_binary(ap):
            return None
        return str(ap)

    if rels is not None:
        for rel in rels:
            if count >= max_files:
                break
            ap = _emit(rel)
            if ap:
                count += 1
                yield ap
        return

    # Manual walk fallback (no git): prune excluded dirs.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".")]
        for fn in filenames:
            if count >= max_files:
                return
            # Skip dot-prefixed files (e.g. `.env`) — git's path prunes these via
            # .gitignore, but the manual fallback must do it explicitly.
            if fn.startswith("."):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fn), root)
            ap = _emit(rel)
            if ap:
                count += 1
                yield ap
