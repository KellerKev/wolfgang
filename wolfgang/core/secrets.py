"""Encrypted secret store + ``${secret:NAME}`` config interpolation.

Secrets live in ``~/.wolfgang/secrets/store.enc`` — a Fernet-encrypted JSON
object — with the scrypt salt beside it. The Fernet key is derived from a
master passphrase (``WOLFGANG_SECRETS_PASSPHRASE`` env → cached unlock →
getpass prompt), or read directly from a keyfile via
``WOLFGANG_SECRETS_KEY_FILE`` for headless/CI use. Without either, a keyfile at
``$XDG_CONFIG_HOME/wolfgang/secrets.key`` (``~/.config/wolfgang/secrets.key``) is
used when it exists and opens the store, so a machine set up once needs nothing in
the environment; it is kept outside ``~/.wolfgang`` so a copy of that folder alone
does not carry the key. Fernet is authenticated,
so a wrong passphrase surfaces as a clean error, never garbage plaintext.

Config values may reference secrets as ``${secret:NAME}``. Resolution order is
process env first (this is how podman-injected ``type=env`` secrets satisfy
references inside the sandbox without unlocking the store), then the store.

CLI: ``wolfgang secrets set|get|list|rm|import`` (pixi task ``secrets``).
This module is app-free: no imports from ``app``.
"""
from __future__ import annotations

import base64
import getpass
import json
import logging
import os
import re
import stat
import sys
from pathlib import Path

log = logging.getLogger("wolfgang")

SECRET_REF_RE = re.compile(r"\$\{secret:([A-Za-z0-9_][A-Za-z0-9_.-]*)\}")

# scrypt cost for a new store. A store made before these were recorded has no kdf.json next to
# its salt and keeps the parameters it was made with (_LEGACY_KDF).
_KDF = {"n": 2**17, "r": 8, "p": 1}
_LEGACY_KDF = {"n": 2**14, "r": 8, "p": 1}


class SecretStoreError(Exception):
    pass


def default_key_file() -> Path:
    """Where Wolfgang looks for the store's keyfile when nothing else is configured."""
    base = os.environ.get("XDG_CONFIG_HOME") or "~/.config"
    return Path(base).expanduser() / "wolfgang" / "secrets.key"


def _home() -> Path:
    return Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser()


def secrets_dir() -> Path:
    return _home() / "secrets"


def _store_path() -> Path:
    return secrets_dir() / "store.enc"


def _salt_path() -> Path:
    return secrets_dir() / "salt"


def _kdf_path() -> Path:
    return secrets_dir() / "kdf.json"


def _write_private(path: Path, data: bytes) -> None:
    """Write a file whole and owner-only from the first byte, then move it into place: a crash
    mid-write leaves the old file, never half of the new one."""
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _kdf_params() -> dict:
    """The scrypt parameters this store was made with."""
    p = _kdf_path()
    if not p.is_file():
        return dict(_LEGACY_KDF)
    try:
        params = json.loads(p.read_text(encoding="utf-8"))
        n, r, pp = int(params["n"]), int(params["r"]), int(params["p"])
    except (OSError, ValueError, KeyError, TypeError):
        raise SecretStoreError(f"secret store parameters are unreadable ({p})") from None
    # Never weaker than the oldest stores, and a power of two as scrypt requires.
    if n < _LEGACY_KDF["n"] or n & (n - 1) or r < 8 or pp < 1 or n > 2**22:
        raise SecretStoreError(f"secret store parameters are out of range ({p})")
    return {"n": n, "r": r, "p": pp}


def _tighten(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _ensure_dir() -> Path:
    d = secrets_dir()
    d.mkdir(parents=True, exist_ok=True)
    _tighten(d, stat.S_IRWXU)  # 0700
    return d


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    params = _kdf_params()
    kdf = Scrypt(salt=salt, length=32, n=params["n"], r=params["r"], p=params["p"])
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _load_or_create_salt(create: bool) -> bytes:
    p = _salt_path()
    if p.is_file():
        return p.read_bytes()
    if not create:
        raise SecretStoreError("secret store does not exist yet — create one with: "
                               "wolfgang secrets set <NAME>")
    _ensure_dir()
    salt = os.urandom(16)
    _write_private(_kdf_path(), json.dumps(_KDF).encode("utf-8"))
    _write_private(p, salt)
    return salt


class SecretStore:
    """Handle to the unlocked store. Values only exist decrypted in memory."""

    def __init__(self, key: bytes):
        from cryptography.fernet import Fernet

        self._fernet = Fernet(key)
        self._data = self._load()

    @classmethod
    def open(cls, passphrase: str | None = None, *, create: bool = False) -> "SecretStore":
        """Unlock the store. Key resolution: WOLFGANG_SECRETS_KEY_FILE → passphrase
        arg → WOLFGANG_SECRETS_PASSPHRASE env → the default keyfile (when it exists and
        opens the store) → interactive getpass."""
        keyfile = os.environ.get("WOLFGANG_SECRETS_KEY_FILE")
        if keyfile:
            try:
                key = Path(keyfile).expanduser().read_bytes().strip()
            except OSError as e:
                raise SecretStoreError(f"cannot read WOLFGANG_SECRETS_KEY_FILE: {e}")
            return cls(key)
        if passphrase is None:
            passphrase = os.environ.get("WOLFGANG_SECRETS_PASSPHRASE")
        if passphrase is None:
            default = default_key_file()
            if default.is_file():
                try:
                    return cls(default.read_bytes().strip())
                except (OSError, ValueError, SecretStoreError) as e:
                    # A store made with a passphrase: the default keyfile is not its key.
                    log.debug("default keyfile %s does not open the store: %s", default, e)
        if passphrase is None:
            if _prompts_disabled or not sys.stdin.isatty():
                raise SecretStoreError("no passphrase available (set WOLFGANG_SECRETS_PASSPHRASE "
                                       "or WOLFGANG_SECRETS_KEY_FILE, or put the store's keyfile "
                                       f"at {default_key_file()})")
            passphrase = getpass.getpass("wolfgang secrets passphrase: ")
        if not passphrase:
            raise SecretStoreError("empty passphrase")
        salt = _load_or_create_salt(create)
        return cls(_derive_key(passphrase, salt))

    def _load(self) -> dict:
        from cryptography.fernet import InvalidToken

        p = _store_path()
        if not p.is_file():
            return {}
        try:
            plaintext = self._fernet.decrypt(p.read_bytes())
        except InvalidToken:
            raise SecretStoreError("cannot unlock secret store: wrong passphrase/key "
                                   "(or the store file is corrupted)")
        return json.loads(plaintext.decode("utf-8"))

    def _save(self) -> None:
        _ensure_dir()
        _write_private(_store_path(), self._fernet.encrypt(json.dumps(self._data).encode("utf-8")))

    def get(self, name: str) -> str | None:
        return self._data.get(name)

    def set(self, name: str, value: str) -> None:
        self._data[name] = value
        self._save()

    def remove(self, name: str) -> bool:
        if name in self._data:
            del self._data[name]
            self._save()
            return True
        return False

    def names(self) -> list[str]:
        return sorted(self._data)


# --- process-wide unlock cache -------------------------------------------------

_cached_store: SecretStore | None = None
_unlock_failed = False
_prompts_disabled = False


def disable_prompts() -> None:
    """Forbid interactive passphrase prompts from here on (the TUI calls this
    before its event loop starts — getpass would corrupt the Textual screen).
    Late ${secret:NAME} references then fail soft instead of deadlocking."""
    global _prompts_disabled
    _prompts_disabled = True


def _get_store(*, create: bool = False) -> SecretStore | None:
    """Unlock (once) and cache the store; None if unlocking isn't possible.
    A failed unlock is remembered so a broken setup degrades to one warning,
    not a prompt/exception per config read."""
    global _cached_store, _unlock_failed
    if _cached_store is not None:
        return _cached_store
    if _unlock_failed:
        return None
    try:
        _cached_store = SecretStore.open(create=create)
    except SecretStoreError as e:
        _unlock_failed = True
        log.warning("secret store unavailable: %s", e)
        return None
    return _cached_store


def resolve(name: str) -> str | None:
    """Resolve one secret: process env first, then the store."""
    env_val = os.environ.get(name)
    if env_val:
        return env_val
    if not store_exists():
        return None
    store = _get_store()
    return store.get(name) if store is not None else None


def store_exists() -> bool:
    return _store_path().is_file()


def has_secret_refs(obj) -> bool:
    if isinstance(obj, str):
        return SECRET_REF_RE.search(obj) is not None
    if isinstance(obj, dict):
        return any(has_secret_refs(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(has_secret_refs(v) for v in obj)
    return False


def interpolate(obj):
    """Replace ``${secret:NAME}`` references in strings/dicts/lists.

    Fast no-op when no reference is present (no unlock, no prompt). An
    unresolvable reference is left in place with a warning — callers fail
    soft at use time rather than at config load."""
    if not has_secret_refs(obj):
        return obj

    def _sub(text: str) -> str:
        def _repl(m):
            val = resolve(m.group(1))
            if val is None:
                log.warning("unresolved secret reference %s (not in env or store)", m.group(0))
                return m.group(0)
            return val
        return SECRET_REF_RE.sub(_repl, text)

    def _walk(o):
        if isinstance(o, str):
            return _sub(o)
        if isinstance(o, dict):
            return {k: _walk(v) for k, v in o.items()}
        if isinstance(o, list):
            return [_walk(v) for v in o]
        return o

    return _walk(obj)


def unlock_for_session() -> None:
    """Eagerly unlock the store (interactive prompt allowed). Called by the app
    before the TUI event loop starts — getpass can't run under Textual."""
    if store_exists():
        _get_store()


def unlock_if_referenced(paths) -> None:
    """Eagerly unlock the store if any of the given config files contains a
    ${secret:NAME} reference (cheap raw-text scan, no parsing)."""
    for p in paths:
        try:
            text = Path(p).expanduser().read_text(encoding="utf-8")
        except OSError:
            continue
        if "${secret:" in text:
            _get_store()
            return


# --- CLI ------------------------------------------------------------------------

_SECRETY_KEYS = ("api_key", "apikey", "api-key", "jwt_secret", "secret", "token",
                 "password", "bearer")


def _iter_secrety(config: dict, path=()):
    """Yield (path_tuple, key, value) for plaintext secret-ish config values."""
    for key, val in config.items():
        here = path + (key,)
        if isinstance(val, dict):
            yield from _iter_secrety(val, here)
        elif isinstance(val, list):
            for i, item in enumerate(val):
                if isinstance(item, dict):
                    yield from _iter_secrety(item, here + (i,))
        elif isinstance(val, str) and val and not SECRET_REF_RE.search(val):
            if any(s in key.lower() for s in _SECRETY_KEYS):
                yield here, key, val


def _cmd_import() -> int:
    """Move plaintext secret-ish values from config.toml into the store,
    rewriting them as ${secret:NAME} references (with a .bak copy)."""
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib  # type: ignore
    import tomli_w

    cfg_path = _home() / "config.toml"
    if not cfg_path.is_file():
        print(f"no config file at {cfg_path}")
        return 1
    with open(cfg_path, "rb") as f:
        config = tomllib.load(f)
    found = list(_iter_secrety(config))
    if not found:
        print("no plaintext secret-like values found in config.toml")
        return 0

    names = {}
    for path_t, key, val in found:
        name = "_".join(str(p) for p in path_t).upper().replace("-", "_")
        names[path_t] = name
        print(f"  {'.'.join(str(p) for p in path_t)}  ->  ${{secret:{name}}}")
    answer = input(f"Move these {len(found)} value(s) into the encrypted store and "
                   f"rewrite config.toml? [y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        print("aborted")
        return 1

    store = SecretStore.open(create=True)
    for path_t, key, val in found:
        store.set(names[path_t], val)
        node = config
        for p in path_t[:-1]:
            node = node[p]
        node[path_t[-1]] = f"${{secret:{names[path_t]}}}"

    backup = cfg_path.with_suffix(".toml.bak")
    backup.write_bytes(cfg_path.read_bytes())
    _tighten(backup, stat.S_IRUSR | stat.S_IWUSR)
    with open(cfg_path, "wb") as f:
        tomli_w.dump(config, f)
    _tighten(cfg_path, stat.S_IRUSR | stat.S_IWUSR)
    print(f"✓ moved {len(found)} secret(s); backup at {backup}")
    return 0


def _main(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="wolfgang secrets",
                                     description="wolfgang encrypted secret store")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_set = sub.add_parser("set", help="store a secret (value read from stdin or prompt)")
    p_set.add_argument("name")
    p_get = sub.add_parser("get", help="print a secret value")
    p_get.add_argument("name")
    sub.add_parser("list", help="list secret names")
    p_rm = sub.add_parser("rm", help="remove a secret")
    p_rm.add_argument("name")
    sub.add_parser("import", help="migrate plaintext secrets out of config.toml")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "import":
            return _cmd_import()
        store = SecretStore.open(create=(args.cmd == "set"))
        if args.cmd == "set":
            if not sys.stdin.isatty():
                value = sys.stdin.read().rstrip("\n")
            else:
                value = getpass.getpass(f"value for {args.name}: ")
            if not value:
                print("empty value — nothing stored")
                return 1
            store.set(args.name, value)
            print(f"✓ stored {args.name}")
        elif args.cmd == "get":
            val = store.get(args.name)
            if val is None:
                print(f"no such secret: {args.name}", file=sys.stderr)
                return 1
            print(val)
        elif args.cmd == "list":
            for n in store.names():
                print(n)
        elif args.cmd == "rm":
            if store.remove(args.name):
                print(f"✓ removed {args.name}")
            else:
                print(f"no such secret: {args.name}", file=sys.stderr)
                return 1
        return 0
    except SecretStoreError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
