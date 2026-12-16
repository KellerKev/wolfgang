"""The `wolfgang` command.

    wolfgang [options]            the terminal UI (--no-tui for the plain REPL)
    wolfgang guard ...            the guard service (init, serve, pubkey)
    wolfgang sandbox ...          run Wolfgang in a podman sandbox, build its image
    wolfgang secrets ...          the local secret store
    wolfgang provider ...         provider presets
    wolfgang update [--check]     install the newest release (see docs/updates.md)
    wolfgang --version
"""

from __future__ import annotations

import sys


def _subcommand(name: str, argv: list[str]) -> int | None:
    if name == "guard":
        from wolfgang.guard.__main__ import main as guard_main
        return guard_main(argv)
    if name == "sandbox":
        from wolfgang.sandbox.__main__ import main as sandbox_main
        return sandbox_main(argv)
    if name == "secrets":
        from wolfgang.core.secrets import _main as secrets_main
        return secrets_main(argv)
    if name == "provider":
        from wolfgang.plugins.presets.__main__ import main as provider_main
        return provider_main(argv)
    if name == "update":
        from wolfgang.update import main as update_main
        return update_main(argv)
    return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--version", "version"):
        from wolfgang import __version__
        print(f"wolfgang {__version__}")
        return 0
    if argv and argv[0] in ("guard", "sandbox", "secrets", "provider", "update"):
        rc = _subcommand(argv[0], argv[1:])
        return int(rc or 0)
    if argv and argv[0] == "help":
        argv = ["--help"]
    if any(a in ("-h", "--help") for a in argv):
        from wolfgang import app
        app.build_arg_parser().print_help()
        return 0
    # Before anything of Wolfgang's loads: a verified patch release ([update] auto = "patch")
    # replaces this process; then the daily check runs in the background (wolfgang/update.py).
    try:
        from wolfgang import update
        update.auto_update_at_start(argv)
        update.refresh_in_background()
    except Exception:
        pass
    from wolfgang import app
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
