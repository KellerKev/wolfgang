"""wolfgang guard init|serve|pubkey — the Wolfgang guard service's command line."""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import config, server, sign


def _init(args) -> int:
    d = Path(args.dir).expanduser()
    key_file = d / "guard_key.pem"
    try:
        pub = sign.init_key(key_file)
    except FileExistsError:
        # Re-running init must not replace a key a gateway already knows.
        print(f"{key_file} already exists: the guard keeps its key, so registrations stay valid.\n"
              f"Its public key: wolfgang guard pubkey. To start over, move the key away first.",
              file=sys.stderr)
        return 1
    cfg_file = d / "guard.toml"
    if not cfg_file.exists():
        cfg_file.write_text(config.EXAMPLE.format(guard_id=args.guard_id, key_file=str(key_file)))
    (d / "guard_public.pem").write_text(pub)
    print(f"key:         {key_file} (keep it private; it never leaves this machine)")
    print(f"config:      {cfg_file} (set [upstream] to your own model)")
    print(f"public key:  {d / 'guard_public.pem'} — register it with the gateway's control plane")
    print(f"fingerprint: {sign.fingerprint(pub)}")
    return 0


def _pubkey(args) -> int:
    cfg = config.load(args.config)
    pub = sign.public_pem(sign.load_private_key(cfg.key_file))
    print(pub, end="")
    print(sign.fingerprint(pub), file=sys.stderr)
    return 0


def _serve(args) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = config.load(args.config)
    server.serve(cfg, sign.load_private_key(cfg.key_file))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="wolfgang guard", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="make a key pair and an example config")
    i.add_argument("--dir", default="~/.wolfgang/guard")
    i.add_argument("--guard-id", default="my-guard")
    i.set_defaults(fn=_init)
    s = sub.add_parser("serve", help="run the guard service")
    s.add_argument("--config", default="~/.wolfgang/guard/guard.toml")
    s.set_defaults(fn=_serve)
    k = sub.add_parser("pubkey", help="print the public key and its fingerprint")
    k.add_argument("--config", default="~/.wolfgang/guard/guard.toml")
    k.set_defaults(fn=_pubkey)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
