# Contributing to Wolfgang

Thanks for your interest in improving Wolfgang. This guide covers the dev setup,
how the code is organised, and what a good change looks like.

## Security issues

**Do not open public issues for vulnerabilities.** Report them privately as
described in [SECURITY.md](SECURITY.md).

## Development setup

Wolfgang uses [pixi](https://pixi.sh) for a reproducible environment (it provides
Python 3.12 and every dependency):

```bash
git clone https://github.com/KellerKev/wolfgang.git
cd wolfgang
pixi install
pixi run test      # full offline suite
pixi run start     # launch the TUI (python -m wolfgang)
```

Other tasks: `pixi run cli` (the plain REPL), `pixi run smoke` (a quick import check) and
`pixi run oaa-sync <OAA checkout>` (refresh the vendored OAA verifier and test vectors).

The code is the `wolfgang` package (`wolfgang/`); `pyproject.toml` builds the PyPI package
`wolfgang-agent` (`uv build`), and `.github/workflows/publish.yml` publishes a `v*` tag.

## Running tests

```bash
pixi run test                          # everything
pixi run pytest tests/test_roles.py -q # one module
```

The suite runs **fully offline**: no model calls and no network. `tests/conftest.py`
gives every run its own Wolfgang home, configuration folder and log, so your real
`~/.wolfgang` and secret-store keyfile are never touched. New tests must keep that property — mock HTTP (see
`tests/test_autodiscover.py`) and inference (`monkeypatch` `app.route_inference`,
see `tests/test_roles.py`).

CI (`.github/workflows/ci.yml`) runs a syntax check, an import check and the test suite
with a locked lockfile, a linter (ruff's critical rules) and a dependency vulnerability scan on
every push to `main` and every pull request.

## Code layout

| Path | What lives there |
|------|------------------|
| `wolfgang/cli.py` | The `wolfgang` command: options and subcommands |
| `wolfgang/app.py` | Harness core: config, tool registry/executor wiring, slash commands, routing |
| `wolfgang/ui/tui.py` | Textual TUI |
| `wolfgang/core/` | Plugin host, permissions, hooks, secrets, MCP client, executor |
| `wolfgang/engine/` | Provider abstraction (`providers/`), memory, retry, tool schemas |
| `wolfgang/plugins/` | Drop-in plugins, auto-discovered and import-guarded |
| `wolfgang/sandbox/` | Podman sandbox launcher and voucher signing |
| `wolfgang/guard/` | The guard service (`wolfgang guard`) |
| `wolfgang/update.py` | The update notice and verified installs (`wolfgang update`) |
| `wolfgang/skills/` | Bundled skills (`SKILL.md` + optional knowledge files) |
| `tests/` | Offline pytest suite |

### Prefer a plugin

Most features belong in `wolfgang/plugins/<name>/` rather than `wolfgang/app.py`. A plugin exposes
`register(host)` and uses the `PluginHost` hooks (`add_cli_command`,
`add_pre_tool_hook`, `add_prompt_fragment_provider`, `add_transport_classifier`, …).
`wolfgang/plugins/secrets_mgr/` is a small template; `wolfgang/plugins/presets/` and
`wolfgang/plugins/guardian/` are fuller examples. Plugins must be **import-guarded** — a
missing optional dependency must never break startup.

## Guidelines

- **Security invariants.** Keep the tool-dispatch gate order intact:
  content guard → plan-mode block → pre-tool hooks → permission gate. Hooks may deny
  or modify a call but never auto-approve it. Never write secrets to `config.toml` in
  plaintext — use `${secret:NAME}` references.
- **Opt-in features.** A new feature that changes what the agent does should be opt-in, with a
  regression test for the default path. The safeguards that are on by default (approvals,
  credential-path refusal, the content guard) stay on.
- **No new dependencies without discussion.** Prefer the standard library. If a
  dependency is unavoidable, make it optional and import-guarded.
- **Do not edit `tests/data/attestation-vector.json`.** It is a cross-language
  interop vector shared with gateway implementations (see `tests/data/README.md`).
- **Match the surrounding style**: plain module functions and dicts over new
  classes, comments that explain *why*.

## Pull requests

1. Branch from `main`.
2. Add or update tests; `pixi run test` must pass.
3. For user-visible changes, update the docs they affect (`README.md`, `docs/*.md`; every command,
   flag and setting is listed in `docs/reference.md`) and add an entry to `CHANGELOG.md` under
   an `## Unreleased` heading (start one if there is none).
4. Keep PRs focused — one feature or fix per PR.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
