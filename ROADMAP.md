# Roadmap

Open work, in rough order of priority. Contributions are welcome; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Packaging and CI

- **The optional layers on PyPI.** The graph memory ([zettelkasten-memory](https://github.com/KellerKev/zettelkasten-memory)) and lakesh are installed
  from Git today; on PyPI they become extras (`wolfgang-agent[memory]`, `[lakesh]`).
- **macOS in the CI matrix**, and a coverage report.

## Guardian

- **Prompt guard evaluation.** Wider evaluation on real sessions; further classifier models
  (PIGuard, Llama Prompt Guard 2); smaller confirmation models that run on a laptop CPU.
- **Triage prompt tuning** against further local models, measuring false privacy flags on everyday
  coding prompts.
- **Compaction of private content.** With `private_sticky = "turn"`, summaries derived from private
  turns should keep the privacy floor.

## Code health

- **More tests for the terminal UI** (`wolfgang/ui/tui.py`); one headless test exists
  (`tests/test_tui_commands.py`).
- **Split `app.py`** along its natural seams: configuration, routing, the tool registry, slash
  commands.
- **Review broad exception handlers** on the sandbox, secrets and approval paths, so that a failure
  cannot silently weaken a security control.
