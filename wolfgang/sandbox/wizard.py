"""Interactive sandbox-profile wizard (`wolfgang sandbox init`).

Builds a profile step by step with rich prompts and saves it either as a
reusable *template* (instantiated per-run with ``--project``) or as a
*concrete* profile bound to one project directory.
"""
from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, FloatPrompt, IntPrompt, Prompt

from wolfgang.sandbox import profiles as profiles_mod

console = Console()


def _csv(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _secret_names() -> list[str]:
    """Names in the wolfgang secret store, if it can be unlocked quietly."""
    try:
        from wolfgang.core import secrets as secrets_mod
        if not secrets_mod.store_exists():
            return []
        store = secrets_mod._get_store()
        return store.names() if store is not None else []
    except Exception:
        return []


def run_wizard() -> int:
    console.print(Panel.fit("wolfgang sandbox profile wizard", style="bold blue"))

    profile = json.loads(json.dumps(profiles_mod.DEFAULTS))  # deep copy

    profile["name"] = Prompt.ask("profile name", default="dev")
    profile["template"] = Confirm.ask(
        "save as a reusable template? (bind the project dir per-run with --project)",
        default=False)
    if not profile["template"]:
        while True:
            project = Prompt.ask("project directory to mount read-write", default=str(Path.cwd()))
            if Path(project).expanduser().is_dir():
                profile["project"] = str(Path(project).expanduser().resolve())
                break
            console.print(f"[red]not a directory:[/red] {project}")

    # Network
    console.print("\n[bold]network[/bold] — none: fully air-gapped, so no model is reachable · "
                  "proxy: HTTP(S) only to the domains you allow, e.g. your model provider's API "
                  "or your gateway · open: unrestricted")
    profile["network"]["mode"] = Prompt.ask("network mode", choices=list(profiles_mod.NETWORK_MODES),
                                            default="none")
    if profile["network"]["mode"] == "proxy":
        profile["network"]["egress_allow"] = _csv(Prompt.ask(
            "egress allowlist (comma-separated domains, e.g. api.openai.com,api.anthropic.com,github.com)",
            default=""))
        # The bundled egress proxy is the only implementation wired up.
        profile["network"]["proxy_impl"] = "bundled"
    if profile["network"]["mode"] != "none":
        profile["network"]["publish"] = _csv(Prompt.ask(
            "ingress ports to publish (comma-separated host:container, empty for none)",
            default=""))

    # Filesystem
    console.print("\n[bold]filesystem[/bold] — wolfgang's config/hooks/prompt are always "
                  "mounted read-only; the project dir is read-write")
    profile["filesystem"]["mounts_ro"] = _csv(Prompt.ask(
        "extra read-only mounts (comma-separated host paths, empty for none)", default=""))
    profile["filesystem"]["mounts_rw"] = _csv(Prompt.ask(
        "extra read-write mounts (comma-separated host paths, empty for none)", default=""))

    # Tools
    console.print("\n[bold]tools[/bold]")
    profile["tools"]["disabled"] = _csv(Prompt.ask(
        "tools to disable inside the sandbox (e.g. web_search,bash — empty for none)", default=""))
    profile["tools"]["force_bypass_off"] = Confirm.ask(
        "pin the approval gate on? (blocks /bypass and --yolo inside the sandbox)", default=True)

    # Secrets
    names = _secret_names()
    if names:
        console.print(f"\n[bold]secrets[/bold] — available in the store: {', '.join(names)}")
    else:
        console.print("\n[bold]secrets[/bold] — store empty or locked "
                      "(add secrets with: wolfgang secrets set <NAME>)")
    profile["secrets"]["inject"] = _csv(Prompt.ask(
        "secret names to inject as env vars (comma-separated, empty for none)", default=""))
    unknown = [n for n in profile["secrets"]["inject"] if names and n not in names]
    if unknown:
        console.print(f"[yellow]note: not in the store yet: {', '.join(unknown)} — "
                      f"add them before launching[/yellow]")

    # Limits
    console.print("\n[bold]resource limits[/bold]")
    profile["limits"]["memory"] = Prompt.ask("memory limit", default="4g")
    profile["limits"]["cpus"] = FloatPrompt.ask("cpu limit", default=2.0)
    profile["limits"]["pids"] = IntPrompt.ask("max processes (pids)", default=512)

    errors = profiles_mod.validate(profile)
    if errors:
        console.print("[red]profile invalid:[/red]\n  " + "\n  ".join(errors))
        return 1

    path = profiles_mod.profile_path(profile["name"])
    if path.exists() and not Confirm.ask(f"{path} exists — overwrite?", default=False):
        console.print("aborted")
        return 1
    saved = profiles_mod.save_profile(profile)
    kind = "template" if profile["template"] else "profile"
    console.print(f"\n[green]✓ saved {kind} to {saved}[/green]")
    run_hint = (f"wolfgang sandbox run {profile['name']} --project <PATH>"
                if profile["template"] else f"wolfgang sandbox run {profile['name']}")
    console.print(f"launch with: [bold]{run_hint}[/bold]")
    return 0
