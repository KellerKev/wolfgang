"""/sandbox slash command — show the session's sandbox posture."""
from __future__ import annotations


def _cmd_sandbox(args, ctx):
    try:
        from wolfgang.core.sandbox_status import get_sandbox_status
        status = get_sandbox_status()
    except Exception:
        status = None
    if not status:
        ctx.status("not sandboxed — launch with: wolfgang sandbox run <profile>", "")
        return
    lines = [
        f"profile:         {status.get('profile')}",
        f"network:         {status.get('network_mode') or 'unknown'}",
        f"profile sha256:  {status.get('profile_sha256') or '-'}",
        f"read-only:       {status.get('read_only')}",
        f"marker verified: {status.get('marker_verified')}",
    ]
    if status.get("voucher_path"):
        lines.append(f"launcher voucher: {status['voucher_path']}")
    ctx.status("\n".join(lines), "")


def _help_section() -> str:
    return "/sandbox — show sandbox posture (profile, network mode, read-only state)"


def register(host=None) -> None:
    if host is None or not hasattr(host, "add_cli_command"):
        return
    host.add_cli_command("sandbox", _cmd_sandbox, help="show sandbox posture")
    if hasattr(host, "add_help_section"):
        host.add_help_section(_help_section)
