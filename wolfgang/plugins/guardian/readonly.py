"""Read-only tool enforcement: deny mutating tools before the permission gate.

Deterministic wherever possible (write/edit, lakesh SQL, a bash safe/deny
triage); the grey zone (unknown bash, anything with shell metacharacters) is
classified by the guard-role model. Mutating OR uncertain OR no guard model
=> deny (fail closed).
"""
from __future__ import annotations

import json
import logging

log = logging.getLogger("wolfgang")

VERSION = "guardian-0.1"

_verdict_cache: dict[str, tuple[bool, str]] = {}   # exact cmd -> (allowed, reason)


def reset() -> None:
    _verdict_cache.clear()


_DENY_TOOLS = ("write", "edit", "memory_write", "forget", "memory_prune", "memory_consolidate")

# Mirrors app.py's bash metachar detection: presence of any of these means the
# command isn't a single plain invocation, so it can't be safe-listed.
_SHELL_META = (";", "|", "&", "`", "$(", "${", ">", "<", "\n")

# Commands that only read, whatever their arguments: none of them has an option that writes a
# file, changes a setting or runs another program. Commands that do have such an option are NOT
# here: they get their own rule in `_triage`, which allows only the options it knows (sort, uniq,
# tree, yq, find, hostname, ag, date, env, rg, file, git), or go to the guard model (sed, awk,
# less, more), which fails closed.
_SAFE_COMMANDS = {
    "ls", "pwd", "cat", "head", "tail", "wc", "grep", "stat",
    "du", "df", "echo", "printf", "uname", "whoami", "id",
    "which", "type", "printenv", "ps", "diff", "cmp", "shasum",
    "md5", "md5sum", "sha1sum", "sha256sum", "basename", "dirname", "realpath",
    "readlink", "uptime", "true", "false", "test", "sleep", "seq",
    "cut", "column", "jq", "nl", "tac", "look",
}
# git subcommands that read whatever their arguments, apart from the options below.
_SAFE_GIT_SUBCOMMANDS = {
    "status", "log", "diff", "show", "blame", "ls-files", "rev-parse", "describe",
    "shortlog", "cat-file",
}
# Options of those subcommands that write a file (--output) or run a configured program
# (--ext-diff, --textconv, --filters, a pager).
_GIT_RUNS_OR_WRITES = ("--output", "--ext-diff", "--textconv", "--filters", "--open-files-in-pager")
# git subcommands that list by default and change things when given a name: allowed only with
# these listing options and nothing else.
_GIT_LIST_ONLY = {
    "branch": {"-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "--list", "-l",
               "--show-current", "--no-color"},
    "tag": {"-l", "--list", "-n"},
    "remote": {"-v", "--verbose"},
    "reflog": {"show"},
}
_GIT_CONFIG_READ = {"--get", "--get-all", "--get-regexp", "--list", "-l"}

# Option tables for the commands with a rule of their own: (short flags, short options that take a
# value, long flags, long options that take a value). An option not in the table is not
# classified, and an option that is not classified is denied (fail closed).
_SORT_OPTS = ("bdfgiMhnRrVcCmsuz", "ktS",
              {"--ignore-leading-blanks", "--dictionary-order", "--ignore-case", "--general-numeric-sort",
               "--ignore-nonprinting", "--month-sort", "--human-numeric-sort", "--numeric-sort",
               "--random-sort", "--reverse", "--version-sort", "--check", "--merge", "--stable",
               "--unique", "--zero-terminated", "--debug", "--help", "--version"},
              {"--key", "--field-separator", "--buffer-size", "--parallel", "--sort"})
#   not classified, so denied: -o/--output (writes), -T/--temporary-directory, --compress-program
#   (runs a program), --files0-from, --random-source, --batch-size
_UNIQ_OPTS = ("cdDuiz", "fsw",
              {"--count", "--repeated", "--all-repeated", "--unique", "--ignore-case", "--zero-terminated",
               "--group", "--help", "--version"},
              {"--skip-fields", "--skip-chars", "--check-chars"})
_TREE_OPTS = ("adlfxpugshDFvtcUrnCAQNiqSJX", "LPIHT",
              {"--prune", "--noreport", "--dirsfirst", "--filesfirst", "--inodes", "--device", "--si",
               "--du", "--gitignore", "--matchdirs", "--ignore-case", "--info", "--metafirst",
               "--nolinks", "--fromfile", "--help", "--version"},
              {"--charset", "--filelimit", "--sort", "--timefmt", "--gitfile"})
#   denied: -o (writes the listing to a file), -R (writes 00Tree.html into every directory)
_YQ_OPTS = ("reCMPNn0", "opI",
            {"--unwrapScalar", "--exit-status", "--colors", "--no-colors", "--prettyPrint", "--no-doc",
             "--nul-output", "--null-input", "--header-preprocess", "--no-header-preprocess",
             "--verbose", "--help", "--version"},
            {"--output-format", "--input-format", "--indent", "--expression", "--front-matter",
             "--from-file", "--xml-attribute-prefix", "--xml-content-name", "--csv-separator",
             "--properties-separator"})
#   denied: -i/--inplace (writes), -s/--split-exp (one file per result), anything else
_HOSTNAME_OPTS = ("sfdiIaAyvVh", "",
                  {"--short", "--fqdn", "--long", "--domain", "--ip-address", "--all-ip-addresses",
                   "--all-fqdns", "--alias", "--nis", "--yp", "--verbose", "--version", "--help"},
                  set())
#   denied: a name (sets the host name), -F/--file, -b/--boot

# find: the tests, options and print actions it knows; the value-taking ones skip their value.
_FIND_WITH_VALUE = {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex",
                    "-iregex", "-regextype", "-type", "-xtype", "-size", "-newer", "-anewer", "-cnewer",
                    "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-used", "-user", "-group",
                    "-uid", "-gid", "-perm", "-links", "-inum", "-samefile", "-lname", "-ilname",
                    "-maxdepth", "-mindepth", "-printf", "-fstype", "-context", "-D", "-f"}
_FIND_FLAGS = {"-empty", "-nouser", "-nogroup", "-readable", "-writable", "-executable", "-depth",
               "-d", "-mount", "-xdev", "-noleaf", "-follow", "-print", "-print0", "-ls", "-prune",
               "-quit", "-true", "-false", "-not", "-and", "-or", "-a", "-o", "-daystart",
               "-ignore_readdir_race", "-noignore_readdir_race", "-help", "--help", "-version",
               "--version", "-L", "-H", "-P", "-E", "-X", "-s", "-x", "-O0", "-O1", "-O2", "-O3"}
#   denied: -delete, -exec, -execdir, -ok, -okdir, -fprint, -fprint0, -fprintf, -fls, anything else
# Built-in tools that change nothing. Every other tool is denied in read-only mode unless it is
# handled by name in `check` or listed in [guardian] readonly_allow_tools.
_READ_TOOLS = {
    "read", "glob", "grep", "ls", "web_search", "code_search", "recall", "memory_reflect",
    "lakesh_profiles", "ask_user_question", "enter_plan_mode", "exit_plan_mode",
    "task_step_add", "task_step_done", "todo_write", "skill", "subagent",
}
_DENY_COMMANDS = {
    "rm", "rmdir", "mv", "cp", "dd", "mkfs", "chmod", "chown", "chgrp", "ln",
    "touch", "mkdir", "tee", "truncate", "shred", "kill", "pkill", "killall",
    "reboot", "shutdown", "halt", "launchctl", "systemctl", "service", "crontab",
    "sudo", "su", "doas", "mount", "umount", "diskutil", "fdisk", "parted",
    "npm", "npx", "yarn", "pnpm", "pip", "pip3", "pipx", "pixi", "conda", "poetry",
    "cargo", "rustup", "go", "brew", "apt", "apt-get", "yum", "dnf", "pacman",
    "gem", "bundle", "make", "cmake", "docker", "podman", "kubectl", "helm",
    "terraform", "ansible", "scp", "rsync", "ssh", "ftp", "sftp",
}


def _first_words(cmd: str) -> list[str]:
    return (cmd or "").strip().split()


def _options_known(words: list[str], table) -> tuple[bool, list[str]]:
    """(every option is in `table`, the plain arguments). Combined short flags (`-nr`), values
    attached or following (`-k2`, `-k 2`, `--key=2`, `--key 2`) and `--` are understood."""
    short_flags, short_values, long_flags, long_values = table
    plain: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--":
            plain += words[i + 1:]
            break
        if w.startswith("--"):
            name, eq, _ = w.partition("=")
            if name in long_flags:
                pass
            elif name in long_values:
                if not eq:
                    i += 1
            else:
                return False, plain
        elif w.startswith("-") and w != "-":
            for j, c in enumerate(w[1:], 1):
                if c in short_flags:
                    continue
                if c in short_values:
                    if j == len(w) - 1:
                        i += 1                   # the value is the next word
                    break
                return False, plain
        else:
            plain.append(w)
        i += 1
    return True, plain


def _find_known(words: list[str]) -> bool:
    i = 0
    while i < len(words):
        w = words[i]
        if w in _FIND_WITH_VALUE or (w.startswith("-newer") and len(w) == 8):
            i += 2
            continue
        if w.startswith("-") and w not in _FIND_FLAGS and w != "-":
            return False
        i += 1                                   # a path, a value, an operator or a known flag
    return True


def _triage(cmd: str) -> str:
    """'allow' | 'deny' | 'grey' for a bash command, deterministically."""
    cmd = (cmd or "").strip()
    if not cmd:
        return "deny"
    if any(m in cmd for m in _SHELL_META):
        return "grey"  # pipes/redirects/subshells can hide mutation
    words = _first_words(cmd)
    base = words[0]
    # strip a leading env-assignment or `command`/`env` prefix conservatively
    if "=" in base:
        return "grey"
    rest = words[1:]
    plain = [w for w in rest if not w.startswith("-")]

    def has(*opts) -> bool:
        return any(w == o or w.startswith(o + "=") for w in rest for o in opts)

    def known(table) -> str:
        return "allow" if _options_known(rest, table)[0] else "deny"

    if base == "git":
        sub = rest[0] if rest else ""
        args = rest[1:]
        if sub in _SAFE_GIT_SUBCOMMANDS:
            if any(w.startswith(_GIT_RUNS_OR_WRITES) for w in args):
                return "deny"
            return "allow"
        if sub in _GIT_LIST_ONLY:
            return "allow" if all(w in _GIT_LIST_ONLY[sub] for w in args) else "deny"
        if sub == "config":
            return "allow" if any(w in _GIT_CONFIG_READ for w in args) else "deny"
        return "deny"     # global options (-c, -C, --exec-path, …) and every other subcommand
    if base == "find":
        return "allow" if _find_known(rest) else "deny"
    if base == "env":
        return "allow" if not rest else "grey"       # `env <command>` runs that command
    if base == "sort":
        return known(_SORT_OPTS)
    if base == "uniq":
        ok, args = _options_known(rest, _UNIQ_OPTS)
        return "allow" if ok and len(args) <= 1 else "deny"   # the second file is the output
    if base == "tree":
        return known(_TREE_OPTS)
    if base == "yq":
        return known(_YQ_OPTS)
    if base == "hostname":
        ok, args = _options_known(rest, _HOSTNAME_OPTS)
        return "allow" if ok and not args else "deny"       # a name sets the host name
    if base == "ag":
        return "deny" if has("--pager") else "allow"       # the only option that runs a program
    if base == "date":
        setting = has("-s", "--set") or any(not w.startswith("+") for w in plain)
        return "deny" if setting else "allow"
    if base == "rg":
        return "grey" if has("--pre", "--pre-glob", "--hostname-bin") else "allow"
    if base == "file":
        return "deny" if has("-C", "--compile") else "allow"
    if base in _DENY_COMMANDS:
        return "deny"
    if base in _SAFE_COMMANDS:
        return "allow"
    return "grey"


_LLM_PROMPT = (
    "Classify this shell command. \"Mutating\" means it can change any state: "
    "write, create, move, or delete files; change permissions or system "
    "settings; install or remove packages; alter git history or the index; or "
    "send data to / change state on a remote service. Redirections, in-place "
    "editor flags, and piping into commands that write are mutating. When "
    "unsure, answer mutating=true.\n"
    "Respond with ONLY this JSON object, no prose, no code fences:\n"
    '{"mutating": true|false, "reason": "<one short sentence>"}\n\nCOMMAND:\n'
)


def _strip_fences(s: str) -> str:
    s = s.strip()
    if s.startswith("```"):
        s = s.split("\n", 1)[-1] if "\n" in s else s
        if s.endswith("```"):
            s = s[:-3]
    return s.strip()


def _classify_llm(cmd: str, cfg: dict) -> tuple[bool, str]:
    """(allowed, reason) for a grey-zone command. Fail closed: no guard model,
    bash_llm off, or any parse failure => not allowed."""
    if cmd in _verdict_cache:
        return _verdict_cache[cmd]

    hint = ("map one with /role set guard <model>, or turn read-only off "
            "with /guard readonly off")
    if not cfg.get("bash_llm", True):
        res = (False, f"read-only mode: grey-zone command denied (bash_llm off) — {hint}")
        _verdict_cache[cmd] = res
        return res
    try:
        from wolfgang import app
        model = app.resolve_role_model(cfg.get("role") or "guard")
        if model is None:
            return (False, f"read-only mode: no guard model to classify this command — {hint}")
        snap = None
        try:
            from wolfgang.plugins import content_guard as _cg
            snap = _cg.snapshot_evidence()
        except Exception:
            snap = None
        try:
            resp = app.route_inference([{"role": "user", "content": _LLM_PROMPT + cmd}],
                                       "", model=model)
        finally:
            if snap is not None:
                try:
                    from wolfgang.plugins import content_guard as _cg
                    _cg.restore_evidence(snap)
                except Exception:
                    pass
        data = json.loads(_strip_fences(app._response_text(resp)))
        mutating = data.get("mutating")
        reason = str(data.get("reason") or "")
        if not isinstance(mutating, bool):
            raise ValueError("missing 'mutating' boolean")
        if mutating:
            res = (False, f"read-only mode: guard classified this as mutating — {reason}")
        else:
            res = (True, reason)
        _verdict_cache[cmd] = res
        return res
    except Exception as e:
        # Fail closed — an unclassifiable command is denied in read-only mode.
        log.info("guardian bash classification failed (%s) — denying (fail closed)", e)
        return (False, "read-only mode: could not classify this command — denied (fail closed)")


def check(local_name: str, args: dict, cfg: dict) -> tuple[str | None, dict]:
    """PreToolGate: (error_str | None, args). error denies before the permission gate."""
    name = local_name or ""
    off = "  (/guard readonly off to re-enable)"

    if name in _DENY_TOOLS:
        return (f"error: read-only mode: '{name}' is denied{off}", args)

    if name == "lakesh_query":
        # Queries go to remote catalogs and object storage: like an external tool, denied unless
        # listed in readonly_allow_tools, and then only one read statement with no file/URL access.
        if name not in (cfg.get("readonly_allow_tools") or []):
            return (f"error: read-only mode: '{name}' reaches remote catalogs — denied; add it to "
                    f"[guardian] readonly_allow_tools to permit read queries{off}", args)
        sql = args.get("sql") or args.get("query") or args.get("statement") or ""
        try:
            from wolfgang.plugins.lakesh import file_access, is_read_only
        except Exception:
            return (f"error: read-only mode: cannot verify SQL is read-only — denied{off}", args)
        if not is_read_only(sql):
            return (f"error: read-only mode: non-read-only SQL denied{off}", args)
        if file_access(sql):
            return (f"error: read-only mode: a query that reads files or URLs is denied{off}", args)
        return (None, args)

    if name.startswith("mcp__") or name.startswith("smcp__"):
        allow = cfg.get("readonly_allow_tools") or []
        if name in allow:
            return (None, args)
        return (f"error: read-only mode: external tool '{name}' denied — add it to "
                f"[guardian] readonly_allow_tools to permit{off}", args)

    if name == "bash":
        cmd = args.get("cmd") or args.get("command") or ""
        verdict = _triage(cmd)
        if verdict == "allow":
            return (None, args)
        if verdict == "deny":
            return (f"error: read-only mode: this command can modify state — denied{off}", args)
        allowed, reason = _classify_llm(cmd, cfg)
        if allowed:
            return (None, args)
        return (f"error: {reason}{off}", args)

    if name in _READ_TOOLS or name in (cfg.get("readonly_allow_tools") or []):
        return (None, args)
    # Fail closed: a tool this gate does not know may change something.
    return (f"error: read-only mode: '{name}' is not known to be read-only — denied; add it to "
            f"[guardian] readonly_allow_tools to permit{off}", args)
