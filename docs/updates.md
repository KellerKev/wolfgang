# Updates

Wolfgang tells you when a new release exists and installs it when you ask, but only a release that
Wolfgang's own build workflow produced and signed. Wolfgang is installed from PyPI as
`wolfgang-agent`.

## The notice

At most once a day Wolfgang asks PyPI, in the background, for the newest release. When there is
one, the next start shows a line in the terminal UI and in the plain REPL:

```text
Wolfgang 0.1.1 is available (you have 0.1.0). To update, quit and run: wolfgang update
```

(For a pixi or conda install the line says `pixi global update wolfgang-agent`, for a source
checkout `git pull`.)

The request carries no identifier: only Wolfgang's version, in the User-Agent. Switch the daily
check off in `~/.wolfgang/config.toml`, or for one run with `WOLFGANG_NO_UPDATE_CHECK=1`:

```toml
[update]
check = false
```

Inside a Wolfgang sandbox there is no daily check and `wolfgang update` installs nothing (update
Wolfgang on the host instead).

`/update` in a session shows the installed and the newest version. It asks the package index each
time you run it, also when the daily check is off.

## `wolfgang update`

```bash
wolfgang update            # shows what is new, asks, installs
wolfgang update --check    # only shows
wolfgang update --yes      # installs without asking (also -y)
wolfgang update --pre      # includes pre-releases
```

In short: a release is installed only when this repository's own build workflow produced and
signed it. In detail, both of these checks must pass:

1. **The file is the one PyPI lists.** The downloaded wheel's SHA-256 equals the digest PyPI
   publishes for it.
2. **Wolfgang's own publish workflow built it.** PyPI keeps a provenance record for every file
   uploaded through Trusted Publishing (PEP 740): a statement naming the file and its digest,
   signed with the identity of the workflow that built it (Sigstore, logged in a public
   transparency log). Wolfgang requires that identity to be this repository's
   `.github/workflows/publish.yml`, and verifies the signature for exactly the downloaded file.

The second check is what a stolen PyPI upload token cannot get past: a file uploaded with a token
has no such provenance, and a file built anywhere else names another identity. Either way the
update stops with the reason and nothing changes.

The verified file is then installed with the tool that installed Wolfgang:

| Installed with | `wolfgang update` runs |
|---|---|
| `uv tool install wolfgang-agent` | `uv tool install --force <verified wheel>` (with the same Python) |
| `pipx install wolfgang-agent` | `pipx install --force <verified wheel>` |
| pip or uv in a virtual environment | `pip install <verified wheel>` (or `uv pip install`) |
| pixi or conda | nothing: it says `pixi global update wolfgang-agent` |
| a source checkout | nothing: it says `git pull` |
| the system Python | nothing: it says to reinstall with `uv tool install wolfgang-agent` or pipx |

A session that is running keeps the version it started with; installing happens outside it, so no
session ever runs a mix of two versions. The sandbox image is tagged with the version
(`localhost/wolfgang:<version>`), so the next `wolfgang sandbox run` builds the new one.

## Patch releases by themselves

```toml
[update]
auto = "patch"
```

With this, a patch release of the version you run (0.1.0 → 0.1.3, not 0.2.0) found by the daily
check is installed at the next start, with the same two checks, before Wolfgang loads; then the new
version starts. This works for installs made with uv tool, pipx, or pip/uv in a virtual
environment, and only while the daily check is on. Minor and major releases always wait for
`wolfgang update`.

## A mirror

`WOLFGANG_UPDATE_INDEX=https://mirror.example` reads releases and files from a PyPI mirror. The
provenance is still read from PyPI and bound to the file by its digest, so a mirror cannot swap the
file.
