# MagWer ENV Guard — Claude Code plugin

![version](https://img.shields.io/github/v/tag/OleksandrCEO/claude-env-guard?label=version&sort=semver)
![license](https://img.shields.io/badge/license-MIT-green)
![python](https://img.shields.io/badge/python-3.x-blue)
![platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)

A small, dependency-free Claude Code plugin that keeps **secret values out of the chat**. Claude can work with
`.env` files and servers as usual; what it sees instead of a password is `[MASKED:DB_PASSWORD]`.

**Why not just block `.env`?** Version 1 did. Out of 124 distinct real denials almost all were false alarms (`--exclude='.env'`,
`process.env`, a commit message, `docker compose --env-file`), while the real leaks went past it: a failing test that
printed every setting, `docker inspect` on a server, a `git diff`. So version 2 guards the values, not the file name.

## How it works

| Hook | What it does |
|---|---|
| `SessionStart` | Runs every Bash command of the session under a small runner that masks its output, also when the command fails or runs in the background. Tells Claude how to work with masks. |
| `PostToolUse` | Masks the results of Read, Grep, MCP and the other tools. |
| `PreToolUse` | Denies one thing: writing a mask over a real value. |

What counts as a secret:

- **Known values** from the project's `.env`, `.env.*`, `*.env`, `.dev.vars`, `.secrets`, `config_local.py` and the
  process environment, wherever they show up. They are read on each call and never stored or sent anywhere.
  A value that also stands in `.env.example` is not a secret.
- **Shapes**, for secrets this machine does not have (a server's `.env` over ssh): `SECRET_NAME=value`, passwords in
  URLs, private keys, `Bearer …`, well-known token formats.

## Limits

- It protects against carelessness, not malice: a command that transforms a secret (`base64 .env`) gets past it.
- Not covered: files attached with `@`, and secrets you type into the chat yourself.
- Failed commands are masked only under **bash**. With zsh or on Windows the rest works; a warning is shown at start.
- About 50 ms is added to each tool call.

## Install

In Claude Code, run:

```
/plugin marketplace add OleksandrCEO/claude-env-guard
/plugin install env-guard@env-guard-marketplace
```

Then restart Claude Code (or open `/plugin` once) so the hook activates. No files to copy.

## Verify

Ask Claude to read a `.env`: names are visible, secret values are masked. Tests: `python3 -m unittest discover tests`.

## Antigravity (agy)

`agy.py` gives agy 1.6+ the same masking. Add it to `~/.gemini/config/hooks.json`, with the full path to your copy:

```json
{"env-guard": {
  "SessionStart": [{"type": "command", "command": "python3 -I /path/to/env-guard/hooks/agy.py"}],
  "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "python3 -I /path/to/env-guard/hooks/agy.py"}]}],
  "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "python3 -I /path/to/env-guard/hooks/agy.py"}]}]
}}
```

## Requirements

- **Python 3.9+ on `PATH`** — the hook runs `python3` (no third-party packages).
- **Windows** — the Microsoft Store build creates `python3.exe`, so the hook works as-is. The
  python.org installer instead provides `python` and the `py` launcher (no `python3.exe`); if
  `python3` is not recognized, edit `env-guard/hooks/hooks.json` and change `"command": "python3"`
  to `"command": "python"` (or `"command": "py"`).

The guard is pure Python 3, and the hook uses the exec form (`command` + `args`) so Claude Code
substitutes `${CLAUDE_PLUGIN_ROOT}` itself — no shell involved — and it runs identically on macOS,
Linux, and Windows (with or without Git Bash).

## Repo layout

```
.claude-plugin/marketplace.json   # marketplace manifest (lists the plugin)
env-guard/
├── .claude-plugin/plugin.json    # plugin manifest (holds the version)
└── hooks/
    ├── hooks.json                # registers the hooks
    ├── guard.py                  # the hooks and the command runner
    ├── mask.py                   # what is a secret and how it is masked
    └── agy.py                    # the same for Antigravity (agy), see below
tests/test_guard.py
```

## License

MIT
