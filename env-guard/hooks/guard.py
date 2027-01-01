#!/usr/bin/env python3
"""Claude Code hook: secrets stay usable by commands but never reach the chat.

Nothing is blocked for merely mentioning .env. The secret VALUES are masked in what the tools return:
  - SessionStart  -> every Bash command of the session runs under `guard.py run`, which masks its output. This also
                     covers failed commands and the large outputs saved to a file: PostToolUse cannot rewrite those.
                     Claude is told how to work with masked values;
  - PostToolUse   -> the same masking for Read, Grep, MCP and the other tools, and a second pass over Bash;
  - PreToolUse    -> denies one thing: writing a mask back in place of a real value.

A safety net against carelessness, not a sandbox: a command that transforms a secret (base64, reversed) gets past it.
"""
import json
import os
import re
import select
import shlex
import signal
import subprocess
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # `python3 -I` leaves the script's folder out

from mask import MARKER, SECRET_FILE, is_secret_file, known_secrets, mask, mask_all  # noqa: E402

CONTEXT: str = (
    "env-guard: secret values in tool output are replaced with [MASKED:<name>]; names and other settings stay visible. "
    "Commands themselves see the real values, so .env files can be used, listed, compared, copied and edited from the "
    "shell, locally and over ssh. To set or move a secret, let the command produce or carry it (generate it straight "
    "into the file, pipe it, `--env-file`), never through the chat. Never write a mask into a file. "
    "Do not transform output to get around a mask, and do not move secrets into other files to avoid it. "
    "If a mask hides something that is not a secret and blocks the work, tell the user.")

_SOURCE_FILE: re.Pattern[str] = re.compile(
    r"\.(?:[cm]?[jt]sx?|py|rs|go|rb|php|java|kt|swift|c|h|cpp|cs|vue|svelte|css|scss|html|md|sql|nix)$")
_SECRET_FILE_MENTION: re.Pattern[str] = re.compile(rf"(?:^|[\s/\"'=>]){SECRET_FILE.pattern}(?=$|[\s\"';|&)>])")
_FOLDER_ARGUMENT: re.Pattern[str] = re.compile(r"(?:\bcd|\s-C)\s+[\"']?([^\s;&|\"')]+)")

# Sourced by bash before each command. The shell hands its own command over to the runner and is replaced by it, so
# the runner is the process Claude Code waits for: `exec`, `trap`, `wait` and redirections of the command stay its own.
# `export -n`, not `unset`: a second copy of the snippet has to see the mark too, or the runners start each other
# forever.
_SHELL: str = """
if [ -n "${{__ENV_GUARD:-}}" ]; then
  export -n __ENV_GUARD
elif [ -n "${{BASH_EXECUTION_STRING:-}}" ] && [ -x {python} ] && [ -r {script} ]; then
  if shopt -q login_shell; then __ENV_GUARD=-l; else __ENV_GUARD=+l; fi
  export __ENV_GUARD
  exec {python} -I {script} run "$BASH" "$BASH_EXECUTION_STRING" "$0" "$@"
fi
"""
_ANY_SHELL: re.Pattern[str] = re.compile(r'\nif \[ -n "\$\{__ENV_GUARD:-\}" \]; then\n.*?\nfi\n', re.DOTALL)
_LOOPING_SHELL: re.Pattern[str] = re.compile(  # before 2.1.1
    _ANY_SHELL.pattern.replace(r"then\n", r"then\n  unset __ENV_GUARD\n"), re.DOTALL)
_IDLE: float = 0.3
_MAX_HELD: int = 1 << 20
_MAX_KEY: int = 1 << 14
_KEY_LINE: "re.Pattern[bytes]" = re.compile(rb"[A-Za-z0-9+/=]*\s*|[\w\-]{1,40}: .*")


def emit(event: str, **fields: Any) -> None:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": event, **fields}}))


def session_start() -> None:
    env_file = os.environ.get("CLAUDE_ENV_FILE")
    shell = os.path.basename(os.environ.get("CLAUDE_CODE_SHELL") or os.environ.get("SHELL") or "")
    warning: dict[str, str] = {}
    if env_file and os.name == "posix" and shell != "zsh":
        snippet = _SHELL.format(python=shlex.quote(sys.executable), script=shlex.quote(os.path.realpath(__file__)))
        path = Path(env_file)
        # A session resumed after a plugin update still has the snippet of the old version. In the files next to ours
        # only the looping ones go: a later one is a second copy of env-guard (the user's, the project's), harmless.
        for file in {path, *path.parent.glob("sessionstart-hook-*.sh")}:
            text = file.read_text(encoding="utf-8") if file.exists() else ""
            wanted = _ANY_SHELL.sub("", text) + snippet if file == path else _LOOPING_SHELL.sub("", text)
            if wanted != text:
                file.write_text(wanted, encoding="utf-8")
    else:
        warning["systemMessage"] = (
            "env-guard: only bash is supported fully; the output of FAILED commands is not masked here")
    print(json.dumps({**warning, "hookSpecificOutput": {"hookEventName": "SessionStart",
                                                        "additionalContext": CONTEXT}}))


def strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from strings(item)


def _written_mask(tool: str, tool_input: dict[str, Any], cwd: str) -> "str | None":
    """The mask this call would write over a real value. Quoting a mask in a report or a commit is fine."""
    if tool == "Bash" or tool.startswith("mcp__"):
        texts, kept = "\n".join(strings(tool_input)), ""
        if not _SECRET_FILE_MENTION.search(texts):
            return None
    elif tool == "Edit":
        texts, kept = str(tool_input.get("new_string", "")), str(tool_input.get("old_string", ""))
    elif tool == "Write":
        path = os.path.join(cwd, str(tool_input.get("file_path", "")))
        texts, kept = str(tool_input.get("content", "")), ""
        if os.path.isfile(path) and MARKER.search(texts):
            with open(path, encoding="utf-8", errors="ignore") as fh:
                kept = fh.read()
        elif not is_secret_file(os.path.basename(path)):
            return None
    else:
        return None
    return next((m for m in MARKER.findall(texts) if m not in kept), None)


def mask_denial(data: dict[str, Any]) -> "str | None":
    """Why this call may not run, or None."""
    found = _written_mask(data.get("tool_name", ""), data.get("tool_input") or {}, data.get("cwd") or os.getcwd())
    return found and (
        f"{found} is env-guard's mask, not the real value: writing it would destroy the secret. "
        "Change only the lines you need (a narrower Edit, or sed / a script that leaves that line alone), "
        "or let a shell command carry the value without printing it.")


def pre_tool_use(data: dict[str, Any]) -> None:
    reason = mask_denial(data)
    if reason:
        emit("PreToolUse", permissionDecision="deny", permissionDecisionReason=reason)


def _folders(cwd: str, command: str) -> set[str]:
    """The folders a command works in, for their projects' secrets: `cd ../api && pytest`, `git -C ...`."""
    named = (os.path.join(cwd, os.path.expanduser(folder)) for folder in _FOLDER_ARGUMENT.findall(command))
    return {cwd, *filter(os.path.isdir, named)}


def masked_response(data: dict[str, Any]) -> Any:
    """The tool's response with the secrets masked, or None if there is nothing to change."""
    response = data.get("tool_response")
    if response is None or isinstance(response, dict) and response.get("isImage"):
        return None
    tool: str = data.get("tool_name", "")
    tool_input: dict[str, Any] = data.get("tool_input") or {}
    cwd: str = data.get("cwd") or os.getcwd()
    path = os.path.join(cwd, str(tool_input.get("file_path") or tool_input.get("path") or ""))
    folders = _folders(cwd, str(tool_input.get("command") or ""))
    folders.add(path if os.path.isdir(path) else os.path.dirname(path))
    source = tool == "Read" and bool(_SOURCE_FILE.search(path)) and not is_secret_file(os.path.basename(path))
    # MCP answers are full of `token: <id>` that Claude needs; the certain rules still apply to them.
    masked = mask_all(response, known_secrets(folders, os.environ), env=not source,
                      pairs=not source and not tool.startswith("mcp__"))
    return masked if masked != response else None


def post_tool_use(data: dict[str, Any]) -> None:
    masked = masked_response(data)
    if masked is not None:
        emit("PostToolUse", updatedToolOutput=masked)


def _unfinished_key(text: bytes) -> int:
    """Where a private key without its end starts, or -1."""
    start = text.rfind(b"-----BEGIN ")
    if start < 0 or b"PRIVATE KEY" not in text[start:start + 60] or len(text) - start > _MAX_KEY:
        return -1
    lines = text[start:].split(b"\n")[1:-1]
    return start if all(_KEY_LINE.fullmatch(line) for line in lines) else -1  # else: ended, or only mentioned


class MaskedOutput:
    """Masks a stream line by line. Holds back what a mask could need the rest of."""

    def __init__(self, known: Mapping[str, str]) -> None:
        self.known: Mapping[str, str] = known
        self.held: bytes = b""

    def _write(self, data: bytes) -> None:
        try:
            out = mask(data.decode("utf-8", "surrogateescape"), self.known).encode("utf-8", "surrogateescape")
        except Exception as e:
            out = f"[env-guard: masking failed ({type(e).__name__}), {len(data)} bytes withheld]\n".encode()
        while out:
            out = out[os.write(1, out):]

    def feed(self, chunk: bytes) -> None:
        self.held += chunk
        cut, key = self.held.rfind(b"\n") + 1, _unfinished_key(self.held)
        if key >= 0:
            cut = min(cut, key)
        if len(self.held) - cut > _MAX_HELD:  # one endless line: cut it between values
            cut = max(cut, self.held.rfind(b",") + 1) or len(self.held)
        if cut:
            self._write(self.held[:cut])
            self.held = self.held[cut:]

    def idle(self) -> None:
        """A prompt or a progress bar has no line end: show it, unless a value may still be on its way."""
        if self.held and _unfinished_key(self.held) < 0 and not re.search(rb"[=:][ \t]*\S*$", self.held):
            self.finish()

    def finish(self) -> None:
        if self.held:
            self._write(self.held)
            self.held = b""


def run(shell: str, command: str, arguments: list[str]) -> int:
    """Run the command with its output masked; return its exit code."""
    login = ["-l"] if os.environ.get("__ENV_GUARD") == "-l" else []
    try:
        known = known_secrets(_folders(os.getcwd(), command), os.environ)
    except Exception as e:
        known = {}
        os.write(1, f"[env-guard: config files not read ({type(e).__name__}), only the shape rules work]\n".encode())
    process = subprocess.Popen([shell, *login, "-c", command, *arguments], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):  # the command decides how to stop; its output counts
        signal.signal(number, lambda n, _: process.send_signal(n))
    assert process.stdout is not None
    pipe = process.stdout.fileno()
    output = MaskedOutput(known)
    while True:
        ended = process.poll() is not None  # asked before reading: what it had written is in the pipe by then
        if select.select([pipe], [], [], 0 if ended else 0.02 if not output.held else _IDLE)[0]:
            chunk = os.read(pipe, 1 << 16)
            if not chunk:
                break
            output.feed(chunk)
        elif ended:
            output.finish()
            if os.fork() == 0:  # a background job still has the pipe: a copy of the runner keeps serving it
                while chunk := os.read(pipe, 1 << 16):
                    output.feed(chunk)
                break
            os._exit(_code(process.returncode))
        else:
            output.idle()
    output.finish()
    return _code(process.wait())


def _code(returncode: int) -> int:
    return returncode if returncode >= 0 else 128 - returncode


def main() -> None:
    data: dict[str, Any] = json.load(sys.stdin)
    event = data.get("hook_event_name")
    if event == "SessionStart":
        session_start()
    elif event == "PreToolUse":
        pre_tool_use(data)
    elif event == "PostToolUse":
        post_tool_use(data)


if __name__ == "__main__":
    if sys.argv[1:2] == ["run"]:
        sys.exit(run(sys.argv[2], sys.argv[3], sys.argv[4:]))
    try:
        main()
    except Exception as e:  # never break the session, never fail silently: the user sees this line
        print(json.dumps({
            "systemMessage": f"env-guard: failed ({type(e).__name__}: {e}); this call was NOT protected"}))
