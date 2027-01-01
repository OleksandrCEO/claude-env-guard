#!/usr/bin/env python3
"""Antigravity (agy) hook: the masking of guard.py behind agy's payloads and answers.

agy reads a crashed hook as "no objection", so a failure here withholds the output instead of letting it through.
No objection to a tool call = empty stdout: an explicit "allow" could skip the user's own approval.
"""
import json
import os
import sys
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # `python3 -I` leaves the script's folder out

from guard import CONTEXT, masked_response, mask_denial, strings  # noqa: E402

_COMMAND_KEYS: tuple[str, ...] = ("CommandLine", "Input")  # Input: stdin of a running command (manage_task)


def claude_call(data: dict[str, Any]) -> dict[str, Any]:
    """The same call as Claude Code describes it. Keyed on argument names: tool names vary between agy's models."""
    call: dict[str, Any] = data.get("toolCall") or {}
    args: dict[str, Any] = call.get("args") or {}
    base: dict[str, Any] = {"cwd": args.get("Cwd") or data.get("cwd")}
    command = "\n".join(args[k] for k in _COMMAND_KEYS if isinstance(args.get(k), str))
    if command:
        return {**base, "tool_name": "Bash", "tool_input": {"command": command}}
    path = next((k for k, v in args.items() if isinstance(v, str) and ("path" in k.lower() or "file" in k.lower())), "")
    if not path:
        return {**base, "tool_name": call.get("name", ""), "tool_input": args}
    content = "\n".join(strings({k: v for k, v in args.items() if k != path}))
    writes = data.get("hookEventName") == "PreToolUse"
    return {**base, "tool_name": "Write" if writes else "Read", "tool_input": {"file_path": args[path],
                                                                              "content": content}}


def answer(data: dict[str, Any]) -> "dict[str, Any] | None":
    event = data.get("hookEventName")
    if event == "SessionStart":
        return {"injectSteps": [{"systemMessage": {"systemMessage": CONTEXT}}]}
    if event == "PreToolUse":
        reason = mask_denial(claude_call(data))
        return {"decision": "deny", "reason": reason} if reason else None
    if event == "PostToolUse":
        masked = masked_response({**claude_call(data), "tool_response": data.get("result") or data.get("error")})
        return None if masked is None else {"overwriteResult": masked}
    return None


def main() -> None:
    event = ""
    try:
        data: dict[str, Any] = json.load(sys.stdin)
        event = str(data.get("hookEventName"))
        result = answer(data)
    except Exception as e:
        failure = f"[env-guard: failed ({type(e).__name__}), withheld]"
        result = {"decision": "deny", "reason": failure} if event == "PreToolUse" else {"overwriteResult": failure}
    if result is not None:
        print(json.dumps(result))


if __name__ == "__main__":
    main()
