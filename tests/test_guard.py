"""Run: python3 -m unittest discover tests. Every secret here is made up."""
import contextlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

HOOKS: Path = Path(__file__).resolve().parent.parent / "env-guard" / "hooks"
sys.dont_write_bytecode = True
sys.path.insert(0, str(HOOKS))

import mask as M  # noqa: E402

PW: str = "Zebra7-kolo-42"
KEY: str = "q8Vn2LxTz0RbW5cY7dKf"
BOT: str = "123456789:" + "AA" + "Hk3_x9Zq" * 4 + "f"
PEM: str = "-----BEGIN PRIVATE KEY-----\n" + (
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + "\n") * 3 + "-----END PRIVATE KEY-----"


def hidden(text: str, **kw: Any) -> bool:
    return M.mask(text, {}, **kw) != text


class Shapes(unittest.TestCase):
    def test_masked(self) -> None:
        for text in (f"DB_PASSWORD={PW}", "DB_PASSWORD=qwerty", "back/.env:3:DB_PASSWORD='qwerty'",
                     f"export API_KEY={KEY}",
                     f"Settings(bot_token='{BOT}', auth_secret_key='{KEY}')", f'"dbPassword": "{PW}"',
                     f"postgres://u:{PW}@db:5432/x", f"see {BOT} here", PEM, "postgres://app:SuperSecretWord@db/x",
                     "DB_PASSWORD=Xk9$mP2!qR7*vL", 'SECRET_KEY="my secret pass phrase"', "DB_PASSWORD=Tr(ub)ador&Co",
                     '            "REDIS_PASSWORD=ab;cd-ef",', "-DB_PASSWORD=oldpass",
                     "+JWT_SECRET=correct-horse-battery",
                     "back/.env-12-DB_PASSWORD=qwerty", 'declare -x DB_PASSWORD="qwerty"',
                     'DB_PASSWORD = "supersecret!"',
                     "DB_PASSWORD=Xk9'mP2!qR7vL", "DB_URL_PASSWORD=correct horse battery",
                     "    POSTGRES_PASSWORD: Tr(ub)ador&Co",
                     f"FERNET_KEY={KEY}", f"X-API-Key: {KEY}", f"password:      {PW}", f"Authorization: Bearer {KEY}",
                     f"//registry.npmjs.org/:_authToken=npm_{'a1B2' * 9}", '{"db_password": "Zebra7kolo;RealTail99"}',
                     PEM.replace("KEY-----\nM", "KEY-----\nProc-Type: 4,ENCRYPTED\n\nM", 1)):
            self.assertTrue(hidden(text), text)

    def test_left_alone(self) -> None:
        for text in ("PWD=/home/user/project/app", "src/token-form.tsx:12:import { x } from 'y1'", "MAX_TOKENS=4096",
                     "DB_PASSWORD=change-me", "DB_PASSWORD=", "DB_PASSWORD=${DB_PASSWORD}",
                     "password: str = Field(min_length=8)",
                     "TOKEN_TTL=3600", "postgres://postgres:postgres@127.0.0.1/x", "COMPASS_1=north-west-22",
                     "const token = getToken1()",
                     "process.env.API_KEY", '"nextPageToken": "CAUQAA9xYz12"',
                     '"password_changed_at": "2026-12-31T10:00:00Z"',
                     "TOKEN_ALG=HS256", "ACCESS_TOKEN_LIFETIME=3600", "API_KEY: string;", 'S3_SECRET_KEY: str = ""',
                     "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}", "TOKEN: a word in prose", "API_KEY=$OTHER_KEY ./run.sh",
                     "secret_key=settings.SECRET_KEY_V2,", "apiKey: config.s3AccessKey;",
                     'class="sk-spinner-three-bounce-wrapper"',
                     'API_KEY_ENV="OPENAI_API_KEY"', "SECRET_BACKEND=vault", "password_scheme: pbkdf2_sha256",
                     "TOKEN_FILE=/run/x/token1",
                     "docs say -----BEGIN PRIVATE KEY----- starts a key and then a lot of plain words follow it here",
                     "AUTH_TOKEN_EXPIRE_MINUTES=60", "Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>"):
            self.assertFalse(hidden(text), text)

    def test_whole_value_goes(self) -> None:
        self.assertEqual(M.mask(""" "A_PASSWORD=Xk9f'mP2!q","B=1" """, {}), ' "A_PASSWORD=[MASKED:A_PASSWORD]","B=1" ')
        self.assertEqual(M.mask("A_PASSWORD=Xk9fm\"P2 !q\nB=1", {}), "A_PASSWORD=[MASKED:A_PASSWORD]\nB=1")

    def test_source_code_keeps_ids(self) -> None:
        self.assertFalse(hidden(f"token = '{KEY}'", pairs=False))
        self.assertTrue(hidden(BOT, pairs=False))


class Hooks(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / ".git").mkdir()
        (self.root / "back").mkdir()
        (self.root / "back/.env").write_text(
            f"DEBUG=true\nDB_PASSWORD={PW}\nDB_URL=postgres://u:{KEY}@h/x\nTEST_TOKEN=public-token-1\n")
        (self.root / "back/.env.example").write_text("DEBUG=\nDB_PASSWORD=\nTEST_TOKEN=public-token-1\n")
        self.env = {**os.environ, "CLAUDE_ENV_FILE": str(self.root / "env.sh")}

    def hook(self, event: str, **data: Any) -> dict[str, Any]:
        run = subprocess.run([sys.executable, "-I", str(HOOKS / "guard.py")], env=self.env, text=True,
                             capture_output=True, check=True,
                             input=json.dumps({"hook_event_name": event, "cwd": str(self.root / "back"), **data}))
        return json.loads(run.stdout)["hookSpecificOutput"] if run.stdout.strip() else {}

    def bash(self, command: str) -> tuple[int, str, float]:
        """The way Claude Code runs a command: output to a file, the env file sourced first."""
        self.hook("SessionStart")
        out, start = self.root / "out", time.monotonic()
        with out.open("wb") as fh:
            code = subprocess.run(["bash", "-c", f"source {self.root}/env.sh; eval {shlex.quote(command)} </dev/null"],
                                  stdout=fh, stderr=fh, cwd=self.root).returncode
        return code, out.read_bytes().decode(errors="replace"), time.monotonic() - start

    def test_known_values(self) -> None:
        self.assertEqual(M.known_secrets([str(self.root / "back")], {"PWD": str(self.root), "X_TOKEN": BOT}),
                         {PW: "DB_PASSWORD", KEY: "DB_URL", BOT: "X_TOKEN"})

    def test_failed_command(self) -> None:
        code, out, _ = self.bash("cat back/.env; echo 'x repr=" + PW + "' >&2; exit 7")
        self.assertEqual(code, 7)
        self.assertNotIn(PW, out)
        self.assertIn("DEBUG=true\nDB_PASSWORD=[MASKED:DB_PASSWORD]\n", out)
        self.assertIn("x repr=[MASKED:DB_PASSWORD]", out)

    def test_command_gets_the_real_value(self) -> None:
        code, out, _ = self.bash(f"source back/.env; [ \"$DB_PASSWORD\" = '{PW}' ] && echo same")
        self.assertEqual((code, out), (0, "same\n"))

    def test_output_is_complete(self) -> None:
        for command, want in (("printf abc", "abc"), ("seq 1 100000", "".join(f"{i}\n" for i in range(1, 100001))),
                              ("printf '\\xff\\xfe'", "\ufffd\ufffd"), ("true", ""), ("printf 'a\\n\\n'", "a\n\n")):
            self.assertEqual(self.bash(command)[:2], (0, want))

    def test_shell_features_stay_intact(self) -> None:
        log = self.root / "x.log"
        for command, want in (("trap 'echo bye' EXIT; echo hi", (0, "hi\nbye\n")), ("echo a; exec seq 1 3", (0,
                               "a\n1\n2\n3\n")),
                              ("echo hi; wait; echo done", (0, "hi\ndone\n")), ("echo a; wait -n; echo b", (0,
                                                                                                            "a\nb\n")),
                              (f"exec > {log}; echo hi", (0, "")), ("set -eu; echo x; false; echo y", (1, "x\n")),
                              ("echo x; kill -9 $$", (137, "x\n")), ("bash -c 'echo ${__ENV_GUARD:-unset}'", (0, "unset\n"))):
            code, out, seconds = self.bash(command)
            self.assertEqual((code, out), want, command)
            self.assertLess(seconds, 2, command)
        self.assertEqual(log.read_text(), "hi\n")

    def test_terminated_command_finishes_its_output(self) -> None:
        self.hook("SessionStart")
        command = f"source {self.root}/env.sh; trap 'echo stopped; exit 3' TERM; echo ready; " \
                  "while :; do sleep 0.05; done"
        shell = subprocess.Popen(["bash", "-c", command], stdout=subprocess.PIPE, text=True)
        assert shell.stdout is not None
        self.assertEqual(shell.stdout.readline(), "ready\n")
        shell.terminate()
        self.assertEqual((shell.communicate(timeout=5)[0], shell.returncode), ("stopped\n", 3))

    def test_values_in_pieces(self) -> None:
        for command in ("head -2 k.pem; sleep 0.5; tail -n +3 k.pem",
                        f"printf REMOTE_SECRET=; sleep 0.5; echo {KEY[:9]}''{KEY[9:]}"):
            (self.root / "k.pem").write_text(PEM)
            out = self.bash(command)[1]
            self.assertNotIn("MIIE", out)
            self.assertNotIn(KEY, out)

    def test_mentioned_key_does_not_stop_the_output(self) -> None:
        self.hook("SessionStart")
        shell = subprocess.Popen(["bash", "-c",
                                  f"source {self.root}/env.sh; echo 'a.md:3:-----BEGIN PRIVATE KEY-----'; "
                                   "echo '- step 1'; sleep 3"],
                                 stdout=subprocess.PIPE, text=True)
        assert shell.stdout is not None
        start = time.monotonic()
        self.assertEqual([shell.stdout.readline(), shell.stdout.readline()][1], "- step 1\n")
        self.assertLess(time.monotonic() - start, 2)
        shell.kill()
        shell.communicate()

    def test_other_project(self) -> None:
        other = self.root / "other"
        (other / ".git").mkdir(parents=True)
        (other / "config_local.py").write_text(
            'import os\nPASSWORD: str = "Kolo-vrat-xy"  # dev\'s\nTOKEN = os.environ["A_TOKEN_V2"]\n')
        self.assertNotIn("Kolo-vrat", self.bash("cd other && python3 -c 'print([\"Kolo-vrat-xy\"])'; false")[1])
        self.assertEqual(M.known_secrets([str(other)], {}), {"Kolo-vrat-xy": "PASSWORD"})

    def test_no_slow_input(self) -> None:
        start = time.monotonic()
        for text in ("\n" * 60000, " \n" * 60000, "a-b." * 40000, "A_" * 60000, "a:" * 60000, "x" * 300000,
                     "KEY=" * 50000, "://a:b" * 40000):
            M.mask(text, {})
        self.assertLess(time.monotonic() - start, 8)

    def test_background_job_does_not_hang(self) -> None:
        _, out, seconds = self.bash("(sleep 5; echo late) & echo now")
        self.assertIn("now\n", out)
        self.assertNotIn("env-guard", out)
        self.assertLess(seconds, 3)

    def test_multiline_key(self) -> None:
        (self.root / "k.pem").write_text(PEM)
        self.assertNotIn("MIIE", self.bash("cat k.pem")[1])

    def test_snippet_added_once(self) -> None:
        self.hook("SessionStart")
        self.hook("SessionStart")
        self.assertEqual((self.root / "env.sh").read_text().count("BASH_EXECUTION_STRING:-"), 1)

    def start(self, hooks: Path, file: Path) -> None:
        subprocess.run([sys.executable, "-I", str(hooks / "guard.py")], text=True, capture_output=True, check=True,
                       env={**self.env, "CLAUDE_ENV_FILE": str(file)}, input='{"hook_event_name": "SessionStart"}')

    def source(self, *files: Path) -> str:
        """A command after these env files. Killed as a group: runners that start each other never end by themselves."""
        sources = "; ".join(f"source {f}" for f in files)
        shell = subprocess.Popen(["bash", "-c", f"{sources}; eval 'echo x={PW}; exit 3'"], text=True,
                                 stdout=subprocess.PIPE, start_new_session=True, cwd=self.root)
        try:
            return shell.communicate(timeout=5)[0]
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(shell.pid, signal.SIGKILL)

    def test_plugin_update_in_an_open_session(self) -> None:
        """Snippets of two versions used to start each other's runner forever."""
        old, files = self.root / "old", [self.root / f"sessionstart-hook-{i}.sh" for i in (0, 1)]
        shutil.copytree(HOOKS, old)
        guard = old / "guard.py"
        guard.write_text(guard.read_text().replace("  export -n __ENV_GUARD", "  unset __ENV_GUARD"))  # as before 2.1.1
        for hooks, file in ((old, files[0]), (old, files[1]), (HOOKS, files[1])):
            self.start(hooks, file)
        text = "".join(f.read_text() for f in files)
        self.assertEqual((text.count("BASH_EXECUTION_STRING:-"), str(old) in text), (1, False))
        self.assertEqual(self.source(*files), "x=[MASKED:DB_PASSWORD]\n")

    def test_two_copies_in_one_session(self) -> None:
        """The plugin of the user and a copy in the project: neither removes the other, the output is masked once."""
        copy, files = self.root / "copy", [self.root / f"sessionstart-hook-{i}.sh" for i in (0, 1)]
        shutil.copytree(HOOKS, copy)
        for hooks, file in ((HOOKS, files[0]), (copy, files[1]), (HOOKS, files[0])):
            self.start(hooks, file)
        for file in files:
            self.assertEqual(file.read_text().count("BASH_EXECUTION_STRING:-"), 1)
        self.assertEqual(self.source(*files), "x=[MASKED:DB_PASSWORD]\n")

    def test_read(self) -> None:
        text = (self.root / "back/.env").read_text()
        response = {"type": "text", "file": {"filePath": "x", "content": text, "numLines": 4}}
        out = self.hook("PostToolUse", tool_name="Read", tool_input={"file_path": "back/.env"},
                        tool_response=response)["updatedToolOutput"]
        self.assertNotIn(PW, out["file"]["content"])
        self.assertIn("DEBUG=true", out["file"]["content"])
        self.assertEqual(out["file"]["numLines"], 4)
        self.assertEqual(self.hook("PostToolUse", tool_name="Read", tool_input={"file_path": "a.py"},
                                   tool_response={"x": "y"}), {})

    def test_writing_a_mask_is_denied(self) -> None:
        text = "DB_PASSWORD=" + M.mask(PW, {PW: "DB_PASSWORD"})
        for tool, tool_input, denied in (
                ("Write", {"file_path": ".env", "content": text}, True), ("Edit", {"old_string": "a",
                                                                                   "new_string": text}, True),
                ("Bash", {"command": f"echo '{text}' > back/.env"}, True), ("mcp__x__write", {"path": "back/.env",
                                                                                              "body": text}, True),
                                                                                              ("mcp__x__comment",
                                                                                               {"body": text}, False),
                ("Write", {"file_path": "report.md", "content": text}, False), ("Edit", {"old_string": text,
                                                                                         "new_string": text}, False),
                ("Bash", {"command": f"git commit -m '{text}'"}, False)):
            self.assertEqual(bool(self.hook("PreToolUse", tool_name=tool, tool_input=tool_input)), denied, (tool,
                                                                                                            tool_input))

    def agy(self, event: str, name: str = "", **data: Any) -> dict[str, Any]:
        args = data.pop("args", {})
        run = subprocess.run([sys.executable, "-I", str(HOOKS / "agy.py")], env=self.env, text=True,
                             capture_output=True, check=True,
                             input=json.dumps({"hookEventName": event, "cwd": str(self.root / "back"),
                                               "toolCall": {"name": name, "args": args}, **data}))
        return json.loads(run.stdout) if run.stdout.strip() else {}

    def test_agy_masks_results(self) -> None:
        env = (self.root / "back/.env").read_text().replace("\n", "\r\n")
        for name, args in (("run_command", {"CommandLine": "cat .env; exit 3"}), ("read_file", {"Path": ".env"}),
                           ("manage_task", {"TaskId": "1"})):
            out = self.agy("PostToolUse", name, args=args, result=f"Command exited with code 3.\n\n{env}{PEM}")
            self.assertNotIn(PW, out["overwriteResult"])
            self.assertNotIn("MIIE", out["overwriteResult"])
            self.assertIn("DEBUG=true", out["overwriteResult"])
        self.assertIn("MASKED", self.agy("PostToolUse", "x", result="", error=f"bad {PW}")["overwriteResult"])
        self.assertEqual(self.agy("PostToolUse", "run_command", args={"CommandLine": "ls"}, result="a.py"), {})

    def test_agy_denies_only_writing_a_mask(self) -> None:
        text = "DB_PASSWORD=" + M.mask(PW, {PW: "DB_PASSWORD"})
        for name, args, denied in (
                ("write_file", {"Path": ".env", "Content": text}, True),
                ("edit_file", {"Path": ".env", "Target": "DEBUG=true", "Replacement": text}, True),
                ("run_command", {"CommandLine": f"echo '{text}' > .env"}, True),
                ("write_file", {"Path": "report.md", "Content": text}, False),
                ("edit_file", {"Path": ".env", "Target": "DEBUG=true", "Replacement": "DEBUG=false"}, False),
                ("read_file", {"Path": ".env"}, False),
                ("run_command", {"CommandLine": "docker compose --env-file .env up -d"}, False)):
            self.assertEqual(self.agy("PreToolUse", name, args=args).get("decision") == "deny", denied, (name, args))

    def test_agy_withholds_on_failure(self) -> None:
        self.assertIn("withheld", self.agy("PostToolUse", "x", args=["not", "a", "dict"], result=PW)["overwriteResult"])
        self.assertEqual(self.agy("PreToolUse", "x", args=["not", "a", "dict"])["decision"], "deny")

    def test_agy_is_told_about_masks(self) -> None:
        self.assertIn("[MASKED:", json.dumps(self.agy("SessionStart")["injectSteps"]))

    def test_former_false_alarms_pass(self) -> None:
        for command in ("grep -rn x . --exclude='.env'", "docker compose --env-file backend/.env up -d",
                        "git commit -m 'document .env'",
                        "cat deploy.sh", "ls -la .env", "grep -o 'process\\.env\\.[A-Z]*' src",
                        "jq .env settings.json"):
            self.assertEqual(self.hook("PreToolUse", tool_name="Bash", tool_input={"command": command}), {})


if __name__ == "__main__":
    unittest.main()
