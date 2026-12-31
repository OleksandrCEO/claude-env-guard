#!/usr/bin/env python3
"""Secret masking shared by the hooks: which values are secret, and how text is masked.

Two sources of truth:
  - known values: secrets read from the project's own config files and the process environment. Masked wherever
    they show up (a pytest dump, `docker inspect`, a copy in another file), whatever command printed them;
  - shapes: token formats, private keys, passwords in URLs, `SECRET_NAME=value`. The only thing that works for
    secrets this machine does not have, e.g. a server's .env read over ssh.
"""
import math
import os
import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

MARKER: re.Pattern[str] = re.compile(r"\[MASKED:[\w.\-]+\]")

SECRET_FILE: re.Pattern[str] = re.compile(
    r"(?:\.env(?:\.[\w.\-]+)?|[\w.\-]+\.env|\.dev\.vars(?:\.[\w\-]+)?|\.secrets"
    r"|(?:config|settings)_local\.py|local_settings\.py)")
TEMPLATE_FILE: re.Pattern[str] = re.compile(r"(?i)example|sample|template|\bdist$")
_SKIP_DIRS: frozenset[str] = frozenset({
    "node_modules", "target", "dist", "build", "venv", "__pycache__", "vendor", "site-packages"})
_MAX_DEPTH: int = 4
_MAX_DIRS: int = 3000
_MAX_FILE: int = 256 * 1024

# Names are compared as UPPER_SNAKE: dbPassword, X-API-Key and api_key all come out alike.
_SECRET_NAME: re.Pattern[str] = re.compile(
    r"(?:^|[_.])(?:PASS|PASSWORD|PASSWD|PASSPHRASE|PWD|SECRET|TOKEN|API_?KEY|(?:PRIVATE|ACCESS|SECRET|ENCRYPTION"
    r"|SIGNING|MASTER)_?KEY|CREDENTIALS?|PEPPER|SALT|API_HASH)(?:$|[_.\d])"
    r"|(?:PASSWORD|PASSWD|SECRET|TOKEN|APIKEY|(?<!COM)(?<!BY)(?<!TRES)PASS)$")
_NOT_SECRET_NAME: re.Pattern[str] = re.compile(
    r"^(?:OLD)?PWD$|(?:NEXT|PAGE|SYNC|CONTINUATION)_TOKEN$|(?:^|[_.])(?:"
    r"ID|UUID|URL|URI|PATH|FILE|DIR|NAME|USER|LOGIN|HOST|EMAIL|TTL|EXPIRES?|EXPIRY|EXPIRES?_\w+|AT|DATE|TIME|TIMESTAMP"
    r"|LIFETIME|TIMEOUT|INTERVAL|RETRIES|ATTEMPTS|MINUTES|DAYS|HOURS|SECONDS|LENGTH|LEN|SIZE|MAX\w*|MIN\w*|LIMIT|COUNT"
    r"|ROUNDS|TYPE|KIND|CLASS|ALG|ALGO|ALGORITHM"
    r"|SCHEME|HASHER|SCOPES?|ISSUER|HEADER|PREFIX|SUFFIX|FIELDS?|PARAM|ENV|SOURCE|PROVIDER|BACKEND|STORE|SERVICE"
    r"|SERVER|ENDPOINT|ARN|REF|VERSION|FORMAT|ENCODING|ENCRYPTION|ERROR|STATUS|CODE|MODE|POLICY|REGEX|PATTERN|ENABLED"
    r"|REQUIRED|THROUGH|VERIFIER|SHA256|PUBLIC\w*|PUBLISHABLE_KEY|SITE_KEY)$")
_CAMEL: re.Pattern[str] = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_TOKENS: re.Pattern[str] = re.compile(
    r"\b(?:(?P<sk>sk-[A-Za-z0-9_\-]{20,})|sk_live_\w{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}"
    r"|glpat-[\w\-]{20,}|npm_[A-Za-z0-9]{36}|xox[abprs]-[\w\-]{10,}|AIza[\w\-]{35}|GOCSPX-[\w\-]{20,}"
    r"|\d{8,10}:AA[\w\-]{33}|eyJ[\w\-]{10,}\.eyJ[\w\-]{10,}\.[\w\-]{10,}|AGE-SECRET-KEY-1[0-9A-Z]{50,})")
_AUTH: re.Pattern[str] = re.compile(r"(?i)(\b(?:Bearer|Basic)[ \t]+)([\w\-.~+/=]{16,})")
_PEM: re.Pattern[str] = re.compile(
    r"(-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----)"
    r"((?:\s*[\w\-]{1,40}: [^\n]{0,200}\n)*(?:\\n|\\r|[A-Za-z0-9+/=\s]){40,})")
_URL: re.Pattern[str] = re.compile(
    r"(\b[a-z][a-z0-9+.\-]{0,20}://([^\s:/@\"'`]{0,200}):)([^\s@/\"'`]{4,200})(?=@[\w.\-\[])")

# A line of a .env, also as printed by grep (`path:12:`), diff (`-`, `+`), `export -p`, `docker inspect`; the YAML of
# `docker compose config` too. A value without quotes lasts to the end of the line: it may have spaces and quotes.
# The format is certain, so a weak password counts too.
_ENV_LINE: re.Pattern[str] = re.compile(
    r"(?m)^(?P<head>(?:[^\s=:\"']{1,300}[:\-](?:\d{1,7}[:\-])?)??[ \t]*[+\-<>]?[ \t]*(?:export[ \t]+|declare -x[ \t]+)?"
    r"(?P<open>[\"']?)(?P<name>[A-Z][A-Z0-9_]{1,80})(?:=|[ \t]?=[ \t]?(?=[\"'])|(?<=[A-Z0-9]):[ \t]+))"
    r"(?:(?P<q>[\"'])(?P<quoted>[^\n]*?)(?<!\\)(?P=q)|(?P<bare>\S[^\n]*))")
# The same anywhere in a line, in any case and notation: a guess, so the value has to look random.
_PAIR: re.Pattern[str] = re.compile(
    r"(?P<head>(?<![\w.])(?<!\w-)(?P<name>_?[A-Za-z][\w.\-]{1,80})[\"']?[ \t]{0,20}[=:][ \t]{0,20})"
    r"(?:(?P<q>[\"'])(?P<quoted>[^\"'\n]{8,400})(?P=q)|(?P<bare>[^\s\"'`,;<>(){}\[\]\\|]{8,})(?P<tail>[(\[{]?))")

_PLACEHOLDER: re.Pattern[str] = re.compile(
    r"(?i)change|your|example|placeholder|xxx|\.\.\.|\*\*\*|[^\x20-\x7e]"
    r"|^(?:true|false|none|null|password|passwd|pass|secret|token|postgres|root|admin|user|guest|test)$"
    r"|^\$\w+$|^\$\{[^}]*\}$|^\$\(|^\$\{\{|^<.*>$|^%?[{(]")
_FILE_NAME: re.Pattern[str] = re.compile(
    r"[\w.\-/]+\.(?:json|pem|key|crt|txt|ya?ml|toml|env|py|[jt]sx?|rs|go|md|sh)(?::|$)")
_IDENTIFIER: re.Pattern[str] = re.compile(
    r"[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*)+$|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|\d{1,7}:|@|arn:|!+[A-Za-z(]|\w+\?\."
    r"|\d{4}-\d\d-\d\d|v?\d+\.\d+\.\d+"
    r"|[\w.\-]+\.[a-z]{2,}/[\w./\-]+:|~?/[\w.\-]+/|\.\.?/")


def is_secret_file(name: str) -> bool:
    return bool(SECRET_FILE.fullmatch(name)) and not TEMPLATE_FILE.search(name)


def _snake(name: str) -> str:
    return _CAMEL.sub("_", name).replace("-", "_").upper()


def is_secret_name(name: str) -> bool:
    snake = _snake(name)
    return bool(_SECRET_NAME.search(snake)) and not _NOT_SECRET_NAME.search(snake)


def _entropy(value: str) -> float:
    return -sum(n / len(value) * math.log2(n / len(value)) for n in Counter(value).values())


def _classes(value: str) -> int:
    return sum(bool(re.search(c, value)) for c in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))


def looks_random(value: str) -> bool:
    """A generated key or a real password rather than a word, a path, an identifier or a placeholder."""
    if len(value) < 8 or " " in value or "://" in value or _PLACEHOLDER.search(value) or _is_code(value):
        return False
    mixed = re.search(r"\d", value) and re.search(r"[A-Za-z]", value) or _classes(value) >= 3
    return bool(mixed) and _entropy(value) >= 2.75


def _is_code(value: str) -> bool:
    return bool(_IDENTIFIER.match(value) or _FILE_NAME.match(value))


def _is_env_secret(name: str, value: str) -> bool:
    """For NAME=value in a config file, where the name alone is enough unless the value is clearly harmless."""
    if len(value) < 4 or "://" in value or _PLACEHOLDER.search(value) or MARKER.search(value) or _is_code(value):
        return False
    if is_secret_name(name):
        return True
    snake = _snake(name)
    return snake.endswith("_KEY") and not _NOT_SECRET_NAME.search(snake) and looks_random(value)


def _url_password(m: "re.Match[str]") -> bool:
    return m[3] != m[2] and not _PLACEHOLDER.search(m[3]) and not MARKER.match(m[3])


_SETTING: re.Pattern[str] = re.compile(
    r"""(?:^\s*(?:export\s+)?|[{,]\s*)["']?([A-Za-z_][\w.\-]*)["']?\s*(?::\s*[\w\[\], ]+)?[=:]\s*"""
    r"""(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^"'\s#][^#]*?)?(?=\s*(?:\s#.*)?$))""")


def _settings(text: str, literals_only: bool) -> Iterator[tuple[str, str]]:
    """NAME=value, NAME: "value", "name": "value" lines. literals_only: Python, where a bare value is code."""
    for line in text.splitlines():
        for m in _SETTING.finditer(line):
            value = m[2] if m[2] is not None else m[3] if m[3] is not None else "" if literals_only else m[4]
            if value:
                yield m[1], value.strip()


def _secrets_of(name: str, value: str) -> Iterator[tuple[str, str]]:
    """The parts of one setting to look for everywhere; a plain short word would mask half of the output."""
    for m in _URL.finditer(value):
        if _url_password(m) and len(m[3]) >= 8 and _classes(m[3]) > 1:
            yield m[3], name
    if len(value) >= 8 and _is_env_secret(name, value) and (_classes(value) > 1 or len(value) >= 16):
        yield value, name


def _config_files(root: str) -> Iterator[str]:
    for count, (folder, subdirs, names) in enumerate(os.walk(root)):
        if count > _MAX_DIRS:  # ponytail: bounded walk; configs beyond it are still covered by the shape rules
            return
        depth = 0 if folder == root else os.path.relpath(folder, root).count(os.sep) + 1
        subdirs[:] = [] if depth >= _MAX_DEPTH else [
            d for d in subdirs if d not in _SKIP_DIRS and not d.startswith(".")]
        yield from (os.path.join(folder, n) for n in names if SECRET_FILE.fullmatch(n))


def project_root(folder: str) -> str:
    start = path = os.path.realpath(folder)
    while not os.path.exists(os.path.join(path, ".git")):
        parent = os.path.dirname(path)
        if parent == path:
            return start
        path = parent
    return path


def known_secrets(folders: Iterable[str], environ: Mapping[str, str]) -> dict[str, str]:
    """{secret value: its name} for the projects of these folders. A value that .env.example also has is no secret."""
    found: dict[str, str] = {}
    public: set[str] = set()
    for root in {project_root(folder) for folder in folders} - {"/", os.path.realpath(os.path.expanduser("~"))}:
        for path in _config_files(root):
            try:
                if os.path.getsize(path) > _MAX_FILE:
                    continue
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    settings = _settings(fh.read(), literals_only=path.endswith(".py"))
                    secrets = [s for name, value in settings for s in _secrets_of(name, value)]
            except OSError:
                continue
            if TEMPLATE_FILE.search(os.path.basename(path)):
                public.update(value for value, _ in secrets)
            else:
                found.update(secrets)
    for name, value in environ.items():
        found.update(_secrets_of(name, value))
    return {value: name for value, name in found.items() if value not in public}


def _mask_env_line(m: "re.Match[str]") -> str:
    value = m["quoted"] if m["q"] else m["bare"].rstrip()
    rest = "" if m["q"] else m["bare"][len(value):]
    if not m["q"] and m["open"] and (end := re.search(rf"{m['open']}(?=\s*(?:[,\])}}]|$))", value)):
        value, rest = value[:end.start()], value[end.start():] + rest  # "NAME=value", of `docker inspect`
    if ": " in m["head"][-2:] and ("_" not in m["name"] or " = " in value or value[-1:] in ";,"):
        return m[0]  # prose or code, not YAML
    if not value or _PLACEHOLDER.search(value.split(" ")[0]) or not _is_env_secret(m["name"], value):
        return m[0]
    return f"{m['head']}{m['q'] or ''}[MASKED:{m['name']}]{m['q'] or ''}{rest}"


def _mask_pair(m: "re.Match[str]") -> str:
    value = m["quoted"] if m["q"] else m["bare"]
    if not m["q"] and (m["tail"] or not re.search(r"\d", value)):  # code: `token=getToken(`, `hasToken: Boolean`
        return m[0]
    if not is_secret_name(m["name"]) or _FILE_NAME.fullmatch(m["name"]) or not looks_random(value):
        return m[0]  # a file name before ":" is `grep -n`: token-form.tsx:12:import
    return f"{m['head']}{m['q'] or ''}[MASKED:{m['name'].lstrip('_')}]{m['q'] or ''}"


def _mask_pem(m: "re.Match[str]") -> str:
    return m[1] + "\n[MASKED:private_key]\n" if re.search(r"[A-Za-z0-9+/=]{40}", m[2]) else m[0]


def mask(text: str, known: Mapping[str, str], env: bool = True, pairs: bool = True) -> str:
    """env, pairs: the NAME=value rules. Off for source code, where they would mostly find identifiers."""
    for value in sorted(known, key=len, reverse=True):
        text = text.replace(value, f"[MASKED:{known[value]}]")
    text = _PEM.sub(_mask_pem, text)
    text = _TOKENS.sub(
        lambda m: m[0] if "EXAMPLE" in m[0] or m["sk"] and not looks_random(m["sk"]) else "[MASKED:token]", text)
    text = _AUTH.sub(lambda m: m[1] + "[MASKED:authorization]" if looks_random(m[2]) else m[0], text)
    text = _URL.sub(lambda m: m[1] + "[MASKED:url_password]" if _url_password(m) else m[0], text)
    if env:
        text = _ENV_LINE.sub(_mask_env_line, text)
    return _PAIR.sub(_mask_pair, text) if pairs else text


def mask_all(value: Any, known: Mapping[str, str], env: bool = True, pairs: bool = True) -> Any:
    """mask() over every string of a JSON value; the shape stays the same, images are left alone."""
    if isinstance(value, str):
        return mask(value, known, env, pairs)
    if isinstance(value, dict) and value.get("type") != "image":
        return {k: mask_all(v, known, env, pairs) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_all(v, known, env, pairs) for v in value]
    return value
