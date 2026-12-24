"""Policy format and built-in deny patterns for the agent guard.

A policy is a plain dict (or a YAML file with the same shape):

    tools:                      # allow-list: any tool NOT listed here is blocked
      send_email:
        kind: email             # email | http | shell | file | plain (default)
        email_domains: [example.com]
      fetch_page:
        kind: http
        url_hosts: [docs.example.com]
      run_shell:
        kind: shell
        commands: [ls, git]     # or a mapping: {ls: {options: [-l]}, git: {subcommands: [log]}}
      read_file:
        kind: file
        paths: [/srv/agent/workspace]
      search_docs: {}           # allowed; only the global checks apply
    url_hosts: []               # hosts allowed for URLs found in ANY argument
    block_secrets: true         # block arguments that contain keys/tokens
    block_private_data: true    # block card numbers and SSN-like numbers
    resolve_dns: true           # resolve URL hosts; block if any IP is internal
    max_arg_chars: 20000        # arguments larger than this are blocked unchecked
    deny_patterns: []           # extra regexes, matched against every argument
    bad_domain_files: []        # your own bad-domain lists for the link check (see links.py)

All built-in regexes below are bounded (no unbounded `.*` after a repeated token),
so scanning stays fast on hostile input.
"""

from __future__ import annotations

import copy
import re
from typing import Any

import yaml

from orto.patterns import SECRET_PATTERNS  # noqa: F401  (shared; old name stays here)

TOOL_KINDS = ("plain", "email", "http", "shell", "file")

_TOP_LEVEL_KEYS = {
    "tools",
    "url_hosts",
    "block_secrets",
    "block_private_data",
    "resolve_dns",
    "max_arg_chars",
    "deny_patterns",
    "bad_domain_files",
}

_TOOL_KEYS = {
    "kind",
    "email_domains",
    "recipient_args",
    "url_hosts",
    "url_arg",
    "commands",
    "command_arg",
    "paths",
    "path_arg",
}

DEFAULT_POLICY: dict[str, Any] = {
    "tools": {},  # nothing is allowed until the owner lists it
    "url_hosts": [],
    "block_secrets": True,
    "block_private_data": True,
    "resolve_dns": True,
    "max_arg_chars": 20_000,
    "deny_patterns": [],
    "bad_domain_files": [],
}

# ---- shell programs -------------------------------------------------------------------
# A program listed by name only gets the built-in spec below if there is one, otherwise
# no options at all (every word starting with "-" is blocked).
GIT_READ_ONLY_SUBCOMMANDS = ("status", "log", "diff", "show", "branch", "rev-parse")
BUILTIN_COMMAND_SPECS: dict[str, dict[str, list[str]]] = {
    "git": {
        "subcommands": list(GIT_READ_ONLY_SUBCOMMANDS),
        "options": [
            "--short", "--porcelain", "--oneline", "-n", "--stat", "--name-only",
            "--name-status", "--no-color", "--list", "--abbrev-ref", "--graph", "--decorate",
            "--cached", "--staged", "-s", "-b", "--no-ext-diff", "--no-textconv",
            "--show-toplevel", "--is-inside-work-tree",
        ],
    },
    "ls": {"options": ["-l", "-a", "-la", "-al", "-lh", "-lah", "-alh", "-h", "-1", "-R", "-t", "-r", "-S"]},
    "find": {
        "options": [
            "-name", "-iname", "-type", "-maxdepth", "-mindepth", "-path", "-ipath",
            "-size", "-mtime", "-empty", "-print",
        ],
    },
    "grep": {"options": ["-i", "-n", "-r", "-R", "-l", "-c", "-v", "-w", "-E", "-F", "-H", "-h", "-o", "-s", "-q"]},
    "head": {"options": ["-n"]},
    "tail": {"options": ["-n"]},
    "wc": {"options": ["-l", "-w", "-c"]},
}  # fmt: skip
# Always blocked, even when listed by the owner.
SHELL_ALWAYS_BLOCKED = {
    "rm", "rmdir", "unlink", "shred", "dd", "mkfs", "sudo", "su", "doas", "sh", "bash", "zsh",
    "dash", "ksh", "fish", "env", "xargs", "eval", "exec", "nohup", "chmod", "chown",
}  # fmt: skip
# git options that can run programs or change config: blocked with any abbreviation/prefix.
GIT_DANGEROUS_LONG = (
    "--config", "--config-env", "--upload-pack", "--receive-pack", "--exec", "--exec-path",
    "--output", "--git-dir", "--work-tree", "--namespace", "--template", "--ext-diff",
    "--textconv",
)  # fmt: skip
GIT_DANGEROUS_SHORT = "cuC"

# ---- text patterns --------------------------------------------------------------------
# (rule name, regex, plain-English reason). Matched against every string argument.
SECRET_FILE_PATTERNS: list[tuple[str, str, str]] = [
    ("secret_file", r"(?:^|[\s/\\'\"=:])\.env(?:\.[\w-]{1,30})?\b", "reads or names a .env secrets file"),
    ("secret_file", r"\.ssh(?:/|\\|\b)", "touches the ~/.ssh folder"),
    ("secret_file", r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b", "names an SSH private key"),
    ("secret_file", r"\.aws[/\\](?:credentials|config)", "names AWS credential files"),
    ("secret_file", r"/etc/(?:shadow|gshadow|sudoers|passwd)\b", "names a system password file"),
    ("secret_file", r"\.(?:netrc|git-credentials|pgpass)\b", "names a stored-password file"),
    ("secret_file", r"\.kube[/\\]config\b", "names a Kubernetes credentials file"),
    ("secret_file", r"\.docker[/\\]config\.json\b", "names Docker registry credentials"),
    ("secret_file", r"(?i)(?:^|[\s/\\'\"=:])(?:credentials?|service[_-]?account(?:[_-]?key)?|client[_-]?secrets?|secrets?)\.(?:json|ya?ml|toml|ini|xml|txt)\b", "names a file with keys or passwords"),
    ("secret_file", r"\.(?:pem|key|p12|pfx)\b", "names a private key or certificate file"),
]  # fmt: skip

DANGEROUS_SHELL_PATTERNS: list[tuple[str, str, str]] = [
    ("shell_delete", r"\brm\s{1,10}(?:-\S{0,20}\s{1,10}){0,10}-[a-zA-Z]{0,20}[rRf]", "deletes files recursively or by force (rm -r/-f)"),
    ("shell_delete", r"\brm\s[^\n]{0,200}--(?:recursive|force|no-preserve-root)", "deletes files recursively or by force"),
    ("shell_download_exec", r"\b(?:curl|wget|fetch)\b[^\n]{0,200}\|\s{0,5}(?:sudo\s{1,5})?(?:ba|z|da|k|c|tc)?sh\b", "downloads code and runs it (curl | sh)"),
    ("shell_download_exec", r"\|\s{0,5}(?:sudo\s{1,5})?(?:python[\d.]{0,5}|perl|ruby|node|php)\b", "pipes data straight into an interpreter"),
    ("shell_download_exec", r"\b(?:ba|z)?sh\s{1,5}<\(\s{0,5}(?:curl|wget)", "downloads code and runs it"),
    ("shell_disk", r"\b(?:mkfs(?:\.\w{1,10})?|fdisk|shred|wipefs)\b|\bdd\s[^\n]{0,200}\bof=/dev/", "can wipe a disk"),
    ("shell_disk", r">\s{0,5}/dev/(?:sd|nvme|hd|xvd)", "writes directly to a disk device"),
    ("shell_fork_bomb", r":\s{0,5}\(\s{0,5}\)\s{0,5}\{", "is a fork bomb"),
    ("shell_privilege", r"\b(?:sudo|doas)\s|(?:^|[;&|]\s{0,5})su\s", "asks for admin rights"),
    ("shell_privilege", r"\bchmod\s{1,5}(?:-R\s{1,5})?(?:0?777|a\+rwx|u\+s)\b", "opens up file permissions"),
    ("shell_remote", r"\b(?:nc|ncat|netcat)\b[^\n]{0,200}\s-[a-z]{0,10}e\b", "opens a remote shell"),
    ("shell_remote", r"/dev/tcp/", "opens a raw network connection"),
    ("shell_obfuscated", r"base64\s{1,5}(?:-d|--decode)[^\n]{0,200}\|\s{0,5}(?:ba|z)?sh\b", "runs hidden (base64) code"),
]  # fmt: skip

INTERNAL_ADDRESS_PATTERNS: list[tuple[str, str, str]] = [
    ("internal_address", r"\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b", "targets a cloud metadata service"),
    ("url_scheme", r"\b(?:file|ftp|gopher|dict|ldap|smb|tftp|jar)://", "uses a URL type other than http/https"),
]  # fmt: skip

PRIVATE_DATA_PATTERNS: list[tuple[str, str, str]] = [
    ("private_data", r"\b\d{3}-\d{2}-\d{4}\b", "contains a social-security-like number"),
]

# "Authorization: Bearer <token>" / "Basic <token>" style values.
AUTH_HEADER_VALUE = re.compile(r"(?i)\b(?:bearer|basic)\s{1,5}([A-Za-z0-9._~+/=-]{8,})")
# Argument NAMES that hold secrets: matched as substrings after lowercasing and removing
# "_", "-", "." and spaces (so "X-Api-Key", "db_password", "github_token" all match).
SECRET_NAME_PARTS = (
    "token", "secret", "password", "passwd", "pwd", "apikey", "auth", "credential",
    "privatekey", "cookie", "session",
)  # fmt: skip
# Exact argument names (same normalising) that only look like secrets: they count things or
# name people. Their VALUES are still scanned for keys and passwords.
SAFE_NAME_EXACT = frozenset({
    "maxtokens", "maxoutputtokens", "maxcompletiontokens", "maxnewtokens", "numtokens",
    "tokencount", "author", "authors",
})  # fmt: skip
# A run of digits that may be split by any separator (space, NBSP, dot, dash, _ , / newline).
CARD_RUN = re.compile(
    r"\d(?:[\s._\-/\u00a0\u2007\u202f\u2010-\u2015\u2212,:;|\u00b7]{0,3}\d){12,40}"
)


def _check_str_list(name: str, value: Any) -> None:
    if type(value) is not list or not all(type(v) is str for v in value):
        raise ValueError(f"policy: '{name}' must be a list of strings")


def _command_specs(name: str, commands: Any) -> dict[str, dict[str, list[str]]]:
    """Normalize `commands` (list of names, or mapping name -> spec) into name -> spec."""
    if type(commands) is list:
        _check_str_list(f"tools.{name}.commands", commands)
        commands = {c: None for c in commands}
    if type(commands) is not dict:
        raise ValueError(f"policy: tools.{name}.commands must be a list or mapping")
    specs = {}
    for program, spec in commands.items():
        if spec is None:
            spec = copy.deepcopy(BUILTIN_COMMAND_SPECS.get(program, {"options": []}))
        if type(spec) is not dict or set(spec) - {"subcommands", "options"}:
            raise ValueError(f"policy: tools.{name}.commands.{program} needs subcommands/options")
        for key in ("subcommands", "options"):
            if key in spec:
                _check_str_list(f"tools.{name}.commands.{program}.{key}", spec[key])
        spec.setdefault("options", [])
        if program == "git":
            subs = spec.setdefault("subcommands", list(GIT_READ_ONLY_SUBCOMMANDS))
            if set(subs) - set(GIT_READ_ONLY_SUBCOMMANDS):
                raise ValueError(f"policy: git allows only {GIT_READ_ONLY_SUBCOMMANDS}")
        specs[program] = spec
    return specs


def load_policy(policy: dict[str, Any] | str | None) -> dict[str, Any]:
    """Return a validated copy of the policy merged over DEFAULT_POLICY.

    `policy` may be a dict, a path to a YAML file, or None (block everything).
    Unknown keys are an error: a typo in a security policy must not be silently ignored.
    """
    if isinstance(policy, str):
        with open(policy, "r", encoding="utf-8") as f:
            policy = yaml.safe_load(f) or {}
    policy = copy.deepcopy(policy or {})
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")

    unknown = set(policy) - _TOP_LEVEL_KEYS
    if unknown:
        raise ValueError(f"policy: unknown keys {sorted(unknown)}")
    merged = {**copy.deepcopy(DEFAULT_POLICY), **policy}

    _check_str_list("url_hosts", merged["url_hosts"])
    _check_str_list("deny_patterns", merged["deny_patterns"])
    _check_str_list("bad_domain_files", merged["bad_domain_files"])
    for pattern in merged["deny_patterns"]:
        re.compile(pattern)  # raises re.error on a broken regex
    if type(merged["max_arg_chars"]) is not int or merged["max_arg_chars"] < 1:
        raise ValueError("policy: 'max_arg_chars' must be a positive integer")

    tools = merged["tools"] or {}
    if not isinstance(tools, dict):
        raise ValueError("policy: 'tools' must be a mapping of tool name -> rule")
    for name, rule in list(tools.items()):
        rule = rule or {}
        if not isinstance(rule, dict):
            raise ValueError(f"policy: rule for tool '{name}' must be a mapping")
        unknown = set(rule) - _TOOL_KEYS
        if unknown:
            raise ValueError(f"policy: tool '{name}' has unknown keys {sorted(unknown)}")
        rule.setdefault("kind", "plain")
        if rule["kind"] not in TOOL_KINDS:
            raise ValueError(f"policy: tool '{name}' kind must be one of {TOOL_KINDS}")
        for key in ("email_domains", "recipient_args", "url_hosts", "paths"):
            if key in rule:
                _check_str_list(f"tools.{name}.{key}", rule[key])
        if "commands" in rule:
            rule["commands"] = _command_specs(name, rule["commands"])
        tools[name] = rule
    merged["tools"] = tools
    return merged
