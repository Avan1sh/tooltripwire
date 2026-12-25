"""Load the YAML policy and check tool calls against it."""

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from tooltripwire.scan import strings

WINDOWS = os.name == "nt"


class PolicyError(Exception):
    """The policy file is not usable. The proxy must not start."""


@dataclass(frozen=True)
class Constraint:
    """What one argument must look like. Every check that is set must pass."""

    argument: str
    within: tuple[Path, ...] | None = None
    hosts: tuple[str, ...] | None = None
    matches: re.Pattern[str] | None = None
    forbids: re.Pattern[str] | None = None
    optional: bool = False


@dataclass(frozen=True)
class Rule:
    tools: tuple[str, ...]
    deny: bool
    constraints: tuple[Constraint, ...]


@dataclass(frozen=True)
class FlowRules:
    """Which tools read private data, bring in untrusted text, or send data out."""

    private: tuple[str, ...] = ()
    untrusted: tuple[str, ...] = ()
    sinks: tuple[str, ...] = ()
    window_minutes: float = 60
    action: str = "block"


@dataclass(frozen=True)
class Policy:
    first_use: str = "review"
    secrets: str = "redact"
    injection: str = "flag"
    default: str = "allow"
    deny_paths: tuple[str, ...] = ()
    rules: tuple[Rule, ...] = ()
    flows: FlowRules = FlowRules()

    def check(self, tool: str, arguments: dict[str, Any]) -> str | None:
        """The reason to block this call, or None to let it through.

        Every rule that names the tool has to pass, so the order of rules never
        matters and adding a rule can only make the policy stricter.
        """
        if reason := self.check_paths(arguments):
            return reason
        rules = [rule for rule in self.rules if matches_any(tool, rule.tools)]
        if not rules and self.default == "deny":
            return f"no policy rule allows the tool {tool}"
        for rule in rules:
            if rule.deny:
                return f"the policy denies the tool {tool}"
            for constraint in rule.constraints:
                if reason := _violation(constraint, arguments):
                    return reason
        return None

    def check_paths(self, value: Any) -> str | None:
        """Look for a denied path in any string, whatever its argument is called."""
        if not self.deny_paths:
            return None
        for text in strings(value, keys=False):
            try:
                paths = _as_paths(text)
            except PolicyError as error:
                return str(error)
            for path in paths:
                if any(_path_matches(path, pattern) for pattern in self.deny_paths):
                    return f"the path {text!r} is on the deny list"
        return None


def matches_any(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatchcase(name, pattern) for pattern in patterns)


# Checking arguments


def _violation(constraint: Constraint, arguments: dict[str, Any]) -> str | None:
    name = constraint.argument
    values = list(_select(arguments, name.split(".")))
    if not values:
        return None if constraint.optional else f"the argument {name} is missing"
    for value in values:
        if not isinstance(value, str):
            return f"the argument {name} is not text"
        if constraint.within is not None and not _is_within(value, constraint.within):
            return f"{name} {value!r} is outside the allowed folders"
        if constraint.hosts is not None and not _is_allowed_url(value, constraint.hosts):
            return f"{name} {value!r} is not on an allowed host"
        if constraint.matches is not None and not constraint.matches.fullmatch(value):
            return f"{name} {value!r} does not match the allowed pattern"
        if constraint.forbids is not None and constraint.forbids.search(value):
            return f"{name} {value!r} contains a forbidden pattern"
    return None


def _select(value: Any, keys: list[str]) -> Iterator[Any]:
    """Values at a dotted name. Lists are searched, so `edits.path` covers every edit."""
    if isinstance(value, list):
        for item in value:
            yield from _select(item, keys)
    elif not keys:
        yield value
    elif isinstance(value, dict) and keys[0] in value:
        yield from _select(value[keys[0]], keys[1:])


def _is_within(value: str, folders: tuple[Path, ...]) -> bool:
    if "\0" in value:
        return False
    try:
        path = Path(value).expanduser()
        # A relative path depends on the server's own idea of its base folder.
        return path.is_absolute() and any(path.resolve().is_relative_to(f) for f in folders)
    except (OSError, RuntimeError, ValueError):
        return False


def _is_allowed_url(value: str, hosts: tuple[str, ...]) -> bool:
    # URL parsers disagree about backslashes, spaces and user names, which is
    # how `https://good.example\@evil.example` gets past an allow list.
    if re.search(r"[\s\\\x00-\x1f\x7f]", value):
        return False
    try:
        url = urlsplit(value)
        host = (url.hostname or "").rstrip(".")
    except ValueError:
        return False
    if url.scheme not in ("http", "https") or not host or "@" in url.netloc:
        return False
    return any(
        host.endswith(allowed[1:]) if allowed.startswith("*.") else host == allowed
        for allowed in hosts
    )


def _as_paths(text: str) -> list[Path]:
    """The path this text names, both as written and with symlinks followed."""
    if len(text) > 4096 or "\n" in text:
        return []
    if text.lower().startswith("file:"):
        text = unquote(re.sub(r"^file:(//[^/]*)?", "", text, flags=re.IGNORECASE))
    if WINDOWS:
        text = windows_path(text)
    try:
        path = Path(text).expanduser()
        return [Path(os.path.abspath(path)), path.resolve()]
    except (OSError, RuntimeError, ValueError):
        return []


def windows_path(text: str) -> str:
    """Give a Windows path its ordinary name.

    Windows opens one file under many names. `C:\\x\\.env`, `C:\\x\\.env::$DATA`,
    `\\\\?\\C:\\x\\.env` and `\\\\localhost\\c$\\x\\.env` can all be the same one.
    """
    text = text.replace("/", "\\")
    text = re.sub(r"^\\+(?=[A-Za-z][:|])", "", text)  # What is left of file:///C:/x
    text = re.sub(r"^([A-Za-z])\|", r"\1:", text)
    text = re.sub(r"^\\\\[?.]\\UNC\\", r"\\\\", text, flags=re.IGNORECASE)
    text = re.sub(r"^\\\\[?.]\\(?=[A-Za-z]:)", "", text)
    text = re.sub(r"^\\\\[^\\]+\\([A-Za-z])\$(?=\\|$)", r"\1:", text)
    if re.match(r"\\\\[?.]\\", text):
        raise PolicyError(f"the device path {text!r} cannot be checked")
    drive = text[:2] if re.match(r"[A-Za-z]:", text) else ""
    return drive + re.sub(r":[^\\]*", "", text[len(drive) :])  # Alternate data streams.


def _path_matches(path: Path, pattern: str) -> bool:
    """Match a path or any of its parents, ignoring case as macOS and Windows do."""
    pattern = pattern.lower()
    for candidate in (path, *path.parents):
        name = candidate.as_posix() if "/" in pattern else candidate.name
        if fnmatchcase(name.lower(), pattern):
            return True
    return False


# Loading


class _Loader(yaml.SafeLoader):
    """Rejects repeated keys, which YAML would otherwise resolve by dropping the first."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        keys = [self.construct_object(key, deep=True) for key, _ in node.value]
        if repeated := {str(key) for key in keys if keys.count(key) > 1}:
            raise PolicyError(f"repeated keys: {', '.join(sorted(repeated))}")
        return super().construct_mapping(node, deep)


def load(path: Path) -> Policy:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), _Loader)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise PolicyError(f"cannot read policy {path}: {error}") from error
    try:
        return _policy(data)
    except PolicyError as error:
        raise PolicyError(f"policy {path}: {error}") from error


def _policy(data: Any) -> Policy:
    # Unknown keys are errors: a misspelled rule that is silently ignored would
    # leave the user believing in a protection that is not there.
    top = _section(data, "policy", {"version", "pinning", "results", "calls", "flows"})
    if top.get("version") != 1:
        raise PolicyError("version must be 1")
    pinning = _section(top.get("pinning"), "pinning", {"first_use"})
    results = _section(top.get("results"), "results", {"secrets", "injection"})
    calls = _section(top.get("calls"), "calls", {"default", "deny_paths", "rules"})
    flows = _section(
        top.get("flows"),
        "flows",
        {"private", "untrusted", "sinks", "window_minutes", "action"},
    )
    window = flows.get("window_minutes", 60)
    if isinstance(window, bool) or not isinstance(window, int | float) or not 0 < window <= 1440:
        raise PolicyError("flows.window_minutes must be between 0 and 1440")
    rules = calls.get("rules") or []
    if not isinstance(rules, list):
        raise PolicyError("calls.rules must be a list")
    return Policy(
        first_use=_choice(pinning, "pinning.first_use", "review", "trust"),
        secrets=_choice(results, "results.secrets", "redact", "block", "allow"),
        injection=_choice(results, "results.injection", "flag", "block"),
        default=_choice(calls, "calls.default", "allow", "deny"),
        deny_paths=tuple(
            # Fixed parts are resolved like the arguments are, so /tmp on macOS still matches.
            _resolve_pattern(p)
            for p in _texts(calls.get("deny_paths", []), "calls.deny_paths")
        ),
        rules=tuple(_rule(rule, f"calls.rules[{n}]") for n, rule in enumerate(rules)),
        flows=FlowRules(
            private=_flow_patterns(flows, "private"),
            untrusted=_flow_patterns(flows, "untrusted"),
            sinks=_flow_patterns(flows, "sinks"),
            window_minutes=float(window),
            action=_choice(flows, "flows.action", "block", "flag"),
        ),
    )


def _rule(data: Any, where: str) -> Rule:
    rule = _section(data, where, {"tools", "action", "arguments"})
    tools = _texts(rule.get("tools"), f"{where}.tools")
    if not tools:
        raise PolicyError(f"{where}.tools must name at least one tool")
    deny = _choice(rule, f"{where}.action", "allow", "deny") == "deny"
    arguments = rule.get("arguments") or {}
    if not isinstance(arguments, dict):
        raise PolicyError(f"{where}.arguments must be a mapping")
    if deny and arguments:
        raise PolicyError(f"{where}: a deny rule cannot have arguments")
    return Rule(
        tools,
        deny,
        tuple(_constraint(str(n), c, f"{where}.arguments.{n}") for n, c in arguments.items()),
    )


def _constraint(name: str, data: Any, where: str) -> Constraint:
    keys = {"within", "hosts", "matches", "forbids", "optional"}
    checks = _section(data, where, keys)
    if not checks.keys() - {"optional"}:
        raise PolicyError(f"{where} needs one of within, hosts, matches or forbids")
    optional = checks.get("optional", False)
    if not isinstance(optional, bool):
        raise PolicyError(f"{where}.optional must be true or false")
    within = hosts = None
    if "within" in checks:
        within = tuple(Path(p).expanduser() for p in _texts(checks["within"], f"{where}.within"))
        if not all(folder.is_absolute() for folder in within):
            raise PolicyError(f"{where}.within must use absolute paths")
        within = tuple(folder.resolve() for folder in within)
    if "hosts" in checks:
        hosts = tuple(h.lower() for h in _texts(checks["hosts"], f"{where}.hosts"))
    return Constraint(
        name,
        within,
        hosts,
        _regex(checks, "matches", where),
        _regex(checks, "forbids", where),
        optional,
    )


def _section(data: Any, where: str, allowed: set[str]) -> dict[str, Any]:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise PolicyError(f"{where} must be a mapping")
    if unknown := sorted(str(key) for key in data.keys() - allowed):
        raise PolicyError(f"{where} has unknown keys: {', '.join(unknown)}")
    return data


def _choice(section: dict[str, Any], where: str, *choices: str) -> str:
    """The value named by the last part of `where`. The first choice is the default."""
    value = section.get(where.rpartition(".")[2], choices[0])
    if value not in choices:
        raise PolicyError(f"{where} must be one of: {', '.join(choices)}")
    return value


def _texts(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{where} must be a list of text values")
    return tuple(value)


def _regex(checks: dict[str, Any], key: str, where: str) -> re.Pattern[str] | None:
    if key not in checks:
        return None
    try:
        return re.compile(checks[key], re.DOTALL)
    except (re.error, TypeError) as error:
        raise PolicyError(f"{where}.{key} is not a valid pattern: {error}") from error


def _flow_patterns(flows: dict[str, Any], key: str) -> tuple[str, ...]:
    patterns = _texts(flows.get(key, []), f"flows.{key}")
    for pattern in patterns:
        if ":" not in pattern:
            raise PolicyError(f"flows.{key}: write {pattern!r} as server:tool")
    return patterns


def _resolve_pattern(pattern: str) -> str:
    if WINDOWS:
        pattern = pattern.replace("\\", "/")
    if "/" not in pattern:
        return pattern
    path = Path(pattern).expanduser()
    if pattern.startswith("**/"):
        return pattern
    if not path.is_absolute():
        raise PolicyError(f"calls.deny_paths: {pattern!r} must be absolute or start with **/")
    fixed = Path(path.anchor)
    parts = path.parts[1:]
    for n, part in enumerate(parts):
        if re.search(r"[*?\[]", part):
            return (fixed.resolve() / Path(*parts[n:])).as_posix()
        fixed /= part
    return fixed.resolve().as_posix()
