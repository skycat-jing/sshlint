"""Parser for ssh_config and sshd_config files.

Both formats are line oriented: a keyword followed by one or more arguments,
where the keyword and its first argument may also be joined with '='. Values
may be quoted and the trailing part of a line after an unquoted '#' is a
comment. The parser keeps the line number so findings can point at the source.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_SERVER_ONLY = {"permitrootlogin", "passwordauthentication", "permitemptypasswords"}
_CLIENT_ONLY = {"stricthostkeychecking", "userknownhostsfile", "forwardagent"}


@dataclass(frozen=True)
class Directive:
    keyword: str
    value: str
    line: int

    @property
    def lower_keyword(self) -> str:
        return self.keyword.lower()

    def values(self) -> list[str]:
        return [part for part in _split_value(self.value)]

    def first(self) -> str:
        parts = self.values()
        return parts[0] if parts else ""


def _split_value(value: str) -> list[str]:
    return [part for part in re.split(r"[\s,]+", value) if part]


def _strip_comment(line: str) -> str:
    quote = None
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#":
            return line[:index]
    return line


def parse_config(text: str) -> list[Directive]:
    """Return every directive in ``text`` in file order."""
    directives: list[Directive] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        match = re.match(r"^([A-Za-z][\w-]*)\s*(?:=\s*|\s+|$)(.*)$", line)
        if not match:
            continue
        keyword, value = match.group(1), match.group(2).strip()
        value = value.strip('"').strip("'")
        directives.append(Directive(keyword=keyword, value=value, line=number))
    return directives


def parse_file(path: str | Path) -> list[Directive]:
    return parse_config(Path(path).read_text(encoding="utf-8", errors="replace"))


def guess_kind(path: str | Path, directives: list[Directive] | None = None) -> str:
    """Decide whether a path looks like a server or a client configuration."""
    name = Path(path).name.lower()
    if name.startswith("sshd"):
        return "server"
    if name in {"ssh_config", "config"} or name.startswith("ssh_config"):
        return "client"
    keywords = {d.lower_keyword for d in (directives or [])}
    if keywords & _SERVER_ONLY:
        return "server"
    if keywords & _CLIENT_ONLY:
        return "client"
    return "unknown"
