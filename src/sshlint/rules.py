"""The rule dispatcher, and a re-export of the shared helpers."""

from __future__ import annotations

from ._helpers import (
    SERVER_KEYWORDS,
    duplicates,
    finding,
    finding_at,
    flag,
    int_value,
    occurrences,
)
from .client_rules import check_client
from .config import Directive
from .findings import Finding
from .server_rules import check_server

__all__ = [
    "SERVER_KEYWORDS",
    "check_client",
    "check_server",
    "duplicates",
    "finding",
    "finding_at",
    "flag",
    "int_value",
    "occurrences",
    "run_rules",
]


def run_rules(directives: list[Directive], kind: str) -> list[Finding]:
    if kind == "server":
        return check_server(directives)
    if kind == "client":
        return check_client(directives)
    return check_server(directives) + check_client(directives)
