"""Shared helpers for every rule set.

OpenSSH applies the *first* value it obtains for a keyword, so a "fix" appended to
the bottom of a file often changes nothing. The rules therefore inspect every
occurrence rather than picking one, and the server rules report duplicated
keywords separately so the silent-override case is visible.

`Match` blocks and `Include` are not evaluated. A directive inside a Match block is
treated as if it applied everywhere, which can produce false positives but not
false negatives. The README states this limit.
"""

from __future__ import annotations

from .config import Directive
from .findings import Finding, Severity

_YES = {"yes", "on", "true", "1"}
_NO = {"no", "off", "false", "0"}

# Keywords whose repetition inside one sshd_config is almost always a mistake.
SERVER_KEYWORDS = {
    "permitrootlogin",
    "passwordauthentication",
    "permitemptypasswords",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "x11forwarding",
    "allowagentforwarding",
    "allowtcpforwarding",
    "maxauthtries",
    "logingracetime",
    "clientaliveinterval",
    "clientalivecountmax",
}


def finding(rule, severity, directive, message, advice) -> Finding:
    """Build a Finding from a parsed directive, keeping its line and keyword."""
    return Finding(
        rule=rule,
        severity=severity,
        line=directive.line,
        keyword=directive.keyword,
        message=message,
        advice=advice,
    )


def finding_at(rule, severity, keyword, message, advice) -> Finding:
    """Build a Finding that has no directive to point at, so it reports line 1."""
    return Finding(
        rule=rule,
        severity=severity,
        line=1,
        keyword=keyword,
        message=message,
        advice=advice,
    )


def flag(directive: Directive) -> bool | None:
    """True for yes-like values, False for no-like values, None for anything else."""
    value = directive.first().lower()
    if value in _YES:
        return True
    if value in _NO:
        return False
    return None


def occurrences(directives: list[Directive], keyword: str) -> list[Directive]:
    return [d for d in directives if d.lower_keyword == keyword]


def int_value(directive: Directive) -> int | None:
    try:
        return int(directive.first())
    except ValueError:
        return None


def duplicates(directives: list[Directive]) -> list[Finding]:
    """Report a keyword set more than once; sshd keeps the first value."""
    findings: list[Finding] = []
    seen: dict[str, Directive] = {}
    for directive in directives:
        keyword = directive.lower_keyword
        if keyword not in SERVER_KEYWORDS:
            continue
        if keyword in seen:
            findings.append(
                finding(
                    "duplicate-directive",
                    Severity.LOW,
                    directive,
                    (
                        f"{directive.keyword} is set again on line {directive.line} "
                        f"after line {seen[keyword].line}; sshd keeps the first value."
                    ),
                    "Delete the later line, or move the intended value to the top of the file.",
                )
            )
        else:
            seen[keyword] = directive
    return findings
