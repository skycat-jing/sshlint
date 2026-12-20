"""Session, forwarding and timeout rules for sshd_config."""

from __future__ import annotations

from .config import Directive
from .findings import Finding, Severity
from ._helpers import finding, finding_at, flag, int_value, occurrences


def check_session(directives: list[Directive]) -> list[Finding]:
    findings: list[Finding] = []

    for x11 in occurrences(directives, "x11forwarding"):
        if flag(x11) is True:
            findings.append(
                finding(
                    "x11-forwarding",
                    Severity.LOW,
                    x11,
                    "X11Forwarding is enabled, which widens what a compromised session can reach.",
                    "Set X11Forwarding no and tunnel X11 over ssh -X when it is needed.",
                )
            )

    for agent in occurrences(directives, "allowagentforwarding"):
        if flag(agent) is True:
            findings.append(
                finding(
                    "agent-forwarding",
                    Severity.LOW,
                    agent,
                    "AllowAgentForwarding is enabled, exposing the user's ssh-agent to the host.",
                    "Set AllowAgentForwarding no unless a jump-host workflow requires it.",
                )
            )

    for tcp in occurrences(directives, "allowtcpforwarding"):
        if flag(tcp) is True:
            findings.append(
                finding(
                    "tcp-forwarding",
                    Severity.LOW,
                    tcp,
                    "AllowTcpForwarding is enabled, so the host can be used as a relay.",
                    "Set it to local, or to no, on hosts that do not need tunnelling.",
                )
            )

    for maxauth in occurrences(directives, "maxauthtries"):
        tries = int_value(maxauth)
        if tries is not None and tries > 6:
            findings.append(
                finding(
                    "max-auth-tries",
                    Severity.LOW,
                    maxauth,
                    f"MaxAuthTries is {tries}, above the default of 6.",
                    "Lower MaxAuthTries to 3 or 4 to slow down credential guessing.",
                )
            )

    for grace in occurrences(directives, "logingracetime"):
        seconds = int_value(grace)
        if seconds is not None and seconds > 60:
            findings.append(
                finding(
                    "login-grace-time",
                    Severity.LOW,
                    grace,
                    (
                        f"LoginGraceTime is {seconds}s, which keeps unauthenticated "
                        "connections open longer than needed."
                    ),
                    "Set LoginGraceTime to 30 or 60 seconds.",
                )
            )

    if not occurrences(directives, "clientaliveinterval") and not occurrences(
        directives, "clientalivecountmax"
    ):
        findings.append(
            finding_at(
                "client-alive",
                Severity.LOW,
                "ClientAliveInterval",
                "No ClientAliveInterval is set, so the server never reaps idle sessions.",
                "Set ClientAliveInterval 300 and ClientAliveCountMax 2.",
            )
        )

    return findings
