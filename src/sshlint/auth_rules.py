"""Authentication and privilege rules for sshd_config."""

from __future__ import annotations

from .config import Directive
from .findings import Finding, Severity
from ._helpers import duplicates, finding, finding_at, flag, occurrences


def check_auth(directives: list[Directive]) -> list[Finding]:
    findings: list[Finding] = duplicates(directives)

    for root in occurrences(directives, "permitrootlogin"):
        value = root.first().lower()
        if value in {"yes", "on", "true", "1"}:
            findings.append(
                finding(
                    "root-login",
                    Severity.HIGH,
                    root,
                    "PermitRootLogin allows an interactive root login.",
                    "Set PermitRootLogin prohibit-password and use a named account with sudo.",
                )
            )
        elif value in {"without-password", "prohibit-password"}:
            findings.append(
                finding(
                    "root-login-key-only",
                    Severity.LOW,
                    root,
                    "PermitRootLogin still permits key-based root login.",
                    "Prefer prohibit-password with an admin account, or prohibit entirely.",
                )
            )

    password = occurrences(directives, "passwordauthentication")
    if not password:
        findings.append(
            finding_at(
                "password-auth-default",
                Severity.MEDIUM,
                "PasswordAuthentication",
                "PasswordAuthentication is not set, so the OpenSSH default (yes) applies.",
                "Set PasswordAuthentication no and rely on keys or an identity provider.",
            )
        )
    for directive in password:
        if flag(directive) is True:
            findings.append(
                finding(
                    "password-auth",
                    Severity.HIGH,
                    directive,
                    "PasswordAuthentication is enabled, which permits password guessing.",
                    "Set PasswordAuthentication no once key-based access works for every account.",
                )
            )

    for empty in occurrences(directives, "permitemptypasswords"):
        if flag(empty) is True:
            findings.append(
                finding(
                    "empty-password",
                    Severity.HIGH,
                    empty,
                    "PermitEmptyPasswords is enabled, so accounts without a password can log in.",
                    "Set PermitEmptyPasswords no.",
                )
            )

    kbd = occurrences(directives, "kbdinteractiveauthentication")
    for directive in kbd:
        if flag(directive) is True:
            findings.append(
                finding(
                    "kbd-interactive",
                    Severity.MEDIUM,
                    directive,
                    "KbdInteractiveAuthentication is enabled, which usually means PAM prompts.",
                    "Disable it unless a second factor or MFA plugin needs it.",
                )
            )
    if not kbd:
        for challenge in occurrences(directives, "challengeresponseauthentication"):
            if flag(challenge) is True:
                findings.append(
                    finding(
                        "challenge-response",
                        Severity.MEDIUM,
                        challenge,
                        (
                            "ChallengeResponseAuthentication is enabled and no "
                            "KbdInteractiveAuthentication override is set."
                        ),
                        "Disable it, or set KbdInteractiveAuthentication no explicitly.",
                    )
                )

    return findings
