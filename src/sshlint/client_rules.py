"""Client rules for ssh_config."""

from __future__ import annotations

from .config import Directive
from .findings import Finding, Severity
from ._helpers import finding, finding_at, flag, occurrences


def check_client(directives: list[Directive]) -> list[Finding]:
    findings: list[Finding] = []

    strict = occurrences(directives, "stricthostkeychecking")
    if not strict:
        findings.append(
            finding_at(
                "host-key-check-default",
                Severity.MEDIUM,
                "StrictHostKeyChecking",
                "StrictHostKeyChecking is not set, so the client's default behaviour decides.",
                "Set StrictHostKeyChecking yes for automation, accept-new only for first contact.",
            )
        )
    for directive in strict:
        if directive.first().lower() in {"no", "off", "false"}:
            findings.append(
                finding(
                    "host-key-check-off",
                    Severity.HIGH,
                    directive,
                    "StrictHostKeyChecking is disabled, so host keys are never verified.",
                    "Set StrictHostKeyChecking yes, or accept-new when hosts are provisioned fresh.",
                )
            )

    for known in occurrences(directives, "userknownhostsfile"):
        if known.first().lower() in {"/dev/null", "none"}:
            findings.append(
                finding(
                    "no-known-hosts",
                    Severity.HIGH,
                    known,
                    "UserKnownHostsFile points at /dev/null, so host keys are never stored.",
                    "Use a real known_hosts file, or pin fingerprints with HostKeyAlias.",
                )
            )

    for agent in occurrences(directives, "forwardagent"):
        if flag(agent) is True:
            findings.append(
                finding(
                    "client-agent-forwarding",
                    Severity.MEDIUM,
                    agent,
                    "ForwardAgent is enabled, so root on the remote side can use your agent.",
                    "Forward per command with ssh -A only on hosts you control.",
                )
            )

    for tunnel in occurrences(directives, "tunnel"):
        if flag(tunnel) is True:
            findings.append(
                finding(
                    "vpn-tunnel",
                    Severity.LOW,
                    tunnel,
                    "Tunnel is set to yes, turning this entry into a point-to-point VPN.",
                    "Confirm the peer needs a layer-3 tunnel rather than port forwarding.",
                )
            )

    if not occurrences(directives, "identityfile"):
        findings.append(
            finding_at(
                "identity-file-default",
                Severity.LOW,
                "IdentityFile",
                "No IdentityFile is set, so the client falls back to its default key list.",
                "Name the key explicitly when a host must use a particular identity.",
            )
        )

    return findings
