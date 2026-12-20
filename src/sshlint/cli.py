"""Command-line entry point for sshlint."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from .config import guess_kind, parse_file
from .findings import Finding, Severity, sort_findings
from .rules import run_rules

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


@dataclass(frozen=True)
class Located:
    path: str
    finding: Finding


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sshlint",
        description="Report hardening problems in ssh_config and sshd_config files.",
    )
    parser.add_argument("paths", nargs="*", help="configuration files to check")
    parser.add_argument(
        "--kind",
        choices=["auto", "server", "client"],
        default="auto",
        help="treat the input as a server or client configuration (default: auto)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="hide findings below this severity (default: low)",
    )
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero when any finding is reported",
    )
    return parser


def collect(paths: list[str], kind: str) -> tuple[list[Located], list[str]]:
    found: list[Located] = []
    errors: list[str] = []
    for raw in paths:
        path = Path(raw)
        if not path.is_file():
            errors.append(f"{raw}: not a file")
            continue
        try:
            directives = parse_file(path)
        except OSError as exc:
            errors.append(f"{raw}: {exc.strerror or exc}")
            continue
        resolved = kind if kind != "auto" else guess_kind(path, directives)
        found.extend(Located(str(path), f) for f in run_rules(directives, resolved))
    return found, errors


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("at least one configuration file is required")

    located, errors = collect(args.paths, args.kind)
    floor = Severity(args.min_severity)
    located = [item for item in located if item.finding.severity.rank <= floor.rank]
    located.sort(key=lambda item: (item.path, item.finding.severity.rank, item.finding.line))
    findings = [item.finding for item in located]

    if args.json:
        payload = {
            "findings": [
                {"path": item.path, **item.finding.as_dict()} for item in located
            ],
            "errors": errors,
            "counts": _counts(findings),
        }
        print(json.dumps(payload, indent=2))
    else:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        for item in located:
            print(item.finding.format(item.path))
        counts = _counts(findings)
        summary = f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low"
        print(summary, file=sys.stderr if findings else sys.stdout)

    if errors:
        return EXIT_USAGE
    if args.strict and findings:
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
