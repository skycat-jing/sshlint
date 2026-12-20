"""Static hardening checks for OpenSSH client and server configuration."""

from .config import Directive, parse_config, parse_file
from .findings import Finding, Severity
from .rules import check_client, check_server, run_rules

__all__ = [
    "Directive",
    "Finding",
    "Severity",
    "check_client",
    "check_server",
    "parse_config",
    "parse_file",
    "run_rules",
]

__version__ = "0.1.0"
