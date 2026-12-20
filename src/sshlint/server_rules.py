"""Server rules for sshd_config: authentication, then session behaviour."""

from __future__ import annotations

from .auth_rules import check_auth
from .config import Directive
from .findings import Finding
from .session_rules import check_session


def check_server(directives: list[Directive]) -> list[Finding]:
    return check_auth(directives) + check_session(directives)
