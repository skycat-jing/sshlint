import unittest

from sshlint.config import parse_config
from sshlint.findings import Severity, sort_findings
from sshlint.rules import check_client, check_server, run_rules


def rules_for(text, checker=check_server):
    return {f.rule for f in checker(parse_config(text))}


class ServerRuleTests(unittest.TestCase):
    def test_hardened_server_has_no_high_findings(self):
        text = (
            "PermitRootLogin prohibit-password\n"
            "PasswordAuthentication no\n"
            "PermitEmptyPasswords no\n"
            "KbdInteractiveAuthentication no\n"
            "X11Forwarding no\n"
            "ClientAliveInterval 300\n"
        )
        findings = check_server(parse_config(text))
        self.assertEqual([f for f in findings if f.severity is Severity.HIGH], [])
        self.assertNotIn("password-auth", {f.rule for f in findings})

    def test_root_login_yes_is_high(self):
        findings = check_server(parse_config("PermitRootLogin yes\n"))
        high = [f for f in findings if f.severity is Severity.HIGH]
        self.assertEqual([f.rule for f in high], ["root-login"])

    def test_root_login_prohibit_password_is_low_only(self):
        findings = check_server(parse_config("PermitRootLogin prohibit-password\n"))
        self.assertIn("root-login-key-only", {f.rule for f in findings})
        self.assertNotIn("root-login", {f.rule for f in findings})

    def test_later_root_login_line_still_reported(self):
        # sshd keeps the first value, but a stray later line is a finding either way.
        text = "PermitRootLogin no\nPermitRootLogin yes\n"
        rules = {f.rule for f in check_server(parse_config(text))}
        self.assertIn("root-login", rules)
        self.assertIn("duplicate-directive", rules)

    def test_duplicate_reports_both_line_numbers(self):
        text = "Port 22\nX11Forwarding yes\nX11Forwarding no\n"
        duplicates = [f for f in check_server(parse_config(text)) if f.rule == "duplicate-directive"]
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(duplicates[0].line, 3)
        self.assertIn("line 2", duplicates[0].message)

    def test_duplicate_ignores_unknown_keywords(self):
        text = "Port 22\nPort 2222\n"
        rules = {f.rule for f in check_server(parse_config(text))}
        self.assertNotIn("duplicate-directive", rules)

    def test_password_auth_missing_is_medium(self):
        findings = check_server(parse_config("PermitRootLogin no\n"))
        medium = {f.rule for f in findings if f.severity is Severity.MEDIUM}
        self.assertIn("password-auth-default", medium)

    def test_password_auth_yes_is_high(self):
        rules = rules_for("PasswordAuthentication yes\n")
        self.assertIn("password-auth", rules)

    def test_password_auth_accepts_on_and_true(self):
        for value in ("on", "true", "1"):
            with self.subTest(value=value):
                self.assertIn("password-auth", rules_for(f"PasswordAuthentication {value}\n"))

    def test_password_auth_off_variants_not_flagged(self):
        for value in ("no", "off", "false", "0"):
            with self.subTest(value=value):
                self.assertNotIn("password-auth", rules_for(f"PasswordAuthentication {value}\n"))

    def test_each_bad_occurrence_reported(self):
        text = "PasswordAuthentication yes\nPasswordAuthentication yes\n"
        findings = [f for f in check_server(parse_config(text)) if f.rule == "password-auth"]
        self.assertEqual(len(findings), 2)

    def test_empty_password_is_high(self):
        findings = check_server(parse_config("PermitEmptyPasswords yes\n"))
        high = {f.rule for f in findings if f.severity is Severity.HIGH}
        self.assertIn("empty-password", high)

    def test_kbd_interactive_yes_is_medium(self):
        findings = check_server(parse_config("KbdInteractiveAuthentication yes\n"))
        medium = {f.rule for f in findings if f.severity is Severity.MEDIUM}
        self.assertIn("kbd-interactive", medium)

    def test_challenge_response_without_kbd_override(self):
        rules = rules_for("ChallengeResponseAuthentication yes\n")
        self.assertIn("challenge-response", rules)

    def test_challenge_response_silent_when_kbd_set(self):
        text = "ChallengeResponseAuthentication yes\nKbdInteractiveAuthentication no\n"
        rules = rules_for(text)
        self.assertNotIn("challenge-response", rules)
        self.assertNotIn("kbd-interactive", rules)


if __name__ == "__main__":
    unittest.main()
