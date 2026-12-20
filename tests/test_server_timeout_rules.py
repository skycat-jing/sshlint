import unittest

from sshlint.config import parse_config
from sshlint.rules import check_server


def rules_for(text, checker=check_server):
    return {f.rule for f in checker(parse_config(text))}


class ServerTimeoutRuleTests(unittest.TestCase):
    def test_max_auth_tries_above_six(self):
        rules = rules_for("MaxAuthTries 10\n")
        self.assertIn("max-auth-tries", rules)

    def test_max_auth_tries_default_not_flagged(self):
        self.assertNotIn("max-auth-tries", rules_for("MaxAuthTries 3\n"))

    def test_max_auth_tries_non_numeric_ignored(self):
        self.assertNotIn("max-auth-tries", rules_for("MaxAuthTries many\n"))

    def test_login_grace_time(self):
        self.assertIn("login-grace-time", rules_for("LoginGraceTime 120\n"))
        self.assertNotIn("login-grace-time", rules_for("LoginGraceTime 30\n"))

    def test_client_alive_missing(self):
        self.assertIn("client-alive", rules_for("Port 22\n"))

    def test_client_alive_count_alone_satisfies(self):
        self.assertNotIn("client-alive", rules_for("ClientAliveCountMax 2\n"))

    def test_x11_and_agent_forwarding(self):
        rules = rules_for("X11Forwarding yes\nAllowAgentForwarding yes\n")
        self.assertTrue({"x11-forwarding", "agent-forwarding"} <= rules)

    def test_line_numbers_point_at_directive(self):
        text = "Port 22\nPasswordAuthentication yes\n"
        findings = check_server(parse_config(text))
        password = [f for f in findings if f.rule == "password-auth"][0]
        self.assertEqual(password.line, 2)


if __name__ == "__main__":
    unittest.main()
