import unittest

from sshlint.config import parse_config
from sshlint.findings import Severity, sort_findings
from sshlint.rules import check_client, check_server, run_rules


class ClientRuleTests(unittest.TestCase):
    def test_host_key_checking_off_is_high(self):
        findings = check_client(parse_config("StrictHostKeyChecking no\n"))
        high = {f.rule for f in findings if f.severity is Severity.HIGH}
        self.assertIn("host-key-check-off", high)

    def test_host_key_checking_missing_is_medium(self):
        findings = check_client(parse_config("Host example\n"))
        medium = {f.rule for f in findings if f.severity is Severity.MEDIUM}
        self.assertIn("host-key-check-default", medium)

    def test_host_key_checking_yes_clears_both(self):
        rules = {f.rule for f in check_client(parse_config("StrictHostKeyChecking yes\n"))}
        self.assertNotIn("host-key-check-off", rules)
        self.assertNotIn("host-key-check-default", rules)

    def test_dev_null_known_hosts(self):
        findings = check_client(parse_config("UserKnownHostsFile /dev/null\n"))
        high = {f.rule for f in findings if f.severity is Severity.HIGH}
        self.assertIn("no-known-hosts", high)

    def test_forward_agent(self):
        findings = check_client(parse_config("ForwardAgent yes\n"))
        medium = {f.rule for f in findings if f.severity is Severity.MEDIUM}
        self.assertIn("client-agent-forwarding", medium)

    def test_identity_file_missing_is_low(self):
        rules = {f.rule for f in check_client(parse_config("Host example\n"))}
        self.assertIn("identity-file-default", rules)

    def test_identity_file_present(self):
        rules = {f.rule for f in check_client(parse_config("IdentityFile ~/.ssh/id_ed25519\n"))}
        self.assertNotIn("identity-file-default", rules)


class DispatchTests(unittest.TestCase):
    def test_unknown_kind_runs_both_sets(self):
        text = "PermitRootLogin yes\nForwardAgent yes\n"
        rules = {f.rule for f in run_rules(parse_config(text), "unknown")}
        self.assertIn("root-login", rules)
        self.assertIn("client-agent-forwarding", rules)

    def test_server_kind_skips_client_rules(self):
        rules = {f.rule for f in run_rules(parse_config("ForwardAgent yes\n"), "server")}
        self.assertNotIn("client-agent-forwarding", rules)

    def test_sort_orders_high_first(self):
        text = "X11Forwarding yes\nPermitRootLogin yes\n"
        findings = sort_findings(check_server(parse_config(text)))
        self.assertEqual(findings[0].severity, Severity.HIGH)


if __name__ == "__main__":
    unittest.main()
