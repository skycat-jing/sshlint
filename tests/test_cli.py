import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sshlint.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def write(text):
    handle = tempfile.NamedTemporaryFile("w", suffix="_config", delete=False)
    handle.write(text)
    handle.close()
    return handle.name


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_clean_file_exits_zero(self):
        path = write("PasswordAuthentication no\nClientAliveInterval 300\n")
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, EXIT_OK)

    def test_strict_exits_one_on_findings(self):
        path = write("PasswordAuthentication yes\n")
        code, _, _ = self.run_cli([path, "--strict"])
        self.assertEqual(code, EXIT_FINDINGS)

    def test_without_strict_findings_still_exit_zero(self):
        path = write("PasswordAuthentication yes\n")
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, EXIT_OK)

    def test_missing_file_is_usage_error(self):
        code, _, err = self.run_cli(["/nonexistent/sshd_config"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("not a file", err)

    def test_min_severity_filters(self):
        path = write("X11Forwarding yes\n")
        code, out, _ = self.run_cli([path, "--min-severity", "medium"])
        self.assertEqual(code, EXIT_OK)
        self.assertNotIn("x11-forwarding", out)

    def test_json_output_shape(self):
        path = write("PermitRootLogin yes\n")
        code, out, _ = self.run_cli([path, "--json"])
        payload = json.loads(out)
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(payload["counts"]["high"], 1)
        self.assertEqual(payload["findings"][0]["rule"], "root-login")
        self.assertEqual(payload["errors"], [])

    def test_kind_override_uses_client_rules(self):
        path = write("ForwardAgent yes\n")
        _, out, _ = self.run_cli([path, "--kind", "client", "--json"])
        rules = {f["rule"] for f in json.loads(out)["findings"]}
        self.assertIn("client-agent-forwarding", rules)

    def test_output_includes_path_and_line(self):
        path = write("Port 22\nPasswordAuthentication yes\n")
        _, out, _ = self.run_cli([path])
        self.assertIn(f"{path}:2", out)

    def test_auto_kind_detects_client_from_name(self):
        path = write("ForwardAgent yes\n")
        client_path = Path(path).with_name("config")
        Path(path).rename(client_path)
        _, out, _ = self.run_cli([str(client_path), "--json"])
        rules = {f["rule"] for f in json.loads(out)["findings"]}
        self.assertIn("client-agent-forwarding", rules)


if __name__ == "__main__":
    unittest.main()
