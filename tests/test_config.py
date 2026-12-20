import unittest

from sshlint.config import guess_kind, parse_config


class ParseConfigTests(unittest.TestCase):
    def test_keyword_and_value(self):
        directives = parse_config("PermitRootLogin no\n")
        self.assertEqual(len(directives), 1)
        self.assertEqual(directives[0].keyword, "PermitRootLogin")
        self.assertEqual(directives[0].value, "no")
        self.assertEqual(directives[0].line, 1)

    def test_equals_separator(self):
        directives = parse_config("PasswordAuthentication=no\n")
        self.assertEqual(directives[0].lower_keyword, "passwordauthentication")
        self.assertEqual(directives[0].value, "no")

    def test_equals_with_spaces(self):
        directives = parse_config("Port = 2222\n")
        self.assertEqual(directives[0].keyword, "Port")
        self.assertEqual(directives[0].value, "2222")

    def test_inline_comment_is_stripped(self):
        directives = parse_config("PermitRootLogin yes # temporary\n")
        self.assertEqual(directives[0].value, "yes")

    def test_hash_inside_quotes_is_kept(self):
        directives = parse_config('Banner "/etc/ssh/banner#1"\n')
        self.assertEqual(directives[0].value, "/etc/ssh/banner#1")

    def test_blank_and_comment_lines_skipped(self):
        text = "\n# a comment\n   \nPort 22\n"
        directives = parse_config(text)
        self.assertEqual([d.keyword for d in directives], ["Port"])
        self.assertEqual(directives[0].line, 4)

    def test_multiple_values(self):
        directives = parse_config("Ciphers aes128-ctr,aes256-ctr\n")
        self.assertEqual(directives[0].values(), ["aes128-ctr", "aes256-ctr"])

    def test_quoted_value_is_unquoted(self):
        directives = parse_config('AuthorizedKeysFile ".ssh/authorized_keys"\n')
        self.assertEqual(directives[0].value, ".ssh/authorized_keys")

    def test_keyword_without_value(self):
        directives = parse_config("Compression\n")
        self.assertEqual(directives[0].keyword, "Compression")
        self.assertEqual(directives[0].value, "")

    def test_dashed_keyword(self):
        directives = parse_config("UseRoaming no\n")
        self.assertEqual(directives[0].lower_keyword, "useroaming")

    def test_values_split_on_comma_and_space(self):
        directives = parse_config("Match User a,b\n")
        self.assertEqual(directives[0].values(), ["User", "a", "b"])


class GuessKindTests(unittest.TestCase):
    def test_server_by_name(self):
        self.assertEqual(guess_kind("/etc/ssh/sshd_config"), "server")

    def test_client_by_name(self):
        self.assertEqual(guess_kind("/home/x/.ssh/config"), "client")
        self.assertEqual(guess_kind("/etc/ssh/ssh_config"), "client")

    def test_server_by_keyword(self):
        directives = parse_config("PermitRootLogin no\n")
        self.assertEqual(guess_kind("hardening.conf", directives), "server")

    def test_client_by_keyword(self):
        directives = parse_config("StrictHostKeyChecking yes\n")
        self.assertEqual(guess_kind("hardening.conf", directives), "client")

    def test_unknown_when_nothing_matches(self):
        directives = parse_config("Port 22\n")
        self.assertEqual(guess_kind("hardening.conf", directives), "unknown")


if __name__ == "__main__":
    unittest.main()
