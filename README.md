# sshlint

`sshlint` reads an `sshd_config` or an `ssh_config` and reports the settings that
turn a hardened host into an easy target. It is a static reader: it never opens a
connection, never runs `sshd -T`, and never needs root. You point it at a file and
it tells you which lines to change.

Each rule names the directive, the line, why it matters, and what to set instead.
Nothing fails by default, so you can drop it into a review step before you trust
it in CI.

## Why another SSH checker

`ssh-audit` talks to a live server and grades its crypto. This looks at the
configuration text that gets committed to a repo, baked into an image, or shipped
in a cloud-init template. That file is where mistakes live: a base image can look
fine and still ship `PermitRootLogin yes` from a leftover line.

## Install

Requires Python 3.10 or newer. No runtime dependencies.

```bash
pip install .
```

Or from a checkout: `PYTHONPATH=src python3 -m sshlint.cli /etc/ssh/sshd_config`

## Use

```bash
sshlint /etc/ssh/sshd_config
sshlint ~/.ssh/config --kind client
sshlint sshd_config --min-severity medium --strict
sshlint sshd_config --json
```

Example output:

```text
sshd_config:2: high: [password-auth] PasswordAuthentication is enabled, which permits password guessing.
sshd_config:1: low: [root-login-key-only] PermitRootLogin still permits key-based root login.
sshd_config:1: low: [client-alive] No ClientAliveInterval is set, so the server never reaps idle sessions.
sshd_config:3: low: [x11-forwarding] X11Forwarding is enabled, which widens what a compromised session can reach.
1 high, 0 medium, 3 low
```

### Options

| Option | Meaning |
| --- | --- |
| `--kind auto\|server\|client` | Which rule set to apply. `auto` reads the file name, then the directives. |
| `--min-severity low\|medium\|high` | Hide findings below this level. |
| `--json` | Emit findings, parse errors and counts as one JSON object. |
| `--strict` | Exit 1 when anything is reported. |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Files read; nothing above the severity floor, or `--strict` not given. |
| `1` | `--strict` given and at least one finding was reported. |
| `2` | A path was missing or unreadable, or no path was given. |

A missing file is a usage error, not a clean result. A typo in a CI path should
not look like a passing check.

## Server rules

| Rule | Severity | Triggers on |
| --- | --- | --- |
| `duplicate-directive` | low | a checked keyword set more than once; the later line is flagged |
| `root-login` | high | `PermitRootLogin yes` |
| `root-login-key-only` | low | `PermitRootLogin prohibit-password` / `without-password` |
| `password-auth` | high | `PasswordAuthentication yes` |
| `password-auth-default` | medium | no `PasswordAuthentication` line at all |
| `empty-password` | high | `PermitEmptyPasswords yes` |
| `kbd-interactive` | medium | `KbdInteractiveAuthentication yes` |
| `challenge-response` | medium | `ChallengeResponseAuthentication yes` with no `KbdInteractiveAuthentication` override |
| `x11-forwarding` | low | `X11Forwarding yes` |
| `agent-forwarding` | low | `AllowAgentForwarding yes` |
| `tcp-forwarding` | low | `AllowTcpForwarding yes` |
| `max-auth-tries` | low | `MaxAuthTries` above 6 |
| `login-grace-time` | low | `LoginGraceTime` above 60 seconds |
| `client-alive` | low | neither `ClientAliveInterval` nor `ClientAliveCountMax` is set |

## Client rules

| Rule | Severity | Triggers on |
| --- | --- | --- |
| `host-key-check-off` | high | `StrictHostKeyChecking no` |
| `host-key-check-default` | medium | no `StrictHostKeyChecking` line |
| `no-known-hosts` | high | `UserKnownHostsFile /dev/null` or `none` |
| `client-agent-forwarding` | medium | `ForwardAgent yes` |
| `vpn-tunnel` | low | `Tunnel yes` |
| `identity-file-default` | low | no `IdentityFile` line |

`--kind auto` uses the directive split above when the file name says nothing.

## Limits

These are real, not disclaimers:

- **`Match` blocks are not evaluated.** A directive inside `Match User backup` is
  treated as applying to everyone. That produces false positives, never false
  negatives, and the line number still points at the right place.
- **`Include` is not followed.** Point the tool at the included file directly.
- **Every occurrence is checked, and duplicates are reported.** OpenSSH keeps the
  first value it obtains for a keyword, so appending a "fix" to the bottom of a
  file can leave the broken value in force. `duplicate-directive` surfaces that
  instead of quietly picking one line. A file with `PermitRootLogin no` on line 1
  and `PermitRootLogin yes` on line 2 still reports `root-login`: the finding is
  real even if sshd ignores it.
- **No crypto grading.** Key exchange, ciphers and MACs are out of scope; use
  `ssh-audit` against a live endpoint.
- **No opinion about non-OpenSSH servers.** Dropbear and Tectia read different
  keywords.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

58 tests, no third-party packages.

## License

MIT.
