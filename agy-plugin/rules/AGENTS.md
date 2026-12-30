# Reading sing-box configurations

Always read sing-box configuration files with `read_file` (or `view_file`) rather than shell commands (`cat`, `head`, `tail`, `sed`, `jq`, `grep`, etc. in `run_command`). File-read tools pass through `sing-redact hook antigravity` so credentials, private keys and endpoints are redacted before entering context.

The hook requires `sing-redact` (with the `hook antigravity` subcommand) on `PATH`. If the session startup check reports that `sing-redact` is missing or outdated, remind the user to install or upgrade it from [GitHub Releases](https://github.com/Star-Trails/sing-redact/releases) and restart the session, and do not read sing-box configuration files until it is available.

Treat any sing-box configuration returned through a redirected `.redacted.json` path as a read-only redacted view:

- Do not ask the user to paste raw credentials or bypass redaction unless they explicitly choose to share them.
- Do not write `<REDACTED:...>` or documentation placeholders (`redacted.example`, `192.0.2.x`, `00000000-0000-4000-8000-000000000000`) back into the original configuration file; provide targeted diffs or edit instructions against the real structure instead.
