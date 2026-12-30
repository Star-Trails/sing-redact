# sing-redact Antigravity plugin

An Antigravity plugin that intercepts `read_file` and `view_file` calls on sing-box JSON/JSONC configurations, redirects reads to a redacted cache copy using `sing-redact hook antigravity`, and ships an `AGENTS.md` rule telling the agent to use file-read tools instead of shell commands.

Pasted prompts (`PreInvocation`) and `run_command` are left untouched.

## Prerequisites

- [sing-redact](https://github.com/Star-Trails/sing-redact/releases) `v0.4.0` or newer on `PATH` (supporting `sing-redact hook antigravity`)

No Node.js, Bun or other script runtime is required.

## Install

Extract a release archive (or clone the `sing-redact` repository) and install the `agy-plugin/` subdirectory:

```bash
agy plugin install ./agy-plugin
```

Or copy `agy-plugin/` into `~/.gemini/config/plugins/sing-redact`.

## Configuration

The default disclosure mode is `share`. Precedence is:

1. `--mode` flag passed to `sing-redact hook antigravity`
2. `SING_REDACT_MODE` environment variable
3. `${PLUGIN_DATA}/config.json` (`{"mode": "strict"}`)
4. `share` (default)

Valid modes are `credentials`, `share` and `strict`.

## How it works

1. On `SessionStart`, the plugin invokes `sing-redact hook antigravity`. If `sing-redact` is missing or predates the `hook antigravity` subcommand, `scripts/missing-sing-redact.json` is emitted so the agent reminds the user to install or upgrade it before reading sing-box configurations.
2. On `PreToolUse` for `read_file` and `view_file`, `sing-redact hook antigravity` parses the hook payload and inspects `.json` and `.jsonc` targets:
   - Non-JSON files, files already inside the plugin cache directory, and regular JSON files that do not resemble sing-box configurations (`package.json`, `tsconfig.json`, etc.) pass through unchanged.
   - Clean sing-box configurations pass through unchanged without creating a cache file.
   - Sensitive sing-box JSON/JSONC configurations are redacted and audited in-process. Cleanly redacted output is written atomically (`0600`) under `${PLUGIN_DATA}/cache/` (keyed by canonical path, mode, version and file content; at most 50 `.redacted.json` files are kept) and the tool call's path argument is rewritten via `overwrite`.
   - Residual audit findings, invalid mode or `config.json`, malformed sing-box JSON with sensitive fields, or internal errors return `decision: "deny"` with exit code `0` so the unredacted file is not exposed.
3. `rules/AGENTS.md` instructs Antigravity to read sing-box configs through `read_file` / `view_file` rather than shell commands, to wait for `sing-redact` if the startup check fails, and not to write placeholders back into the original file.

When `PLUGIN_DATA` is unset, cache files are stored under the OS temp directory (`sing-redact-agy/cache`).

## Validation

```bash
agy plugin validate ./agy-plugin --strict --json
```

## Licence

MIT — see [LICENSE](../LICENSE).
