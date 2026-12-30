# sing-redact

`sing-redact` redacts sing-box JSON configurations locally so you can share them in issues, forums or support threads without exposing credentials or private endpoints. It reads the input file read-only, accepts JSONC (`//`, `/* */`, trailing commas) and `#` comments, preserves key order and routing references, and writes `<name>.redacted.json`.

```bash
sing-redact config.json
sing-redact config.json --mode strict
sing-redact --stdin --stdout < config.json > safe.json
sing-redact config.json --check
sing-redact hook antigravity [--mode MODE]
```

## Install

Pre-built standalone binaries for Linux, macOS and Windows (`amd64` and `arm64`) are published on [GitHub Releases](https://github.com/Star-Trails/sing-redact/releases).

```bash
# Linux (amd64)
curl -fsSL https://github.com/Star-Trails/sing-redact/releases/download/v0.4.0/sing-redact-v0.4.0-linux-amd64.tar.gz \
  | tar -xz --strip-components=1 sing-redact-v0.4.0-linux-amd64/sing-redact
sudo mv sing-redact /usr/local/bin/

# macOS (arm64)
curl -fsSL https://github.com/Star-Trails/sing-redact/releases/download/v0.4.0/sing-redact-v0.4.0-darwin-arm64.tar.gz \
  | tar -xz --strip-components=1 sing-redact-v0.4.0-darwin-arm64/sing-redact
sudo mv sing-redact /usr/local/bin/
```

On Windows, extract `sing-redact.exe` from the `windows-amd64` or `windows-arm64` archive and add its directory to `PATH`, or drag a `config.json` file onto `sing-redact.exe` in Explorer to produce `config.redacted.json` next to it.

## Modes

Choose a disclosure level with `--mode`:

- `share` (default): strips credentials, remote endpoints, non-Reality TLS server names, local paths, interfaces, UID filters and private LAN ranges while keeping routing rules, TUN stack settings and Reality camouflage SNIs readable for troubleshooting.
- `credentials`: strips direct authentication secrets (passwords, tokens, cookies, UUIDs, private keys, PSKs, auth headers, signed URL parameters, Hysteria `auth`/`auth_str`/`obfs`, OpenConnect form answers and auth usernames) while keeping endpoints and rule literals.
- `strict`: redacts everything in `share` plus Reality camouflage SNIs, public peer keys and fingerprints, certificates, TUN addresses, listeners, DNS record strings, literal domain/IP/process/package rules, custom URLs and sensitive map keys (`predefined`, `handshake_for_server_name`).

| Field / category | `credentials` | `share` | `strict` |
|---|---|---|---|
| Passwords, tokens, cookies, private keys, PSKs, UUIDs, auth headers, signed URLs, auth usernames | hidden | hidden | hidden |
| Hysteria `auth`, `auth_str`, `obfs`; OpenConnect form values | hidden | hidden | hidden |
| Remote proxy, VPN, DNS and NTP endpoints; transport hosts; `override_address` | kept | hidden | hidden |
| Non-Reality TLS `server_name`, `certificate_providers[].domain`, `reality.public_key`, `tls.ech.config`, `reserved` | kept | hidden | hidden |
| Local paths (`log.output`, dashboard, cache, rule-set paths), interfaces, UID filters, Wi-Fi/MAC, private CIDRs | kept (except secret-key paths) | hidden | hidden |
| TUN virtual addresses (`address`, `dns_address`, `loopback_address`, legacy `inet4_*`/`inet6_*`) | kept | kept | hidden |
| Reality camouflage SNI, public peer keys (`public_key`, `verify_client_key`), public rule-set URLs | kept | kept | hidden |
| Route/DNS literal domains, IP CIDRs, process/package rules, listeners, DNS records, map keys | kept | kept | hidden |
| Tags, routing/DNS/rule-set references, ports, protocol options (including OpenVPN `auth`), transport/DoH paths | kept | kept | kept |

Placeholders use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 2544 (`198.18.0.0/15` overflow), RFC 3849 (`2001:db8::/32`) and RFC 2606 (`.example`) ranges. Mappings stay deterministic within a single invocation and are never persisted.

Before writing output, `sing-redact` runs a residual scan for unredacted credentials and high-entropy strings, blocking output with exit code `3` if anything suspicious remains. `--report` prints categories and JSON paths only, replacing private map keys (`predefined`, `interface_address`, `handshake_for_server_name`) with `entry-N` labels. Still review custom fields, tags and transport paths before posting publicly.

See [docs/redaction-policy.md](docs/redaction-policy.md) for the full field-by-field policy.

## Usage

```text
-o, --output PATH       Write to PATH (default: <name>.redacted.json)
    --stdout            Write only sanitized JSON to stdout
    --stdin             Read configuration from stdin
    --mode MODE         credentials, share (default), or strict
    --report            Print redacted categories and JSON paths to stderr
    --check             Analyze only; exit 1 when sensitive data is found
    --force             Atomically replace an existing output file
    --allow-suspicious  Write despite safe-path-only audit findings
    --gitleaks          Run optional local gitleaks audit when installed
-h, --help              Show this help
    --version           Show tool and policy versions
```

Common patterns:

```bash
# Write to an explicit file (refuses to overwrite without --force)
sing-redact config.json -o safe.json
sing-redact config.json -o safe.json --force

# Pipe through stdin/stdout (PowerShell: Get-Content -Raw config.json | sing-redact.exe --stdin > safe.json)
sing-redact config.json --stdout --report > safe.json

# Run optional local gitleaks check on the redacted output when gitleaks is in PATH
sing-redact config.json --gitleaks
```

`sing-redact hook antigravity [--mode MODE]` handles Antigravity `PreToolUse` and `SessionStart` hook JSON on stdin/stdout for the bundled plugin under `agy-plugin/`. It redacts matching sing-box JSON/JSONC files in-process into a `0600` cache directory under `PLUGIN_DATA` and returns `decision: "deny"` with exit code `0` on residual audit findings or errors.

By default `config.json` writes to `config.redacted.json`; passing the input path as `-o` is rejected. `--stdin` writes to stdout unless `-o` is given. File output is written to a temporary file in the target directory, synced, and committed atomically (`MoveFileExW` on Windows, `os.Rename` on Unix).

### Exit codes

- `0`: succeeded, or `--check` found no sensitive data
- `1`: `--check` found sensitive or suspicious data
- `2`: invalid arguments, I/O error, JSON syntax error or runtime failure
- `3`: residual audit found suspicious data (output blocked unless `--allow-suspicious` is passed)

## Antigravity plugin

Each release archive bundles `agy-plugin/` with `hooks.json` (a `PreToolUse` hook on `read_file` and `view_file` plus a `SessionStart` check for missing or outdated binaries) and `rules/AGENTS.md`. After installing `sing-redact` on `PATH` and extracting the archive (no Node.js, Bun or other script runtime is required):

```bash
agy plugin install ./agy-plugin
```

See [agy-plugin/README.md](agy-plugin/README.md) for configuration and behaviour details.

## sing-box coverage

Rules track sing-box `1.15.0-beta.7` (commit [`1914b7044e23`](https://github.com/SagerNet/sing-box/commit/1914b7044e237153661c19205a4f9f9fc525354d), schema date `2026-12-28`). Run `sing-redact --version` to check the version built into a binary.

## Build from source

Requires Go 1.27 or newer.

```bash
git clone https://github.com/Star-Trails/sing-redact.git
cd sing-redact
go test -race -count=1 ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/sing-redact ./cmd/sing-redact
```

Cross-compile for any supported target (`linux`, `darwin`, `windows` × `amd64`, `arm64`; add `.exe` on Windows):

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/sing-redact.exe ./cmd/sing-redact
```

## Dependencies

- [`github.com/MoeForge/moego`](https://github.com/MoeForge/moego) (`ojson`, `json`, `regexp`) for JSON parsing, traversal, encoding and pattern matching.
- [`github.com/tailscale/hujson`](https://github.com/tailscale/hujson) for standardising JSONC comments and trailing commas.

## License

MIT — see [LICENSE](LICENSE). Independent community tool; not affiliated with or endorsed by SagerNet or the sing-box project.
