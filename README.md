# MCP & Skill Security Check Lite: scan MCP configs and agent skills before you install them

**Free pre-install check for MCP server configs (Claude Desktop, Claude Code, Cursor) and SKILL.md folders.** MCP servers and skills run with your permissions. Before you enable one, this scanner looks for plaintext secrets, unpinned packages, plain-HTTP endpoints, curl-pipe-shell installs and hidden Unicode. One Python file, standard library only, offline, read-only.

> **Technical pre-install check — not a substitute for a formal security audit.**

[![tests](https://github.com/NorthlineSystems/mcp-security-check-lite/actions/workflows/tests.yml/badge.svg)](https://github.com/NorthlineSystems/mcp-security-check-lite/actions/workflows/tests.yml) ![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-1F5BFF.svg) ![License: Free Sampler](https://img.shields.io/badge/License-Free%20Sampler-1F5BFF.svg) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-1F5BFF.svg) ![Network: none](https://img.shields.io/badge/network-none-1F5BFF.svg)

## What it checks

| ID | Level | Finds |
|---|---|---|
| M01 | FAIL | Plaintext secret in an MCP server's `env`, `headers` or arguments (always masked in the report) |
| M02 | WARN | Unpinned package runner: `npx`, `bunx`, `uvx`, `pipx run`, `pnpm dlx` without a version, or `@latest` |
| M03 | WARN | Remote MCP endpoint over plain `http://` |
| M04 | FAIL | Download piped into a shell or interpreter (`curl … \| sh`) in a launch command or skill script |
| M05 | FAIL | Hidden Unicode: bidi overrides, zero-width characters, Unicode tag characters, with file:line:column |

## Short example

A downloaded skill whose setup script pipes a download into a shell is reported as `FAIL M04`, with file and fix. A plaintext token in an MCP config is reported as `FAIL M01`, with the value masked. The full demo output is below.

## Quick start (30 seconds)

```bash
git clone https://github.com/NorthlineSystems/mcp-security-check-lite.git
python3 mcp-security-check-lite/scan_lite.py ~/.cursor/mcp.json
python3 mcp-security-check-lite/scan_lite.py "$HOME/Library/Application Support/Claude/claude_desktop_config.json"
python3 mcp-security-check-lite/scan_lite.py path/to/downloaded-skill/
```

Exit codes: 0 PASS · 1 WARN · 2 FAIL. A CI step that fails on exit code 2 blocks unreviewed configs and skills.

## Example output (bundled demo)

`python3 scan_lite.py examples/leaky`

```text
MCP & Skill Security Check Lite 1.0.0  files: 1  MCP servers: 4
FAIL M01  mcp.json > notes-db
       Plaintext secret in env.NOTES_API_KEY: demo…ey (28 chars)
       fix: Reference an environment variable or the client's secret store instead of pasting the value
FAIL M01  mcp.json > team-wiki
       Plaintext secret in headers.Authorization: demo…56 (23 chars)
       fix: Reference an environment variable or the client's secret store instead of pasting the value
FAIL M01  mcp.json > web-search
       Plaintext secret in command arguments: demo…ue (27 chars)
       fix: Pass secrets via env variables, not via args (args show up in process lists)
FAIL M04  mcp.json > installer
       Launch command downloads code and pipes it into an interpreter
       fix: Install a pinned, reviewed package instead
WARN M02  mcp.json > notes-db
       Unpinned package '@demo-org/notes-mcp@latest' via npx: every start can pull a new, unreviewed version
       fix: Pin an exact version, e.g. @demo-org/notes-mcp@1.2.3
WARN M02  mcp.json > web-search
       Unpinned Python package 'demo-search-mcp' via uvx
       fix: Pin an exact version, e.g. demo-search-mcp==1.2.3
WARN M03  mcp.json > team-wiki
       Remote MCP endpoint over plain HTTP: http://wiki.demo-company.invalid/mcp
       fix: Use https:// so tokens and data are encrypted
Verdict: FAIL  (FAIL 4 · WARN 3)
No findings does not mean safe: this is a static, pattern-based check.
Not checked by Lite (Security Check Pro): decoding of Base64/hex/escaped payloads, hidden prompt-injection instructions, exfiltration hosts, credential-store access, writes into agent configs, Claude settings and hooks, Codex TOML, native binaries, --discover, Markdown/JSON reports
Technical pre-install check - not a substitute for a formal security audit.
```

Unedited output. All demo values are fake.

## Lite vs Pro

| | Lite (this repo, free) | Security Check Pro |
|---|:---:|:---:|
| Secrets, unpinned runners, plain HTTP, curl-pipe-shell, bidi / zero-width / tag characters | ✅ | ✅ |
| Hidden payloads decoded in memory and scanned again: Base64 (also nested, gzip, UTF-16), hex, percent-encoding, HTML entities, unicode escapes, char codes | | ✅ |
| Hidden instructions and prompt injection in SKILL.md, rules and HTML comments | | ✅ |
| Exfiltration and drop hosts, credential-store access (~/.ssh, ~/.aws), environment dumps, persistence, writes into agent configs | | ✅ |
| Claude Code settings and hooks, Codex TOML, YAML configs, dangerous flags, filesystem roots, shell-wrapper launches | | ✅ |
| Native binaries and archives disguised as other files | | ✅ |
| `--discover` (scans this user's standard MCP and skill locations), Markdown and JSON reports, `--ignore`, `--list-rules` | | ✅ |
| Ready-made agent skill, 57 automated tests | | ✅ |

Security Check Pro details and purchase: see the primary link at the end of this README.

## Honest limits

Static, pattern-based check. **No findings does not mean safe.** It reads JSON configs only (TOML and YAML are Pro), does not run or contact any MCP server, and unknown obfuscation can pass. Scanning this repo itself shows findings on purpose: `examples/` contains deliberately unsafe, inert demo files.

## Support

Questions, bug reports or a false positive? Open an issue in this repository, or email northlinesystems@proton.me with the command you ran, the output (secrets masked) and your Python version. Please do not paste private code or credentials into a public issue.

**Primary link: [Security Check Pro: features and purchase](https://northlinesystems.pages.dev/security-check?utm_source=github&utm_medium=readme&utm_campaign=mcp-security-check-lite)**

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Free to use, modify and share (Northline Systems Free Sampler License v1.0, see [LICENSE](LICENSE)); not for resale. Security Check Pro is a separate, paid product by Northline Systems. Questions: northlinesystems@proton.me
