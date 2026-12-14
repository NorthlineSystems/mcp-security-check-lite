# MCP & Skill Security Check Lite: scan MCP configs and agent skills before you install them

**Free pre-install check for MCP server configs (Claude Desktop, Claude Code, Cursor) and SKILL.md folders.** MCP servers and skills run with your permissions. Before you enable one, this scanner looks for plaintext secrets, unpinned packages, plain-HTTP endpoints, curl-pipe-shell installs and hidden Unicode. One Python file, standard library only, offline, read-only.

> **Technical pre-install check — not a substitute for a formal security audit.**

![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-1F5BFF.svg) ![License: Free Sampler](https://img.shields.io/badge/License-Free%20Sampler-1F5BFF.svg) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-1F5BFF.svg) ![Network: none](https://img.shields.io/badge/network-none-1F5BFF.svg)

## What it checks

| ID | Level | Finds |
|---|---|---|
| M01 | FAIL | Plaintext secret in an MCP server's `env`, `headers` or arguments (always masked in the report) |
| M02 | WARN | Unpinned package runner: `npx`, `bunx`, `uvx`, `pipx run`, `pnpm dlx` without a version, or `@latest` |
| M03 | WARN | Remote MCP endpoint over plain `http://` |
| M04 | FAIL | Download piped into a shell or interpreter (`curl … \| sh`) in a launch command or skill script |
| M05 | FAIL | Hidden Unicode: bidi overrides, zero-width characters, Unicode tag characters, with file:line:column |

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
FAIL M01  mcp.json > team-wiki
       Plaintext secret in headers.Authorization: demo…56 (23 chars)
FAIL M01  mcp.json > web-search
       Plaintext secret in command arguments: demo…ue (27 chars)
FAIL M04  mcp.json > installer
       Launch command downloads code and pipes it into an interpreter
WARN M02  mcp.json > notes-db
       Unpinned package '@demo-org/notes-mcp@latest' via npx: every start can pull a new, unreviewed version
WARN M02  mcp.json > web-search
       Unpinned Python package 'demo-search-mcp' via uvx
WARN M03  mcp.json > team-wiki
       Remote MCP endpoint over plain HTTP: http://wiki.demo-company.invalid/mcp
Verdict: FAIL  (FAIL 4 · WARN 3)
```

(Fix hints shortened here. All demo values are fake.)

## Lite vs Pro

| | Lite (this repo, free) | [Security Check Pro](https://payhip.com/b/GvAzD) |
|---|:---:|:---:|
| Secrets, unpinned runners, plain HTTP, curl-pipe-shell, bidi / zero-width / tag characters | ✅ | ✅ |
| Hidden payloads decoded in memory and scanned again: Base64 (also nested, gzip, UTF-16), hex, percent-encoding, HTML entities, unicode escapes, char codes | | ✅ |
| Hidden instructions and prompt injection in SKILL.md, rules and HTML comments | | ✅ |
| Exfiltration and drop hosts, credential-store access (~/.ssh, ~/.aws), environment dumps, persistence, writes into agent configs | | ✅ |
| Claude Code settings and hooks, Codex TOML, YAML configs, dangerous flags, filesystem roots, shell-wrapper launches | | ✅ |
| Native binaries and archives disguised as other files | | ✅ |
| `--discover` (scans this user's standard MCP and skill locations), Markdown and JSON reports, `--ignore`, `--list-rules` | | ✅ |
| Ready-made agent skill, 57 automated tests | | ✅ |

**[Get Security Check Pro on Payhip →](https://payhip.com/b/GvAzD)** · [Product page](https://northlinesystems.pages.dev/security-check?utm_source=github&utm_medium=readme&utm_campaign=mcp-security-check-lite)

## Honest limits

Static, pattern-based check. **No findings does not mean safe.** It reads JSON configs only (TOML and YAML are Pro), does not run or contact any MCP server, and unknown obfuscation can pass. Scanning this repo itself shows findings on purpose: `examples/` contains deliberately unsafe, inert demo files.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Free to use, modify and share (Northline Systems Free Sampler License, see [LICENSE](LICENSE)); not for resale. Security Check Pro is a separate, paid product by Northline Systems. Questions: northlinesystems@proton.me
