#!/usr/bin/env python3
"""MCP & Skill Security Check Lite - free pre-install check for MCP configs and agent skill folders.
Northline Systems · Free Sampler License · Pro version: https://payhip.com/b/GvAzD
Python 3.8+, standard library only. Offline (no network module is imported) and read-only.
Technical pre-install check - not a substitute for a formal security audit.

Lite checks:
  M01 FAIL  plaintext secret in an MCP server's env, headers or arguments (masked in the report)
  M02 WARN  unpinned package runner (npx / bunx / uvx / pnpm dlx without a version, or @latest)
  M03 WARN  remote MCP endpoint over plain http://
  M04 FAIL  download piped into a shell or interpreter (curl ... | sh)
  M05 FAIL  hidden Unicode: bidi overrides, zero-width characters, Unicode tag characters
"""
import argparse, json, os, re, sys

VERSION = "1.0.0"
PRO_URL = "https://payhip.com/b/GvAzD"
DISCLAIMER = "Technical pre-install check - not a substitute for a formal security audit."
PRO_CHECKS = ("decoding of Base64/hex/escaped payloads, hidden prompt-injection instructions, exfiltration hosts, "
              "credential-store access, writes into agent configs, Claude settings and hooks, Codex TOML, "
              "native binaries, --discover, Markdown/JSON reports")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_BYTES = 2 * 1024 * 1024
SERVER_KEYS = {"mcpservers", "mcp_servers", "servers", "context_servers"}
SECRETISH = re.compile(r"(key|token|secret|passw(or)?d|pwd|auth|bearer|credential|cookie|private)", re.I)
PLACEHOLDER = re.compile(r"(\$\{|\$[A-Za-z_]|%[A-Za-z_]+%|<[^>]*>|\{\{|your[_-]|xxx|changeme|example|placeholder|^env:)", re.I)
KNOWN_TOKEN = re.compile(r"(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|"
                         r"AIza[0-9A-Za-z_\-]{30,}|sk-[A-Za-z0-9_\-]{20,}|sk_live_[A-Za-z0-9]{16,})")
FLAG_SECRET = re.compile(r"^--?(api[-_]?key|apikey|token|secret|password|auth|access[-_]?token|client[-_]?secret)(=(.*))?$", re.I)
PIPE_SHELL = re.compile(r"(curl|wget|iwr|Invoke-WebRequest)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|(curl|wget)\b[^|\n]*\|\s*(python3?|node|perl|ruby|iex)\b", re.I)
RUNNERS = {"npx": "npm", "bunx": "npm", "uvx": "py", "pipx": "py"}
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]", "0.0.0.0")
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}


def mask(v):
    v = str(v)
    return (v[:4] + "…" + v[-2:] + " (%d chars)" % len(v)) if len(v) > 8 else "*** (%d chars)" % len(v)


class Report(object):
    def __init__(self):
        self.findings, self.files, self.servers = [], 0, []

    def add(self, cid, sev, where, msg, fix):
        item = (cid, sev, where, msg, fix)
        if item not in self.findings:
            self.findings.append(item)


def find_servers(node, depth=0):
    if depth > 4 or not isinstance(node, dict):
        return
    for k, v in node.items():
        if isinstance(k, str) and k.lower() in SERVER_KEYS and isinstance(v, dict):
            for name, cfg in v.items():
                if isinstance(cfg, dict) and ("command" in cfg or "url" in cfg or "serverUrl" in cfg):
                    yield name, cfg
        elif isinstance(v, dict):
            yield from find_servers(v, depth + 1)


def check_server(rep, rel, name, cfg):
    where = "%s > %s" % (rel, name)
    rep.servers.append(where)
    cmd = cfg.get("command") or ""
    args = [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
    # M01 secrets in env / headers / args
    for section in ("env", "headers"):
        for k, v in (cfg.get(section) or {}).items():
            if not isinstance(v, str) or not v.strip():
                continue
            val = re.sub(r"^(Bearer|Basic|token)\s+", "", v.strip(), flags=re.I)
            if KNOWN_TOKEN.search(val) or (SECRETISH.search(k) and len(val) >= 8 and not PLACEHOLDER.search(val)):
                rep.add("M01", "FAIL", where, "Plaintext secret in %s.%s: %s" % (section, k, mask(val)),
                        "Reference an environment variable or the client's secret store instead of pasting the value")
    for i, a in enumerate(args):
        m = FLAG_SECRET.match(a)
        val = (m.group(3) if m and m.group(2) else (args[i + 1] if m and i + 1 < len(args) else "")) if m else ""
        if (val and not PLACEHOLDER.search(val) and len(val) >= 8) or KNOWN_TOKEN.search(a):
            rep.add("M01", "FAIL", where, "Plaintext secret in command arguments: %s" % mask(val or a),
                    "Pass secrets via env variables, not via args (args show up in process lists)")
    # M02 unpinned runners
    base = os.path.basename(cmd).lower().replace(".cmd", "").replace(".exe", "")
    rest = args
    kind = RUNNERS.get(base)
    if base in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        kind, rest = "npm", args[1:]
    if base == "pipx" and args[:1] == ["run"]:
        rest = args[1:]
    if kind:
        pkgs = [a for a in rest if not a.startswith("-")]
        if pkgs:
            p = pkgs[0]
            if kind == "npm":
                ver = p[1:].split("@", 1)[1] if p.startswith("@") and p.count("@") > 1 else (p.split("@", 1)[1] if not p.startswith("@") and "@" in p else "")
                if not ver or ver in ("latest", "next"):
                    rep.add("M02", "WARN", where, "Unpinned package '%s' via %s: every start can pull a new, unreviewed version" % (p, base),
                            "Pin an exact version, e.g. %s@1.2.3" % p.split("@latest")[0])
            elif "==" not in p and "@" not in p:
                rep.add("M02", "WARN", where, "Unpinned Python package '%s' via %s" % (p, base), "Pin an exact version, e.g. %s==1.2.3" % p)
    # M03 plain http
    url = cfg.get("url") or cfg.get("serverUrl") or ""
    if isinstance(url, str) and url.lower().startswith("http://"):
        host = url[7:].split("/")[0].split(":")[0].lower()
        if host not in [h.split(":")[0] for h in LOCAL_HOSTS] and host != "[":
            rep.add("M03", "WARN", where, "Remote MCP endpoint over plain HTTP: %s" % url.split("?")[0], "Use https:// so tokens and data are encrypted")
    # M04 pipe to shell inside the launch command
    line = " ".join([cmd] + args)
    if PIPE_SHELL.search(line):
        rep.add("M04", "FAIL", where, "Launch command downloads code and pipes it into an interpreter", "Install a pinned, reviewed package instead")


def scan_text(rep, rel, text, check_pipe=True):
    for ln, line in enumerate(text.split("\n"), 1):
        if check_pipe and PIPE_SHELL.search(line):
            rep.add("M04", "FAIL", "%s:%d" % (rel, ln), "Download piped into a shell or interpreter: %s" % line.strip()[:100],
                    "Do not run it. A skill should not fetch and execute remote code")
        for col, ch in enumerate(line, 1):
            o = ord(ch)
            if o == 0xFEFF and ln == 1 and col == 1:
                continue
            kind = "bidi override" if o in BIDI else "zero-width character" if o in ZERO_WIDTH else "Unicode tag character" if 0xE0000 <= o <= 0xE007F else ""
            if kind:
                rep.add("M05", "FAIL", "%s:%d:%d" % (rel, ln, col), "Hidden %s U+%04X" % (kind, o),
                        "Delete it. Legitimate skills and configs do not need invisible characters")
                break


def scan_file(rep, path, rel):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return
    if b"\x00" in data[:4096]:
        return
    rep.files += 1
    text = data.decode("utf-8", errors="replace")
    # in JSON configs, M04 is reported per MCP server instead of per line
    scan_text(rep, rel, text, check_pipe=not path.lower().endswith((".json", ".jsonc")))
    if path.lower().endswith((".json", ".jsonc")):
        clean = re.sub(r"(?m)^\s*//.*$", "", text)
        clean = re.sub(r",(\s*[}\]])", r"\1", clean)
        try:
            data = json.loads(clean)
        except ValueError:
            return
        for name, cfg in find_servers(data):
            check_server(rep, rel, name, cfg)


def scan(paths):
    rep = Report()
    for target in paths:
        if os.path.isdir(target):
            for d, dirs, fs in os.walk(target):
                dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
                for fn in sorted(fs):
                    p = os.path.join(d, fn)
                    scan_file(rep, p, os.path.relpath(p, target).replace(os.sep, "/"))
        elif os.path.isfile(target):
            scan_file(rep, target, os.path.basename(target))
        else:
            rep.add("M00", "INFO", target, "Path not found", "Check the path")
    rep.findings.sort(key=lambda x: ({"FAIL": 0, "WARN": 1, "INFO": 2}[x[1]], x[0], x[2]))
    return rep


def main(argv=None):
    ap = argparse.ArgumentParser(description="Free pre-install check for MCP configs and agent skill folders (offline, read-only).")
    ap.add_argument("paths", nargs="+", help="skill folders, mcp.json / claude_desktop_config.json / .cursor/mcp.json files")
    ap.add_argument("--no-pro-hint", action="store_true")
    a = ap.parse_args(argv)
    rep = scan(a.paths)
    fails = sum(1 for f in rep.findings if f[1] == "FAIL")
    warns = sum(1 for f in rep.findings if f[1] == "WARN")
    verdict = "FAIL" if fails else "WARN" if warns else "PASS"
    print("MCP & Skill Security Check Lite %s  files: %d  MCP servers: %d" % (VERSION, rep.files, len(rep.servers)))
    for cid, sev, where, msg, fix in rep.findings:
        print("%-4s %s  %s\n       %s\n       fix: %s" % (sev, cid, where, msg, fix))
    print("Verdict: %s  (FAIL %d · WARN %d)" % (verdict, fails, warns))
    print("No findings does not mean safe: this is a static, pattern-based check.")
    if not a.no_pro_hint:
        print("Not checked by Lite (Security Check Pro): " + PRO_CHECKS)
        print("Pro version: " + PRO_URL)
    print(DISCLAIMER)
    return 2 if fails else 1 if warns else 0


if __name__ == "__main__":
    sys.exit(main())
