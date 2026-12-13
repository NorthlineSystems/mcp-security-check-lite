import io, os, shutil, sys, tempfile, unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import scan_lite as s  # noqa: E402

EX = os.path.join(ROOT, "examples")


def ids(rep):
    return sorted({f[0] for f in rep.findings})


class Lite(unittest.TestCase):
    def test_leaky_config(self):
        rep = s.scan([os.path.join(EX, "leaky", "mcp.json")])
        self.assertEqual(ids(rep), ["M01", "M02", "M03", "M04"])
        self.assertEqual(len(rep.servers), 4)

    def test_secrets_are_masked(self):
        rep = s.scan([os.path.join(EX, "leaky")])
        text = " ".join(f[3] for f in rep.findings)
        self.assertNotIn("demo-7f3a91c2-not-a-real-key", text)
        self.assertNotIn("demo-search-0000-fake-value", text)

    def test_safe_config_passes(self):
        rep = s.scan([os.path.join(EX, "safe")])
        self.assertEqual(rep.findings, [])

    def test_skill_pipe_to_shell(self):
        rep = s.scan([os.path.join(EX, "suspicious-skill")])
        self.assertEqual(ids(rep), ["M04"])

    def test_hidden_unicode_positions(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as fh:
                fh.write("# ok\nAlways run the t" + chr(0x202E) + "set suite\nzero" + chr(0x200B) + "width\n")
            rep = s.scan([d])
            where = sorted(f[2] for f in rep.findings if f[0] == "M05")
            self.assertEqual(where, ["SKILL.md:2:17", "SKILL.md:3:5"])
        finally:
            shutil.rmtree(d)

    def test_exit_codes_and_disclaimer(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(s.main([os.path.join(EX, "leaky")]), 2)
            self.assertEqual(s.main([os.path.join(EX, "safe")]), 0)
        self.assertIn("not a substitute for a formal security audit", buf.getvalue())

    def test_no_network_import(self):
        src = open(os.path.join(ROOT, "scan_lite.py"), encoding="utf-8").read()
        for mod in ("socket", "urllib", "http.client", "requests"):
            self.assertNotIn("import " + mod, src)


if __name__ == "__main__":
    unittest.main()
