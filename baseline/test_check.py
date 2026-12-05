"""Tests for check.py. Each test builds a throwaway git repo; nothing touches the network.

Fake secrets are assembled at runtime from pieces, so this file itself never contains one.
"""
import contextlib
import datetime
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("check", os.path.join(HERE, "check.py"))
ck = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ck)

TODAY = "2026-12-04"
FAKE_ANTHROPIC = "sk-" + "ant-" + "a1" * 15
FAKE_GITHUB = "gh" + "p_" + "A1b2" * 9


class Repo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        subprocess.run(["git", "init", "-q", self.root], check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, content, mode="w"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8", "newline": "\n"})) as f:
            f.write(content)
        subprocess.run(["git", "-C", self.root, "add", "-f", "--", rel], check=True)

    def findings(self, checks=ck.CHECKS):
        found, _, _ = ck.run(self.root, list(checks), datetime.date.fromisoformat(TODAY))
        return [(rel, n, rule) for rel, n, rule, _ in found]

    def messages(self, checks=ck.CHECKS):
        found, _, _ = ck.run(self.root, list(checks), datetime.date.fromisoformat(TODAY))
        return [msg for _, _, _, msg in found]

    # secrets
    def test_secret_found_value_not_shown(self):
        self.write("config.py", 'x = 1\nKEY = "%s"\n' % FAKE_ANTHROPIC)
        self.write("notes.txt", "token " + FAKE_GITHUB + "\n")
        self.assertEqual(sorted(self.findings(["secrets"])), [("config.py", 2, "secret"), ("notes.txt", 1, "secret")])
        joined = " ".join(self.messages(["secrets"]))
        self.assertNotIn(FAKE_ANTHROPIC, joined)
        self.assertNotIn(FAKE_GITHUB, joined)

    def test_private_key_header(self):
        self.write("id.txt", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nabc\n")
        self.assertEqual(self.findings(["secrets"]), [("id.txt", 1, "secret")])

    def test_ok_marker_and_allow_file(self):
        self.write("a.py", 'KEY = "%s"  # ci: ok (test fixture)\n' % FAKE_ANTHROPIC)
        self.write("fixtures/b.txt", FAKE_ANTHROPIC + "\n")
        self.write(".ci-allow", "# test data\nfixtures/\n")
        self.assertEqual(self.findings(["secrets"]), [])

    def test_untracked_file_ignored(self):
        with open(os.path.join(self.root, "loose.txt"), "w", encoding="utf-8") as f:
            f.write(FAKE_ANTHROPIC)
        self.assertEqual(self.findings(), [])

    def test_new_token_patterns(self):
        fakes = {
            "glpat": "glpat" + "-" + "a1" * 12,
            "npm": "npm" + "_" + "A1b2" * 9,
            "stripe": "sk" + "_live_" + "a1B2" * 7,
            "rk": "rk" + "_live_" + "a1B2" * 7,
            "jwt": "ey" + "Jhbgci" + "Oiabc" + "." + "ey" + "Jzdwii" + "Oiabc" + "." + "sig" + "nature" + "12",
        }
        for name, fake in fakes.items():
            self.write(name + ".txt", "value " + fake + "\n")
        self.assertEqual(sorted(r for r, _, _ in self.findings(["secrets"])), sorted(n + ".txt" for n in fakes))

    def test_binary_file_still_secret_scanned(self):
        self.write("img.bin", b"\x00\x01\nkey " + FAKE_ANTHROPIC.encode() + b"\n", mode="wb")
        self.assertEqual(self.findings(), [("img.bin", 2, "secret")])

    def test_large_file_still_secret_scanned(self):
        self.write("big.txt", b"x" * (3 * 1024 * 1024) + b"\nkey " + FAKE_ANTHROPIC.encode() + b"\n", mode="wb")
        self.write("bigbin.dat", b"\x00" + b"y\n" * (1500 * 1024) + FAKE_ANTHROPIC.encode(), mode="wb")
        self.assertEqual(sorted(self.findings()), [("big.txt", 2, "secret"), ("bigbin.dat", 1500 * 1024 + 1, "secret")])

    # syntax
    def test_shell_dash_filename(self):
        if not ck.find_bash():
            self.skipTest("no bash here")
        self.write("-x.sh", "#!/bin/bash\nif true; then\n")
        self.assertEqual([(r, k) for r, _, k in self.findings(["syntax"])], [("-x.sh", "syntax")])

    def test_python_syntax(self):
        self.write("good.py", "def f():\n    return 1\n")
        self.write("bad.py", "def f(:\n    pass\n")
        self.assertEqual(self.findings(["syntax"]), [("bad.py", 1, "syntax")])

    def test_json_and_jsonc(self):
        self.write("ok.json", '{"a": 1}\n')
        self.write("bad.json", '{\n  "a": 1,\n}\n')
        self.write("tsconfig.json", '{\n  // comment\n  "a": 1,\n}\n')
        self.write(".vscode/settings.json", '{ /* c */ "a": 1 }\n')
        found = self.findings(["syntax"])
        self.assertEqual([(r, k) for r, _, k in found], [("bad.json", "syntax")])
        self.assertIn(found[0][1], (2, 3))   # Python 3.14 names the comma's line, 3.12 the brace's

    def test_toml(self):
        self.write("ok.toml", 'a = 1\n[t]\nb = "x"\n')
        self.write("bad.toml", 'a = 1\nb = \n')
        self.assertEqual([(r, k) for r, _, k in self.findings(["syntax"])], [("bad.toml", "syntax")])

    def test_shell(self):
        if not ck.find_bash():
            self.skipTest("no bash here")
        self.write("ok.sh", "#!/bin/bash\nif true; then echo hi; fi\n")
        self.write("bad.sh", "#!/bin/bash\nif true; then\necho hi\n")
        self.assertEqual([(r, k) for r, _, k in self.findings(["syntax"])], [("bad.sh", "syntax")])

    # docs
    def test_broken_and_good_links(self):
        self.write("README.md", "[a](docs/x.md) [b](nope.md) [c](https://example.com) [d](#top) [e](/site/path)\n")
        self.write("docs/x.md", "x\n")
        self.assertEqual(self.findings(["docs"]), [("README.md", 1, "broken-link")])

    def test_folder_link_to_a_page_and_outside_repo(self):
        self.write("docs/_index.md", "[a](guide/) [b](sec/) [c](../../elsewhere.md)\n")
        self.write("docs/guide.md", "g\n")
        self.write("docs/sec/_index.md", "s\n")
        self.assertEqual(self.findings(["docs"]), [])

    def test_link_in_code_fence_ignored(self):
        self.write("README.md", "```\n[a](nope.md)\n```\n")
        self.assertEqual(self.findings(["docs"]), [])

    def test_expired_promise_only(self):
        self.write("README.md", "We will renew it before 2026-11-01.\nIt was moved until 2026-11-01 for history.\n"
                                "We will renew it before 2027-01-01.\n")
        self.assertEqual(self.findings(["docs"]), [("README.md", 1, "expired-date")])

    def test_history_files_exempt(self):
        for rel in ("archive/old.md", "x/archive/y.md", "audits/a.md", "BACKLOG.md", "CHANGELOG.md",
                    "notes_2026-10-01.md"):
            self.assertTrue(ck.is_history(rel), rel)
        self.assertFalse(ck.is_history("README.md"))

    def test_docs_marker_does_not_silence_secrets(self):
        self.write("a.py", 'KEY = "%s"  # docs-check: ok\n' % FAKE_ANTHROPIC)
        self.assertEqual(self.findings(["secrets"]), [("a.py", 1, "secret")])

    # new exemptions (pull requests)
    def commit(self):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "commit", "-q", "-m", "x"], check=True)
        return subprocess.run(["git", "-C", self.root, "rev-parse", "HEAD"], check=True, capture_output=True,
                              text=True).stdout.strip()

    def test_only_added_exemptions_are_flagged(self):
        self.write("old.py", "x = 1  # ci: ok\n")
        self.write(".ci-allow", "# fixtures\nold/\n")
        base = self.commit()
        self.write("old.py", "x = 1  # ci: ok\ny = 2\nz = 3  # ci: ok (new)\n")
        self.write("new.md", "text <!-- ci: ok -->\n")
        self.write(".ci-allow", "# fixtures\nold/\n# another comment\n\nnew/\n")
        self.commit()
        found = [(r, n, k) for r, n, k, _ in ck.new_exemptions(self.root, base)]
        self.assertEqual(sorted(found), [(".ci-allow", 5, "new-exemption"), ("new.md", 1, "new-exemption"),
                                         ("old.py", 3, "new-exemption")])

    def test_deleted_lines_and_files_are_not_flagged(self):
        self.write("a.py", "x = 1  # ci: ok\n")
        self.write("b.py", "y = 2  # ci: ok\n")
        base = self.commit()
        self.write("a.py", "x = 1\n")
        subprocess.run(["git", "-C", self.root, "rm", "-q", "b.py"], check=True)
        self.commit()
        self.assertEqual(ck.new_exemptions(self.root, base), [])

    def test_main_fails_on_new_exemption_unless_approved(self):
        self.write("ok.py", "x = 1\n")
        base = self.commit()
        self.write("ok.py", 'KEY = "%s"  # ci: ok\n' % FAKE_ANTHROPIC)
        self.commit()
        args = ["--root", self.root, "--today", TODAY, "--base", base]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(ck.main(args), 1)
        self.assertIn("ok.py:1: new-exemption:", out.getvalue())
        self.assertIn(ck.APPROVE_LABEL, out.getvalue())
        self.assertNotIn(FAKE_ANTHROPIC, out.getvalue() + err.getvalue())
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(ck.main(args + ["--approved"]), 0)
        self.assertIn("approved by label", err.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ck.main(["--root", self.root, "--today", TODAY]), 0)   # no --base: old behaviour
            self.assertEqual(ck.main(args[:-1] + ["no-such-ref"]), 2)

    # main
    def test_main_exit_codes_and_annotations(self):
        self.write("ok.py", "x = 1\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ck.main(["--root", self.root, "--today", TODAY]), 0)
        self.write("bad.py", "def (:\n")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ck.main(["--root", self.root, "--today", TODAY]), 1)
        self.assertIn("bad.py:1: syntax:", out.getvalue())
        self.assertIn("::error file=bad.py,line=1,title=syntax::", out.getvalue())

    def test_main_rejects_unknown_check_and_non_repo(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ck.main(["--root", self.root, "--checks", "lint"]), 2)
            with tempfile.TemporaryDirectory() as d:
                self.assertEqual(ck.main(["--root", d]), 2)


if __name__ == "__main__":
    unittest.main()
